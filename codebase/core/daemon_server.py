"""Shared privileged VPN helper daemon engine (stdlib-only).

Used by both the macOS LaunchDaemon and Linux systemd helper so request
validation, JSON-RPC framing, private credential delivery, output hint
extraction, and OpenConnect lifecycle management share a single codebase.

IMPORTANT: This module intentionally uses only the Python standard library and
never imports from ``core`` (whose ``__init__`` pulls in UI/auth dependencies
such as Playwright and keyring) so root-owned system daemons run with minimal
privileges and dependencies.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import threading
from typing import Optional
from urllib.parse import urlsplit

DAEMON_VERSION = "1.3.0"
MAX_MESSAGE_BYTES = 1024 * 1024
READY_PATTERN = re.compile(rb"^(?:Connected|Configured) as [0-9a-fA-F:.]+")
OUTPUT_HINTS = (
    (b"Cookie was rejected by server", "cookie_rejected"),
    (b"HTTP/1.1 401", "http_401"),
    (b"Server certificate verify failed", "cert_verify_failed"),
    (b"Failed to get address", "dns_failed"),
    (b"nodename nor servname", "dns_failed"),
    (b"SSL connection failure", "tls_failed"),
    (b"Failed to connect", "connect_failed"),
    (b"Failed to open tun device", "tun_open_failed"),
    (b"Creating SSL connection failed", "ssl_failed"),
)
ALLOWED_CONNECT_KEYS = frozenset({
    "address",
    "protocol",
    "cookies",
    "no_dtls",
    "username",
    "connection_name",
    "cached_usergroup",
    "gp_auth_interface",
    "gp_os_version",
})
ALLOWED_GP_USERGROUPS = frozenset({
    None,
    "",
    "prelogin-cookie",
    "portal-userauthcookie",
    "portal:prelogin-cookie",
    "portal:portal-userauthcookie",
    "gateway:prelogin-cookie",
})

CALLER_UID: contextvars.ContextVar[Optional[int]] = contextvars.ContextVar(
    "ms_sso_daemon_caller_uid",
    default=None,
)


class RPCError(ValueError):
    """JSON-RPC error raised during request parsing or parameter validation."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def _text(value, label: str, optional: bool = False) -> None:
    if optional and value is None:
        return
    if not isinstance(value, str) or any(c in value for c in "\r\n\0"):
        raise RPCError(-32602, f"Invalid {label}")


def validate_vpn_address(address) -> str:
    """Validate a VPN server address/hostname and return its parsed hostname."""
    _text(address, "VPN address")
    try:
        parsed = urlsplit(address if "://" in address else "https://" + address)
        port = parsed.port
        if (
            not address
            or any(c.isspace() for c in address)
            or address.startswith("-")
            or parsed.scheme != "https"
            or not parsed.hostname
            or parsed.hostname.startswith("-")
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or (port is not None and port == 0)
        ):
            raise ValueError
    except ValueError:
        raise RPCError(-32602, "Invalid VPN address") from None
    return parsed.hostname


def validate_connect_params(params: dict) -> None:
    """Strictly validate all JSON-RPC connect parameters before touching OpenConnect."""
    if set(params) - ALLOWED_CONNECT_KEYS:
        raise RPCError(-32602, "Unsupported connection option")
    validate_vpn_address(params.get("address"))
    protocol = params.get("protocol", "anyconnect")
    if not isinstance(protocol, str) or protocol not in {"anyconnect", "gp"}:
        raise RPCError(-32602, "Unsupported VPN protocol")
    if not isinstance(params.get("no_dtls", False), bool):
        raise RPCError(-32602, "Invalid no_dtls option")
    for key in ("username", "connection_name", "cached_usergroup", "gp_os_version"):
        _text(params.get(key), key, optional=True)
    if params.get("gp_auth_interface", "portal") not in ("portal", "gateway"):
        raise RPCError(-32602, "Invalid GlobalProtect authentication interface")
    if params.get("cached_usergroup") not in ALLOWED_GP_USERGROUPS:
        raise RPCError(-32602, "Invalid GlobalProtect cookie group")
    cookies = params.get("cookies")
    if not isinstance(cookies, dict) or not cookies:
        raise RPCError(-32602, "VPN authentication returned no cookies")
    for key, value in cookies.items():
        _text(key, "cookie name")
        _text(value, "cookie value")
        if not key or any(c in key for c in "=;\t "):
            raise RPCError(-32602, "Invalid cookie name")


def build_cookie_input(params: dict) -> tuple[list[str], bytes]:
    """Build OpenConnect stdin flags and private secret payload for AnyConnect or GP."""
    cookies = params["cookies"]
    if params.get("protocol", "anyconnect") == "gp":
        interface = params.get("gp_auth_interface", "portal")
        names = (
            ("prelogin-cookie",)
            if interface == "gateway"
            else ("portal-userauthcookie", "portal_userauthcookie", "prelogin-cookie")
        )
        for name in names:
            if cookies.get(name):
                group_name = "portal-userauthcookie" if name == "portal_userauthcookie" else name
                group = interface + ":" + group_name
                return ["--passwd-on-stdin", "--usergroup=" + group], (cookies[name] + "\n").encode()
        raise RPCError(-32602, "GlobalProtect authentication returned no usable cookie")
    parts = [
        f"{key.strip()}={value}"
        for key, value in cookies.items()
        if not key.startswith("_") and key.casefold() not in {"samlresponse", "saml-username"}
    ]
    if not parts:
        raise RPCError(-32602, "AnyConnect authentication returned no usable cookies")
    # cookie-on-stdin has a small line limit. A private config input also handles
    # large modern SSO cookies without exposing them in process arguments.
    return ["--config=/dev/stdin"], ("cookie=" + "; ".join(parts) + "\n").encode()


def private_input(payload: bytes):
    """Return a seekable, unlinked secret stream for child stdin.

    Uses memfd_create on Linux (never touches disk) and an unlinked TemporaryFile
    otherwise. No pipe capacity limit; the child inherits only the open fd.
    """
    stream = (
        os.fdopen(os.memfd_create("ms-sso-cookie", os.MFD_CLOEXEC), "w+b")
        if hasattr(os, "memfd_create")
        else tempfile.TemporaryFile()
    )
    stream.write(payload)
    stream.seek(0)
    return stream


def check_helper(path: str, expected_version: Optional[str] = DAEMON_VERSION) -> bool:
    """Nonprivileged installer/startup health check; never starts a server."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.connect(path)
            client.sendall(b'{"jsonrpc":"2.0","method":"ping","params":{},"id":1}\n')
            data = bytearray()
            while b"\n" not in data:
                chunk = client.recv(min(65536, MAX_MESSAGE_BYTES + 1 - len(data)))
                if not chunk:
                    return False
                data.extend(chunk)
                if len(data) > MAX_MESSAGE_BYTES:
                    return False
            response = json.loads(bytes(data).split(b"\n", 1)[0])
            result = response.get("result", {})
            if (
                response.get("jsonrpc") != "2.0"
                or response.get("id") != 1
                or not isinstance(result, dict)
                or result.get("pong") is not True
            ):
                return False
            if expected_version is not None and result.get("version") != expected_version:
                return False
            return True
    except (OSError, ValueError, AttributeError):
        return False


class BaseVPNDaemon:
    """Shared JSON-RPC 2.0 UNIX-socket daemon managing one owned OpenConnect child."""

    SOCKET_PATH: str = ""
    PID_FILE: str = ""
    CONNECT_TIMEOUT: float = 45
    DISCONNECT_TIMEOUT: float = 10
    POLL_INTERVAL: float = 0.1
    STARTUP_LABEL: str = "VPN helper"
    _OUTPUT_HINTS = OUTPUT_HINTS

    def __init__(self) -> None:
        self._openconnect_proc: Optional[subprocess.Popen] = None
        self._current_connection: Optional[str] = None
        self._server: Optional[asyncio.Server] = None
        self._running = True
        self._lifecycle_lock = asyncio.Lock()
        self._stopping = asyncio.Event()
        self._connect_cancel: Optional[threading.Event] = None
        self._connecting = False
        self._process_watcher: Optional[asyncio.Task] = None

    # ------------------------------------------------------------------
    # Platform hooks (overridden by macOS / Linux thin subclasses)
    # ------------------------------------------------------------------

    def _find_openconnect(self) -> Optional[str]:
        raise NotImplementedError

    def _connect_timeout(self) -> float:
        return self.CONNECT_TIMEOUT

    def _get_caller_uid(self, writer) -> Optional[int]:
        return None

    def _configure_platform_command(
        self,
        cmd: list[str],
        env: dict[str, str],
        protocol: str,
        params: dict,
        connect_ctx: dict,
    ) -> Optional[dict]:
        """Add platform-specific OpenConnect flags/env or return an error response."""
        return None

    async def _before_spawn(self, env: dict[str, str], connect_ctx: dict) -> Optional[dict]:
        """Prepare platform state under _lifecycle_lock before Popen."""
        return None

    async def _on_spawn_failed(self) -> None:
        """Undo _before_spawn if Popen raises."""

    async def _after_spawn(
        self,
        process: subprocess.Popen,
        protocol: str,
        connect_ctx: dict,
        output_thread: threading.Thread,
        output_hints: set[str],
    ) -> Optional[dict]:
        """Bind/record state under _lifecycle_lock immediately after Popen."""
        return None

    async def _poll_readiness(
        self,
        ready: threading.Event,
        connect_ctx: dict,
    ) -> tuple[bool, Optional[dict]]:
        """Return (is_ready, fatal_error_response) while awaiting tunnel establishment."""
        return ready.is_set(), None

    def _build_connect_success(
        self,
        connect_ctx: dict,
        captured_portal: dict[str, Optional[str]],
    ) -> dict:
        return {"success": True, "message": "Connected"}

    def _on_connect_timeout(
        self,
        ready: threading.Event,
        protocol: str,
        output_hints: set[str],
    ) -> dict:
        hint_text = ",".join(sorted(output_hints)) or "none"
        print(
            f"[Daemon] OpenConnect timed out before ready (protocol={protocol}, hints={hint_text})",
            flush=True,
        )
        return {
            "success": False,
            "retryable": True,
            "error_code": "openconnect_timeout",
            "message": "VPN tunnel did not become ready in time",
        }

    async def _watch_tick_failed(self, process: subprocess.Popen) -> bool:
        """Return True if an established session must be torn down for safety."""
        return False

    async def _on_process_exited(self) -> None:
        """Reset daemon state under _lifecycle_lock after process exit."""
        self._clear_owned_state()

    def _clear_owned_state(self) -> None:
        self._openconnect_proc = None
        self._current_connection = None
        self._connecting = False

    def _authorize_disconnect(self, caller_uid: Optional[int]) -> Optional[dict]:
        return None

    def _disconnect_signal(self, force: bool) -> int:
        return signal.SIGTERM

    def _allow_force_kill_after_timeout(self) -> bool:
        return False

    async def _cleanup_after_stop(self) -> Optional[dict]:
        return None

    async def _cleanup_stale_state(self) -> None:
        pass

    async def _cleanup_stale_route(self, hostname: str) -> int:
        return 0

    async def _active_status(self, process: subprocess.Popen) -> dict:
        return {
            "connected": not self._connecting,
            "connecting": self._connecting,
            "connection_name": self._current_connection,
            "pid": process.pid,
        }

    def _inactive_status(self) -> dict:
        return {"connected": False, "connection_name": None, "pid": None}

    # ------------------------------------------------------------------
    # Shared JSON-RPC server & connection lifecycle
    # ------------------------------------------------------------------

    async def handle_client(self, reader, writer) -> None:
        req_id = None
        caller_token = CALLER_UID.set(self._get_caller_uid(writer))
        try:
            try:
                data = await asyncio.wait_for(reader.readuntil(b"\n"), timeout=30)
            except (asyncio.LimitOverrunError, asyncio.IncompleteReadError):
                raise RPCError(-32600, "Request is incomplete or exceeds the size limit") from None
            if len(data) > MAX_MESSAGE_BYTES:
                raise RPCError(-32600, "Request exceeds the size limit")
            try:
                request = json.loads(data)
            except (json.JSONDecodeError, UnicodeDecodeError):
                raise RPCError(-32700, "Parse error") from None
            if not isinstance(request, dict):
                raise RPCError(-32600, "Invalid request")
            req_id = request.get("id")
            if not (req_id is None or isinstance(req_id, (str, int))):
                req_id = None
                raise RPCError(-32600, "Invalid request id")
            if request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
                raise RPCError(-32600, "Invalid request")
            params = request.get("params", {})
            if not isinstance(params, dict):
                raise RPCError(-32602, "Invalid request parameters")
            result = await self._dispatch(request["method"], params)
            response = {"jsonrpc": "2.0", "result": result, "id": req_id}
        except RPCError as exc:
            response = {"jsonrpc": "2.0", "error": {"code": exc.code, "message": str(exc)}, "id": req_id}
        except asyncio.TimeoutError:
            response = {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Request timed out"}, "id": req_id}
        except Exception:
            # Exceptions and process output may contain authentication material.
            response = {"jsonrpc": "2.0", "error": {"code": -32603, "message": "VPN helper operation failed"}, "id": req_id}
        finally:
            CALLER_UID.reset(caller_token)
        try:
            writer.write(json.dumps(response).encode() + b"\n")
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass

    async def _dispatch(self, method: str, params: dict, *, caller_uid: Optional[int] = None) -> dict:
        handlers = {
            "ping": self._handle_ping,
            "connect": self._handle_connect,
            "disconnect": self._handle_disconnect,
            "status": self._handle_status,
            "cleanup_stale_route": self._handle_cleanup_stale_route,
        }
        if method not in handlers:
            raise RPCError(-32601, "Unknown method")
        if method == "connect" and not self._running:
            return {
                "success": False,
                "message": "VPN helper is stopping",
                "retryable": False,
                "error_code": "helper_stopping",
            }
        if caller_uid is not None:
            token = CALLER_UID.set(caller_uid)
            try:
                return await handlers[method](params)
            finally:
                CALLER_UID.reset(token)
        return await handlers[method](params)

    async def _handle_ping(self, params: dict) -> dict:
        return {"pong": True, "version": DAEMON_VERSION}

    async def _handle_cleanup_stale_route(self, params: dict) -> dict:
        if set(params) != {"address"}:
            raise RPCError(-32602, "Invalid route cleanup options")
        hostname = validate_vpn_address(params.get("address"))
        async with self._lifecycle_lock:
            if self._openconnect_proc and self._openconnect_proc.poll() is None:
                return {"success": True, "removed": 0}
            removed = await self._cleanup_stale_route(hostname)
        return {"success": True, "removed": removed}

    async def _handle_connect(self, params: dict) -> dict:
        validate_connect_params(params)
        flags, payload = build_cookie_input(params)
        openconnect_bin = self._find_openconnect()
        if not openconnect_bin:
            return {
                "success": False,
                "message": "OpenConnect is not installed in a standard location",
                "retryable": False,
                "error_code": "openconnect_missing",
            }
        protocol = params.get("protocol", "anyconnect")
        cmd = [
            openconnect_bin,
            "--protocol=" + protocol,
            "--non-inter",
            "--reconnect-timeout=300",
            "--force-dpd=" + ("10" if protocol == "gp" else "30"),
        ]
        env = os.environ.copy()
        connect_ctx: dict = {}
        platform_error = self._configure_platform_command(cmd, env, protocol, params, connect_ctx)
        if platform_error is not None:
            return platform_error
        if params.get("no_dtls"):
            cmd.append("--no-dtls")
        cmd.extend(flags)
        cmd.extend(["--", params["address"]])

        async with self._lifecycle_lock:
            if self._openconnect_proc and self._openconnect_proc.poll() is None:
                return {
                    "success": False,
                    "message": "A VPN connection is already active",
                    "retryable": False,
                    "error_code": "already_connected",
                }
            if self._openconnect_proc is not None:
                await self._on_process_exited()
            pre_error = await self._before_spawn(env, connect_ctx)
            if pre_error is not None:
                return pre_error
            try:
                with private_input(payload) as secret:
                    process = subprocess.Popen(
                        cmd,
                        stdin=secret,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        env=env,
                    )
            except (OSError, subprocess.SubprocessError):
                await self._on_spawn_failed()
                return {
                    "success": False,
                    "retryable": False,
                    "error_code": "openconnect_start_failed",
                    "message": "OpenConnect could not be started",
                }
            self._openconnect_proc = process
            ready = threading.Event()
            output_hints: set[str] = set()
            captured_portal: dict[str, Optional[str]] = {"cookie": None}
            output_thread = threading.Thread(
                target=self._consume_output,
                args=(
                    process.stdout,
                    ready,
                    output_hints,
                    protocol,
                    params.get("gp_auth_interface", "portal"),
                    captured_portal,
                ),
                daemon=True,
                name="openconnect-output",
            )
            output_thread.start()
            post_error = await self._after_spawn(
                process, protocol, connect_ctx, output_thread, output_hints
            )
            if post_error is not None:
                return post_error
            self._connect_cancel = cancelled = threading.Event()
            self._connecting = True
            self._current_connection = None
            self._process_watcher = asyncio.create_task(self._watch_process(process))

        # Do not hold _lifecycle_lock while waiting: Disconnect must be able to
        # cancel a slow portal/gateway negotiation without blocking.
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._connect_timeout()
        while loop.time() < deadline:
            if cancelled.is_set():
                return {
                    "success": False,
                    "retryable": False,
                    "error_code": "connection_cancelled",
                    "message": "Connection cancelled",
                }
            code = process.poll()
            if code is not None:
                async with self._lifecycle_lock:
                    if self._openconnect_proc is process:
                        await self._on_process_exited()
                output_thread.join(timeout=0.5)
                hint_text = ",".join(sorted(output_hints)) or "none"
                print(
                    f"[Daemon] OpenConnect exited before ready "
                    f"(protocol={protocol}, status={code}, hints={hint_text})",
                    flush=True,
                )
                return {
                    "success": False,
                    "retryable": True,
                    "error_code": "openconnect_exit",
                    "message": "OpenConnect exited before the VPN tunnel was ready",
                    "exit_status": code,
                }
            is_ready, failure_error = await self._poll_readiness(ready, connect_ctx)
            async with self._lifecycle_lock:
                if self._openconnect_proc is process and not cancelled.is_set():
                    if failure_error is not None:
                        await self._stop_owned_process(force=True)
                        print(f"[Daemon] Network setup failed (protocol={protocol})", flush=True)
                        return failure_error
                    if is_ready:
                        self._connecting = False
                        self._current_connection = params.get("connection_name") or params["address"]
                        return self._build_connect_success(connect_ctx, captured_portal)
            await asyncio.sleep(self.POLL_INTERVAL)

        async with self._lifecycle_lock:
            if self._openconnect_proc is process:
                await self._stop_owned_process(force=True)
        return self._on_connect_timeout(ready, protocol, output_hints)

    async def _watch_process(self, process: subprocess.Popen) -> None:
        # Unexpected exits must clean up state/networking even if the UI is closed.
        while process.poll() is None:
            await asyncio.sleep(0.5)
            if self._openconnect_proc is not process:
                return
            if await self._watch_tick_failed(process):
                async with self._lifecycle_lock:
                    if self._openconnect_proc is not process:
                        return
                    self._connecting = True
                    await self._stop_owned_process(force=True)
                    if self._openconnect_proc is not process:
                        return
        async with self._lifecycle_lock:
            if self._openconnect_proc is process:
                await self._on_process_exited()

    @classmethod
    def _consume_output(
        cls,
        stream,
        ready: threading.Event,
        hints: Optional[set[str]] = None,
        protocol: str = "anyconnect",
        gp_auth_interface: str = "portal",
        captured_portal: Optional[dict[str, Optional[str]]] = None,
    ) -> None:
        """Drain bounded output chunks without retaining or logging secrets."""
        try:
            while raw := stream.readline(4096):
                if READY_PATTERN.match(raw):
                    ready.set()
                if hints is not None:
                    for marker, label in cls._OUTPUT_HINTS:
                        if marker in raw:
                            hints.add(label)
                if (
                    captured_portal is not None
                    and protocol == "gp"
                    and gp_auth_interface == "portal"
                    and b"portal-userauthcookie=" in raw
                ):
                    match = re.search(rb"portal-userauthcookie=(\S+)", raw)
                    if match:
                        token = match.group(1).decode("utf-8", errors="ignore")
                        if token and token.lower() != "empty":
                            captured_portal["cookie"] = token
        except (OSError, ValueError):
            pass
        finally:
            stream.close()

    async def _handle_disconnect(self, params: dict) -> dict:
        if set(params) - {"force"} or not isinstance(params.get("force", False), bool):
            raise RPCError(-32602, "Invalid disconnect options")
        async with self._lifecycle_lock:
            auth_error = self._authorize_disconnect(CALLER_UID.get())
            if auth_error is not None:
                return auth_error
            return await self._stop_owned_process(force=params.get("force", False))

    async def _stop_owned_process(self, *, force: bool = False) -> dict:
        """Called with _lifecycle_lock held; never signals unrelated VPNs."""
        if self._connect_cancel:
            self._connect_cancel.set()
        process = self._openconnect_proc
        if process and process.poll() is None:
            try:
                process.send_signal(self._disconnect_signal(force))
                await asyncio.to_thread(process.wait, timeout=self.DISCONNECT_TIMEOUT)
            except subprocess.TimeoutExpired:
                if force and self._allow_force_kill_after_timeout():
                    try:
                        process.send_signal(signal.SIGKILL)
                        await asyncio.to_thread(process.wait, timeout=3)
                        print(
                            "[Daemon] OpenConnect did not exit on SIGTERM; "
                            "forced SIGKILL and running network cleanup",
                            flush=True,
                        )
                    except (subprocess.TimeoutExpired, ProcessLookupError, OSError):
                        if process.poll() is None:
                            return {
                                "success": False,
                                "retryable": True,
                                "error_code": "disconnect_in_progress",
                                "message": "VPN is still disconnecting; try again shortly",
                            }
                else:
                    # Keep ownership; SIGKILL would bypass route/DNS cleanup.
                    return {
                        "success": False,
                        "retryable": True,
                        "error_code": "disconnect_in_progress",
                        "message": "VPN is still disconnecting; try again shortly",
                    }
            except ProcessLookupError:
                pass
        self._clear_owned_state()
        cleanup_error = await self._cleanup_after_stop()
        if cleanup_error is not None:
            return cleanup_error
        return {"success": True, "message": "Disconnected"}

    async def _handle_status(self, params: dict) -> dict:
        if self._openconnect_proc and self._openconnect_proc.poll() is None:
            return await self._active_status(self._openconnect_proc)
        if self._openconnect_proc is not None:
            # Ensure route/DNS cleanup completes before reporting disconnected
            # so a reconnecting client never hits stale reject routes or DNS.
            async with self._lifecycle_lock:
                if self._openconnect_proc is not None and self._openconnect_proc.poll() is not None:
                    await self._on_process_exited()
        return self._inactive_status()

    def _signal_handler(self, signum, frame=None) -> None:
        self._running = False
        self._stopping.set()

    async def _start_server(self, path) -> None:
        self._server = await asyncio.start_unix_server(
            self.handle_client,
            path=str(path),
            limit=MAX_MESSAGE_BYTES,
        )
        os.chmod(path, 0o666)

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, self._signal_handler, signum)
        socket_path, pid_path = Path(self.SOCKET_PATH), Path(self.PID_FILE)
        socket_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        await self._cleanup_stale_state()
        socket_path.unlink(missing_ok=True)
        pid_path.write_text(str(os.getpid()))
        try:
            await self._start_server(socket_path)
            print(f"[Daemon] Started {self.STARTUP_LABEL} v{DAEMON_VERSION}", flush=True)
            await self._stopping.wait()
        finally:
            if self._server:
                self._server.close()
                await self._server.wait_closed()
            await self._handle_disconnect({"force": True})
            socket_path.unlink(missing_ok=True)
            pid_path.unlink(missing_ok=True)
            print("[Daemon] Shutdown complete", flush=True)
