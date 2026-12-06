#!/usr/bin/env python3
"""Privileged Linux VPN helper daemon for passwordless VPN connections.

Runs under systemd as root and accepts bounded local JSON-RPC 2.0 requests
over /run/ms-sso-openconnect/daemon.sock. Verifies caller UID via SO_PEERCRED
so only the user who owns an active session (or root) may disconnect it.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import uuid
from typing import Optional
from urllib.parse import urlsplit

DAEMON_VERSION = "1.0.0"
SOCKET_PATH = "/run/ms-sso-openconnect/daemon.sock"
PID_FILE = "/run/ms-sso-openconnect/daemon.pid"
MAX_MESSAGE_BYTES = 1024 * 1024
CONNECT_TIMEOUT = 60
OPENCONNECT_PATHS = (
    "/usr/sbin/openconnect",
    "/usr/bin/openconnect",
    "/usr/local/sbin/openconnect",
    "/usr/local/bin/openconnect",
)
HIP_WRAPPER_PATHS = (
    "/usr/libexec/ms-sso-openconnect-gp-hipreport",
    "/usr/local/libexec/ms-sso-openconnect-gp-hipreport",
)


def find_openconnect() -> Optional[str]:
    for path in OPENCONNECT_PATHS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    found = shutil.which("openconnect")
    return found if found and os.access(found, os.X_OK) else None


def find_hip_wrapper() -> Optional[str]:
    for path in HIP_WRAPPER_PATHS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _tunnel_ready(interface: str) -> bool:
    try:
        result = subprocess.run(
            ["ip", "-j", "addr", "show", "dev", interface],
            capture_output=True,
            text=True,
            timeout=3,
        )
        links = json.loads(result.stdout or "[]")
        return result.returncode == 0 and any(
            addr.get("scope") == "global" and addr.get("local")
            for link in links
            for addr in link.get("addr_info", [])
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def _private_input(payload: bytes):
    stream = (
        os.fdopen(os.memfd_create("ms-sso-cookie", os.MFD_CLOEXEC), "w+b")
        if hasattr(os, "memfd_create")
        else tempfile.TemporaryFile()
    )
    stream.write(payload)
    stream.seek(0)
    return stream


def _peer_uid(writer) -> Optional[int]:
    """Return the calling process UID via Linux SO_PEERCRED when available."""
    sock = writer.get_extra_info("socket")
    if sock is None or not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return uid
    except OSError:
        return None


class RPCError(ValueError):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


def _text(value, label: str, optional: bool = False) -> None:
    if optional and value is None:
        return
    if not isinstance(value, str) or any(c in value for c in "\r\n\0"):
        raise RPCError(-32602, f"Invalid {label}")


def _validate_connect(params: dict) -> None:
    allowed = {
        "address", "protocol", "cookies", "no_dtls", "username",
        "connection_name", "cached_usergroup", "gp_auth_interface", "gp_os_version",
    }
    if set(params) - allowed:
        raise RPCError(-32602, "Unsupported connection option")
    address = params.get("address")
    _text(address, "VPN address")
    try:
        parsed = urlsplit(address if "://" in address else "https://" + address)
        port = parsed.port
        if (not address or any(c.isspace() for c in address) or address.startswith("-")
                or parsed.scheme != "https" or not parsed.hostname
                or parsed.hostname.startswith("-") or parsed.username is not None
                or parsed.password is not None or parsed.fragment
                or (port is not None and port == 0)):
            raise ValueError
    except ValueError:
        raise RPCError(-32602, "Invalid VPN address") from None
    protocol = params.get("protocol", "anyconnect")
    if not isinstance(protocol, str) or protocol not in {"anyconnect", "gp"}:
        raise RPCError(-32602, "Unsupported VPN protocol")
    if not isinstance(params.get("no_dtls", False), bool):
        raise RPCError(-32602, "Invalid no_dtls option")
    for key in ("username", "connection_name", "cached_usergroup", "gp_os_version"):
        _text(params.get(key), key, optional=True)
    if params.get("gp_auth_interface", "portal") not in ("portal", "gateway"):
        raise RPCError(-32602, "Invalid GlobalProtect authentication interface")
    group = params.get("cached_usergroup")
    if group not in {
        None, "", "prelogin-cookie", "portal-userauthcookie",
        "portal:prelogin-cookie", "portal:portal-userauthcookie",
        "gateway:prelogin-cookie",
    }:
        raise RPCError(-32602, "Invalid GlobalProtect cookie group")
    cookies = params.get("cookies")
    if not isinstance(cookies, dict) or not cookies:
        raise RPCError(-32602, "VPN authentication returned no cookies")
    for key, value in cookies.items():
        _text(key, "cookie name")
        _text(value, "cookie value")
        if not key or any(c in key for c in "=;\t "):
            raise RPCError(-32602, "Invalid cookie name")


def _cookie_input(params: dict) -> tuple[list[str], bytes]:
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
    return ["--config=/dev/stdin"], ("cookie=" + "; ".join(parts) + "\n").encode()


class LinuxVPNDaemon:
    _OUTPUT_HINTS = (
        (b"Cookie was rejected by server", "cookie_rejected"),
        (b"HTTP/1.1 401", "http_401"),
        (b"Server certificate verify failed", "cert_verify_failed"),
        (b"Failed to get address", "dns_failed"),
        (b"SSL connection failure", "tls_failed"),
        (b"Failed to connect", "connect_failed"),
        (b"Failed to open tun device", "tun_open_failed"),
        (b"Creating SSL connection failed", "ssl_failed"),
    )

    def __init__(self):
        self._openconnect_proc: Optional[subprocess.Popen] = None
        self._interface: Optional[str] = None
        self._current_connection: Optional[str] = None
        self._owner_uid: Optional[int] = None
        self._server: Optional[asyncio.Server] = None
        self._running = True
        self._lifecycle_lock = asyncio.Lock()
        self._stopping = asyncio.Event()
        self._connect_cancel: Optional[threading.Event] = None
        self._connecting = False
        self._process_watcher: Optional[asyncio.Task] = None

    async def handle_client(self, reader, writer):
        req_id = None
        caller_uid = _peer_uid(writer)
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
            result = await self._dispatch(request["method"], params, caller_uid=caller_uid)
            response = {"jsonrpc": "2.0", "result": result, "id": req_id}
        except RPCError as exc:
            response = {"jsonrpc": "2.0", "error": {"code": exc.code, "message": str(exc)}, "id": req_id}
        except asyncio.TimeoutError:
            response = {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Request timed out"}, "id": req_id}
        except Exception:
            response = {"jsonrpc": "2.0", "error": {"code": -32603, "message": "VPN helper operation failed"}, "id": req_id}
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
        return await handlers[method](params, caller_uid=caller_uid)

    async def _handle_ping(self, params: dict, *, caller_uid: Optional[int] = None) -> dict:
        return {"pong": True, "version": DAEMON_VERSION}

    async def _handle_connect(self, params: dict, *, caller_uid: Optional[int] = None) -> dict:
        _validate_connect(params)
        flags, payload = _cookie_input(params)
        openconnect_bin = find_openconnect()
        if not openconnect_bin:
            return {
                "success": False,
                "message": "OpenConnect is not installed in a standard location",
                "retryable": False,
                "error_code": "openconnect_missing",
            }
        protocol = params.get("protocol", "anyconnect")
        interface = "msso" + uuid.uuid4().hex[:10]
        cmd = [
            openconnect_bin,
            "--verbose",
            "--protocol=" + protocol,
            "--interface=" + interface,
            "--non-inter",
            "--reconnect-timeout=300",
            "--force-dpd=" + ("10" if protocol == "gp" else "30"),
        ]
        env = os.environ.copy()
        gp_username = None
        if protocol == "gp":
            gp_username = params["cookies"].get("saml-username") or params.get("username")
            cmd.extend(["--useragent=PAN GlobalProtect", "--os=linux-64"])
            if gp_username:
                cmd.append("--user=" + gp_username)
            hip_wrapper = find_hip_wrapper()
            if hip_wrapper:
                cmd.append("--csd-wrapper=" + hip_wrapper)
            gp_os = (params.get("gp_os_version") or "").strip()
            if gp_os and gp_os.lower() != "auto":
                env["MS_SSO_GP_OS_VERSION"] = gp_os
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
            try:
                with _private_input(payload) as secret:
                    process = subprocess.Popen(
                        cmd,
                        stdin=secret,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        env=env,
                    )
            except (OSError, subprocess.SubprocessError):
                return {
                    "success": False,
                    "retryable": False,
                    "error_code": "openconnect_start_failed",
                    "message": "OpenConnect could not be started",
                }
            self._openconnect_proc = process
            self._interface = interface
            self._owner_uid = caller_uid
            self._connect_cancel = cancelled = threading.Event()
            self._connecting = True
            self._current_connection = None
            output_hints: set[str] = set()
            captured_portal: dict[str, Optional[str]] = {"cookie": None}
            output_thread = threading.Thread(
                target=self._consume_output,
                args=(process.stdout, protocol, params.get("gp_auth_interface", "portal"),
                      output_hints, captured_portal),
                daemon=True,
                name="openconnect-output",
            )
            output_thread.start()
            self._process_watcher = asyncio.create_task(self._watch_process(process))

        loop = asyncio.get_running_loop()
        deadline = loop.time() + CONNECT_TIMEOUT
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
                        self._clear_state()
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
            ready = await asyncio.to_thread(_tunnel_ready, interface)
            async with self._lifecycle_lock:
                if self._openconnect_proc is process and not cancelled.is_set() and ready:
                    self._connecting = False
                    self._current_connection = params.get("connection_name") or params["address"]
                    result = {"success": True, "message": "Connected", "interface": interface}
                    if captured_portal["cookie"]:
                        result["portal_userauthcookie"] = captured_portal["cookie"]
                        if gp_username:
                            result["saml_username"] = gp_username
                    return result
            await asyncio.sleep(0.15)

        async with self._lifecycle_lock:
            if self._openconnect_proc is process:
                await self._stop_owned_process(force=True)
        hint_text = ",".join(sorted(output_hints)) or "none"
        print(f"[Daemon] OpenConnect timed out before ready (protocol={protocol}, hints={hint_text})", flush=True)
        return {
            "success": False,
            "retryable": True,
            "error_code": "openconnect_timeout",
            "message": "VPN tunnel did not become ready in time",
        }

    def _clear_state(self) -> None:
        self._openconnect_proc = None
        self._interface = None
        self._current_connection = None
        self._owner_uid = None
        self._connecting = False

    async def _watch_process(self, process: subprocess.Popen) -> None:
        while process.poll() is None:
            await asyncio.sleep(0.5)
            if self._openconnect_proc is not process:
                return
        async with self._lifecycle_lock:
            if self._openconnect_proc is process:
                self._clear_state()

    @classmethod
    def _consume_output(cls, stream, protocol: str, gp_auth_interface: str, hints: set, captured_portal: dict) -> None:
        try:
            while raw := stream.readline(4096):
                for marker, label in cls._OUTPUT_HINTS:
                    if marker in raw:
                        hints.add(label)
                if protocol == "gp" and gp_auth_interface == "portal" and b"portal-userauthcookie=" in raw:
                    match = re.search(rb"portal-userauthcookie=(\S+)", raw)
                    if match:
                        token = match.group(1).decode("utf-8", errors="ignore")
                        if token and token.lower() != "empty":
                            captured_portal["cookie"] = token
        except (OSError, ValueError):
            pass
        finally:
            stream.close()

    async def _handle_disconnect(self, params: dict, *, caller_uid: Optional[int] = None) -> dict:
        if set(params) - {"force"} or not isinstance(params.get("force", False), bool):
            raise RPCError(-32602, "Invalid disconnect options")
        async with self._lifecycle_lock:
            if (self._openconnect_proc and self._openconnect_proc.poll() is None
                    and self._owner_uid is not None and caller_uid is not None
                    and caller_uid not in {0, self._owner_uid}):
                return {
                    "success": False,
                    "retryable": False,
                    "error_code": "permission_denied",
                    "message": "Active VPN connection is owned by another user",
                }
            return await self._stop_owned_process(force=params.get("force", False))

    async def _stop_owned_process(self, *, force: bool = False) -> dict:
        if self._connect_cancel:
            self._connect_cancel.set()
        process = self._openconnect_proc
        if process and process.poll() is None:
            sig = signal.SIGTERM if force else signal.SIGINT
            try:
                process.send_signal(sig)
                await asyncio.to_thread(process.wait, timeout=15)
            except subprocess.TimeoutExpired:
                return {
                    "success": False,
                    "retryable": True,
                    "error_code": "disconnect_in_progress",
                    "message": "VPN is still disconnecting; try again shortly",
                }
            except ProcessLookupError:
                pass
        self._clear_state()
        return {"success": True, "message": "Disconnected"}

    async def _handle_status(self, params: dict, *, caller_uid: Optional[int] = None) -> dict:
        if self._openconnect_proc and self._openconnect_proc.poll() is None:
            connected = not self._connecting and bool(
                self._interface and await asyncio.to_thread(_tunnel_ready, self._interface)
            )
            return {
                "connected": connected,
                "connecting": self._connecting,
                "connection_name": self._current_connection if connected else None,
                "interface": self._interface,
                "pid": self._openconnect_proc.pid,
            }
        return {"connected": False, "connection_name": None, "interface": None, "pid": None}

    def _signal_handler(self, signum, frame=None):
        self._running = False
        self._stopping.set()

    async def _start_server(self, path):
        self._server = await asyncio.start_unix_server(
            self.handle_client, path=str(path), limit=MAX_MESSAGE_BYTES,
        )
        os.chmod(path, 0o666)

    async def run(self):
        loop = asyncio.get_running_loop()
        for signum in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(signum, self._signal_handler, signum)
        socket_path, pid_path = Path(SOCKET_PATH), Path(PID_FILE)
        socket_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        socket_path.unlink(missing_ok=True)
        pid_path.write_text(str(os.getpid()))
        try:
            await self._start_server(socket_path)
            print(f"[Daemon] Started Linux VPN helper v{DAEMON_VERSION}", flush=True)
            await self._stopping.wait()
        finally:
            if self._server:
                self._server.close()
                await self._server.wait_closed()
            await self._stop_owned_process(force=True)
            socket_path.unlink(missing_ok=True)
            pid_path.unlink(missing_ok=True)
            print("[Daemon] Shutdown complete", flush=True)


def check_helper(path: str = SOCKET_PATH) -> bool:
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
            return (
                response.get("jsonrpc") == "2.0"
                and response.get("id") == 1
                and isinstance(result, dict)
                and result.get("pong") is True
            )
    except (OSError, ValueError, AttributeError):
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check helper health without elevation")
    parser.add_argument("--version", action="version", version=DAEMON_VERSION)
    args = parser.parse_args()
    if args.check:
        return 0 if check_helper() else 1
    if os.geteuid() != 0:
        print("Error: ms-sso-openconnect-daemon must run as root (via systemd)", file=sys.stderr)
        return 1
    asyncio.run(LinuxVPNDaemon().run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
