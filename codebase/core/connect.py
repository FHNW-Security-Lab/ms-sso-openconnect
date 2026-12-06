"""Owned OpenConnect lifecycle shared by CLI and desktop frontends.

The process stays attached so failures can be retried. A per-user lease prevents
concurrent attempts; only the interface/process recorded in that lease is touched.
"""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import sys
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Callable, Optional

from .cookies import clear_cookies, store_cookies
from .platform_info import get_gp_hip_report_wrapper, get_gp_os_version, get_openconnect_binary

LINUX_DAEMON_SOCKET = "/run/ms-sso-openconnect/daemon.sock"
MAX_DAEMON_MESSAGE = 1024 * 1024
PERMANENT_DAEMON_ERRORS = frozenset({
    "helper_stopping",
    "openconnect_missing",
    "invalid_params",
    "permission_denied",
})


def _linux_daemon_socket() -> str:
    return os.environ.get("MS_SSO_LINUX_DAEMON_SOCKET", LINUX_DAEMON_SOCKET)


def _linux_daemon_disabled() -> bool:
    return os.environ.get("MS_SSO_DISABLE_DAEMON", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _linux_daemon_request(method: str, params: Optional[dict] = None) -> dict:
    request = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}
    payload = json.dumps(request).encode() + b"\n"
    if len(payload) > MAX_DAEMON_MESSAGE:
        raise ValueError("Helper request exceeds the message size limit")
    timeout = 75 if method == "connect" else 20 if method == "disconnect" else 5
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(_linux_daemon_socket())
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        sock.sendall(payload)
        response = bytearray()
        while b"\n" not in response:
            if len(response) >= MAX_DAEMON_MESSAGE:
                raise ValueError("Helper response exceeds the message size limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for the Linux VPN helper")
            sock.settimeout(remaining)
            chunk = sock.recv(min(65536, MAX_DAEMON_MESSAGE - len(response)))
            if not chunk:
                raise ValueError("Linux VPN helper closed an incomplete response")
            response.extend(chunk)
    result = json.loads(response.split(b"\n", 1)[0])
    if (not isinstance(result, dict) or result.get("jsonrpc") != "2.0"
            or result.get("id") != request["id"]):
        raise ValueError("Invalid Linux VPN helper response")
    return result


def _linux_daemon_available() -> bool:
    if (not sys.platform.startswith("linux") or _linux_daemon_disabled()
            or os.geteuid() == 0):
        return False
    sock_path = _linux_daemon_socket()
    if not os.path.exists(sock_path):
        return False
    try:
        result = _linux_daemon_request("ping").get("result")
        return isinstance(result, dict) and result.get("pong") is True
    except (OSError, ValueError, TypeError):
        return False


def _resolve_linux_openconnect_binary(protocol: str) -> str:
    binary = get_openconnect_binary(protocol)
    if binary != "openconnect":
        return binary
    # Prefer /usr/sbin/openconnect so pkexec matches org.openconnect.policy.
    for candidate in ("/usr/sbin/openconnect", "/usr/bin/openconnect"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("openconnect") or binary


def _state_dir() -> Path:
    base = Path(os.environ.get("XDG_RUNTIME_DIR", tempfile.gettempdir()))
    path = base / f"ms-sso-openconnect-{os.getuid()}"
    path.mkdir(mode=0o700, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise RuntimeError("Unsafe VPN runtime directory")
    path.chmod(0o700)
    return path


def _read_state() -> dict:
    try:
        state = json.loads((_state_dir() / "session.json").read_text())
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _owned_pids(state: dict) -> list[int]:
    """Match the exact generated interface, never every OpenConnect process."""
    interface = state.get("interface", "")
    binary = state.get("binary", "")
    if not re.fullmatch(r"msso[0-9a-f]{10}", interface) or not binary:
        return []
    matches = []
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            args = (entry / "cmdline").read_bytes().split(b"\0")
            if not args:
                continue
            executable = os.fsdecode(args[0])
            if (os.path.basename(executable) == os.path.basename(binary)
                    and f"--interface={interface}".encode() in args):
                matches.append(int(entry.name))
        except (OSError, ValueError):
            continue
    return matches


def _tunnel_ready(interface: str) -> bool:
    try:
        result = subprocess.run(["ip", "-j", "addr", "show", "dev", interface],
                                capture_output=True, text=True, timeout=3)
        links = json.loads(result.stdout or "[]")
        return result.returncode == 0 and any(
            addr.get("scope") == "global" and addr.get("local")
            for link in links for addr in link.get("addr_info", [])
        )
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def is_connected() -> bool:
    if sys.platform == "darwin":
        from ._connect_macos import is_connected as mac_is_connected
        return mac_is_connected()
    if _linux_daemon_available():
        try:
            result = _linux_daemon_request("status").get("result")
            if isinstance(result, dict) and result.get("connected") is True:
                return True
        except (OSError, ValueError, TypeError):
            pass
    state = _read_state()
    return bool(state and _owned_pids(state) and _tunnel_ready(state["interface"]))


def active_connection_name() -> Optional[str]:
    if sys.platform == "darwin":
        from ._connect_macos import active_connection_name as mac_active_connection_name
        return mac_active_connection_name()
    if _linux_daemon_available():
        try:
            result = _linux_daemon_request("status").get("result")
            if isinstance(result, dict) and result.get("connected") is True:
                return result.get("connection_name")
        except (OSError, ValueError, TypeError):
            pass
    return _read_state().get("connection_name") if is_connected() else None


def _signal_owned(state: dict, signum: int, use_pkexec: bool) -> bool:
    pids = _owned_pids(state)
    for pid in pids:
        # Recheck immediately before signalling in case teardown raced us.
        if pid not in _owned_pids(state):
            continue
        try:
            os.kill(pid, signum)
        except PermissionError:
            command = ["/usr/bin/kill", f"-{signum}", str(pid)]
            prefix = ["pkexec"] if use_pkexec else ["sudo"]
            try:
                result = subprocess.run(prefix + command, capture_output=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired):
                return False
            if result.returncode:
                return False
        except ProcessLookupError:
            pass
    return True


def disconnect(force: bool = False, use_pkexec: bool = False, *, _mark_intent: bool = True) -> bool:
    """Stop our own tunnel gracefully, allowing vpnc-script to restore networking."""
    if sys.platform == "darwin":
        from ._connect_macos import disconnect as mac_disconnect
        return mac_disconnect(force)
    if _linux_daemon_available():
        try:
            active_name = None
            try:
                status = _linux_daemon_request("status").get("result")
                if isinstance(status, dict):
                    active_name = status.get("connection_name")
            except (OSError, ValueError, TypeError):
                pass
            result = _linux_daemon_request("disconnect", {"force": force}).get("result")
            if isinstance(result, dict) and result.get("success") is True:
                if force:
                    clear_cookies()
                elif active_name:
                    clear_cookies(active_name)
                return True
            if isinstance(result, dict) and result.get("error_code") == "permission_denied":
                return False
        except (OSError, ValueError, TypeError):
            pass
    state = _read_state()
    if not state:
        if force:
            clear_cookies()
        return True
    if _mark_intent:
        (_state_dir() / "stop").write_text(state.get("interface", ""))
    if not _signal_owned(state, signal.SIGTERM if force else signal.SIGINT, use_pkexec):
        return False
    deadline = time.monotonic() + 15
    while _owned_pids(state) and time.monotonic() < deadline:
        time.sleep(0.1)
    # Do not SIGKILL: that skips OpenConnect's route/DNS teardown script.
    stopped = not _owned_pids(state)
    if stopped:
        if force:
            clear_cookies()
        elif state.get("connection_name"):
            # Both SIGINT and SIGTERM log the OpenConnect session off at the gateway.
            clear_cookies(state["connection_name"])
    return stopped


def select_gp_cookie(cookies: dict, auth_interface: str = "portal") -> tuple[str, str]:
    if auth_interface == "gateway":
        if cookies.get("prelogin-cookie"):
            return str(cookies["prelogin-cookie"]), "gateway:prelogin-cookie"
        raise ValueError("GlobalProtect gateway authentication returned no prelogin cookie")
    for key in ("portal-userauthcookie", "prelogin-cookie"):
        if cookies.get(key):
            return str(cookies[key]), f"portal:{key}"
    raise ValueError("GlobalProtect authentication returned no usable cookie")


def build_anyconnect_cookie_header(cookies: dict) -> str:
    parts = []
    for raw_name, raw_value in cookies.items():
        name, value = str(raw_name).strip(), str(raw_value)
        if (not name or name.startswith("_") or name.casefold() in {"samlresponse", "saml-username"}
                or any(c in name or c in value for c in "\r\n")):
            continue
        parts.append(f"{name}={value}")
    if not parts:
        raise ValueError("AnyConnect authentication returned no usable cookies")
    return "; ".join(parts)


def _private_input(payload: bytes):
    """Seekable stdin survives sudo/pkexec fd closing and has no pipe size limit.

    AnyConnect reads this as a config, avoiding cookie-on-stdin's line limit.
    The temporary file is unlinked immediately and never named in argv.
    """
    stream = (os.fdopen(os.memfd_create("ms-sso-cookie", os.MFD_CLOEXEC), "w+b")
              if hasattr(os, "memfd_create") else tempfile.TemporaryFile())
    stream.write(payload)
    stream.seek(0)
    return stream


def _redact_output(line: str) -> str:
    return re.sub(r"(?i)((?:set-cookie|cookie|portal-userauthcookie|prelogin-cookie|webvpn)[=:]\s*)[^\n]*",
                  r"\1<redacted>", line)


def _connect_via_linux_daemon(
    vpn_server: str,
    protocol: str,
    cookies: dict,
    no_dtls: bool = False,
    username: Optional[str] = None,
    connection_name: Optional[str] = None,
    cached_usergroup: Optional[str] = None,
    cancel_callback: Optional[Callable[[], bool]] = None,
    connected_callback: Optional[Callable[[], None]] = None,
    progress_callback: Optional[Callable[[str], None]] = None,
    gp_auth_interface: str = "portal",
    gp_os_version: Optional[str] = None,
    disconnect_force_callback: Optional[Callable[[], bool]] = None,
) -> bool:
    response = _linux_daemon_request("connect", {
        "address": vpn_server,
        "protocol": protocol,
        "cookies": cookies,
        "no_dtls": no_dtls,
        "username": username,
        "connection_name": connection_name,
        "cached_usergroup": cached_usergroup,
        "gp_auth_interface": gp_auth_interface,
        "gp_os_version": gp_os_version,
    })
    error = response.get("error")
    if isinstance(error, dict):
        if error.get("code") == -32602:
            raise RuntimeError(error.get("message") or "Invalid VPN connection parameters")
        return False
    result = response.get("result")
    if not isinstance(result, dict):
        return False
    if not result.get("success"):
        code = result.get("error_code", "")
        message = result.get("message") or "VPN connection failed"
        if progress_callback:
            progress_callback(message)
        if code in PERMANENT_DAEMON_ERRORS:
            raise RuntimeError(message)
        return False
    if protocol == "gp" and gp_auth_interface == "portal" and connection_name:
        portal_cookie = result.get("portal_userauthcookie")
        if isinstance(portal_cookie, str) and portal_cookie and portal_cookie.lower() != "empty":
            store_cookies(
                connection_name,
                {"portal-userauthcookie": portal_cookie,
                 "saml-username": result.get("saml_username") or cookies.get("saml-username") or username or ""},
                usergroup="portal:portal-userauthcookie",
            )
    if cancel_callback and cancel_callback():
        disconnect(force=bool(disconnect_force_callback and disconnect_force_callback()))
        return True
    if progress_callback:
        progress_callback("VPN tunnel established")
    if connected_callback:
        connected_callback()
    try:
        while True:
            if cancel_callback and cancel_callback():
                force = bool(disconnect_force_callback and disconnect_force_callback())
                disconnect(force=force)
                return True
            try:
                status = _linux_daemon_request("status").get("result")
                if not isinstance(status, dict) or not status.get("connected"):
                    return False
            except (OSError, ValueError, TypeError):
                return False
            time.sleep(0.5)
    except KeyboardInterrupt:
        disconnect(force=False)
        return True


def connect_vpn(
    vpn_server: str, protocol: str, cookies: dict, no_dtls: bool = False,
    username: Optional[str] = None, allow_fallback: bool = False,
    connection_name: Optional[str] = None, cached_usergroup: Optional[str] = None,
    use_pkexec: bool = False, cancel_callback: Optional[Callable[[], bool]] = None,
    connected_callback: Optional[Callable[[], None]] = None,
    progress_callback: Optional[Callable[[str], None]] = None,
    gp_auth_interface: str = "portal", gp_os_version: Optional[str] = None,
    disconnect_force_callback: Optional[Callable[[], bool]] = None,
) -> bool:
    """Run an owned tunnel until it stops; True means intentional disconnection.

    ``connected_callback`` fires once the assigned interface has a global address.
    False means failed/expired session (including exit 0), so callers can reconnect.
    """
    if sys.platform == "darwin":
        from ._connect_macos import connect_vpn as mac_connect
        return mac_connect(
            vpn_server, protocol, cookies.copy(), no_dtls, username,
            allow_fallback, connection_name, cached_usergroup, use_pkexec,
            cancel_callback=cancel_callback,
            connected_callback=connected_callback,
            progress_callback=progress_callback,
            gp_auth_interface=gp_auth_interface,
            gp_os_version=gp_os_version,
            disconnect_force_callback=disconnect_force_callback,
        )
    if protocol not in {"anyconnect", "gp"}:
        raise ValueError(f"Unsupported VPN protocol: {protocol}")
    if cancel_callback and cancel_callback():
        return True
    if _linux_daemon_available():
        return _connect_via_linux_daemon(
            vpn_server=vpn_server,
            protocol=protocol,
            cookies=cookies,
            no_dtls=no_dtls,
            username=username,
            connection_name=connection_name,
            cached_usergroup=cached_usergroup,
            cancel_callback=cancel_callback,
            connected_callback=connected_callback,
            progress_callback=progress_callback,
            gp_auth_interface=gp_auth_interface,
            gp_os_version=gp_os_version,
            disconnect_force_callback=disconnect_force_callback,
        )
    directory = _state_dir()
    with (directory / "lock").open("a") as lease:
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another VPN connection attempt is active")
        old = _read_state()
        if old and _owned_pids(old):
            raise RuntimeError("An owned VPN tunnel is already active; disconnect it first")
        (directory / "stop").unlink(missing_ok=True)
        interface = "msso" + uuid.uuid4().hex[:10]
        binary = _resolve_linux_openconnect_binary(protocol)
        cmd = [binary, "--verbose", f"--protocol={protocol}", f"--interface={interface}",
               "--non-inter", "--reconnect-timeout=300", f"--force-dpd={10 if protocol == 'gp' else 30}"]
        if no_dtls:
            cmd.append("--no-dtls")
        env = os.environ.copy()
        explicit_gp_os = bool(gp_os_version and gp_os_version.strip() and gp_os_version.strip().lower() != "auto")
        if protocol == "gp":
            # Only the validated auth-interface chooses portal vs gateway mode.
            cookie, group = select_gp_cookie(cookies, gp_auth_interface)
            if any(c in cookie for c in "\r\n"):
                raise ValueError("GlobalProtect cookie contains a line break")
            payload = (cookie + "\n").encode()
            cmd.extend(["--passwd-on-stdin", "--useragent=PAN GlobalProtect", "--os=linux-64",
                        f"--usergroup={group}"])
            gp_username = cookies.get("saml-username") or username
            if gp_username:
                cmd.append(f"--user={gp_username}")
            hip_wrapper = get_gp_hip_report_wrapper()
            if hip_wrapper:
                cmd.append(f"--csd-wrapper={hip_wrapper}")
            env["MS_SSO_GP_OS_VERSION"] = (gp_os_version.strip() if explicit_gp_os else get_gp_os_version())
        else:
            payload = ("cookie=" + build_anyconnect_cookie_header(cookies) + "\n").encode()
            cmd.append("--config=/dev/stdin")
        cmd.extend(["--", vpn_server])
        state = {"interface": interface, "binary": binary, "connection_name": connection_name}
        (directory / "session.json").write_text(json.dumps(state))
        process = None
        intentional = False
        try:
            if os.geteuid() != 0:
                if not use_pkexec:
                    subprocess.run(["sudo", "-v"], check=True)
                if protocol == "gp" and explicit_gp_os:
                    # Only wrap in /usr/bin/env for an explicit custom OS string;
                    # default auto-detection happens inside gp_hipreport.py so
                    # pkexec directly matches org.openconnect.policy (/usr/sbin/openconnect).
                    cmd = ["/usr/bin/env", "MS_SSO_GP_OS_VERSION=" + env["MS_SSO_GP_OS_VERSION"], *cmd]
                cmd.insert(0, "pkexec" if use_pkexec else "sudo")
            with _private_input(payload) as stdin:
                process = subprocess.Popen(cmd, stdin=stdin, stdout=subprocess.PIPE,
                                           stderr=subprocess.STDOUT, env=env)
            # A dedicated reader preserves split lines and does not block cancellation
            # or readiness when OpenConnect emits no console output.
            def read_output():
                try:
                    for raw in iter(process.stdout.readline, b""):
                        line = raw.decode(errors="replace")
                        print(_redact_output(line), end="", flush=True)
                        if protocol == "gp" and gp_auth_interface == "portal" and connection_name:
                            match = re.search(r"portal-userauthcookie=(\S+)", line)
                            if match and match[1].lower() != "empty":
                                store_cookies(connection_name, {"portal-userauthcookie": match[1],
                                                               "saml-username": gp_username or ""},
                                              usergroup="portal:portal-userauthcookie")
                except (OSError, ValueError):
                    pass
            reader = threading.Thread(target=read_output, daemon=True)
            reader.start()
            try:
                timeout = max(15, min(600, int(os.environ.get("MS_SSO_TUNNEL_TIMEOUT", "180"))))
            except ValueError:
                timeout = 180
            deadline = time.monotonic() + timeout
            ready = False
            while process.poll() is None:
                stop_requested = (directory / "stop").exists()
                if stop_requested or (cancel_callback and cancel_callback()):
                    intentional = True
                    force = bool(disconnect_force_callback and disconnect_force_callback())
                    disconnect(force=force, use_pkexec=use_pkexec)
                    # A pending privilege prompt is still owned by our user.
                    if process.poll() is None and not _owned_pids(state):
                        try:
                            process.terminate()
                        except (PermissionError, ProcessLookupError):
                            pass
                    break
                if not ready and _tunnel_ready(interface):
                    ready = True
                    if progress_callback:
                        progress_callback("VPN tunnel established")
                    if connected_callback:
                        connected_callback()
                if not ready and time.monotonic() >= deadline:
                    if progress_callback:
                        progress_callback("VPN tunnel setup timed out")
                    disconnect(use_pkexec=use_pkexec, _mark_intent=False)
                    if process.poll() is None and not _owned_pids(state):
                        try:
                            process.terminate()
                        except (PermissionError, ProcessLookupError):
                            pass
                    break
                time.sleep(0.2)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                raise RuntimeError("VPN process did not stop; refusing an overlapping reconnect")
            reader.join(timeout=2)
            # External --disconnect can race process exit; honor its recorded intent.
            intentional = intentional or (directory / "stop").exists()
            return intentional
        except KeyboardInterrupt:
            disconnect(use_pkexec=use_pkexec)
            return True
        finally:
            # An exception must not abandon an owned tunnel and start another one.
            if process is not None and process.poll() is None:
                _signal_owned(state, signal.SIGINT, use_pkexec)
            if not _owned_pids(state):
                (directory / "session.json").unlink(missing_ok=True)
                (directory / "stop").unlink(missing_ok=True)
