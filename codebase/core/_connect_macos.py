"""macOS VPN lifecycle: uses the installed LaunchDaemon without sudo, with sudo fallback."""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
from typing import Callable, Optional

from .config import PROTOCOLS
from .cookies import clear_cookies, store_cookies
from .platform_info import get_gp_os_version, get_openconnect_binary

# Terminal colors
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
BOLD = "\033[1m"
NC = "\033[0m"

DAEMON_SOCKET = "/var/run/ms-sso-openconnect/daemon.sock"
MAX_DAEMON_MESSAGE = 1024 * 1024
OPENCONNECT_MACOS_PATHS = (
    "/opt/homebrew/bin/openconnect",
    "/usr/local/bin/openconnect",
    "/usr/bin/openconnect",
)
PERMANENT_DAEMON_ERRORS = frozenset({
    "helper_stopping",
    "openconnect_missing",
    "hip_support_missing",
    "network_support_missing",
    "invalid_params",
})


def _daemon_socket_path() -> str:
    return os.environ.get("MS_SSO_DAEMON_SOCKET", DAEMON_SOCKET)


def _daemon_disabled() -> bool:
    return os.environ.get("MS_SSO_DISABLE_DAEMON", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _daemon_request(method: str, params: Optional[dict] = None) -> dict:
    """Exchange one bounded, newline-delimited JSON-RPC message with the macOS helper."""
    request = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}
    payload = json.dumps(request).encode() + b"\n"
    if len(payload) > MAX_DAEMON_MESSAGE:
        raise ValueError("Helper request exceeds the message size limit")
    timeout = 60 if method == "connect" else 20 if method == "disconnect" else 5
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(_daemon_socket_path())
        sock.settimeout(max(0.001, deadline - time.monotonic()))
        sock.sendall(payload)
        response = bytearray()
        while b"\n" not in response:
            if len(response) >= MAX_DAEMON_MESSAGE:
                raise ValueError("Helper response exceeds the message size limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Timed out waiting for the VPN helper")
            sock.settimeout(remaining)
            chunk = sock.recv(min(65536, MAX_DAEMON_MESSAGE - len(response)))
            if not chunk:
                raise ValueError("VPN helper closed an incomplete response")
            response.extend(chunk)
    result = json.loads(response.split(b"\n", 1)[0])
    if (not isinstance(result, dict) or result.get("jsonrpc") != "2.0"
            or result.get("id") != request["id"]):
        raise ValueError("Invalid VPN helper response")
    return result


def _daemon_available() -> bool:
    if _daemon_disabled():
        return False
    try:
        response = _daemon_request("ping")
        result = response.get("result")
        if not isinstance(result, dict) or result.get("pong") is not True:
            return False
        version = re.fullmatch(
            r"(\d+)\.(\d+)\.(\d+)(?:[-+][\w.-]+)?", str(result.get("version", "")),
        )
        return version is not None and tuple(map(int, version.groups())) >= (1, 2, 0)
    except (OSError, ValueError, TypeError):
        return False


def is_connected() -> bool:
    if not _daemon_available():
        return False
    try:
        result = _daemon_request("status").get("result")
        return isinstance(result, dict) and result.get("connected") is True
    except (OSError, ValueError, TypeError):
        return False


def active_connection_name() -> Optional[str]:
    if not _daemon_available():
        return None
    try:
        result = _daemon_request("status").get("result")
        if isinstance(result, dict) and result.get("connected") is True:
            return result.get("connection_name")
    except (OSError, ValueError, TypeError):
        pass
    return None


def _find_macos_openconnect(protocol: str) -> str:
    configured = get_openconnect_binary(protocol)
    if configured != "openconnect":
        return configured
    for path in OPENCONNECT_MACOS_PATHS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return configured


def _connect_via_daemon(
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
    if cancel_callback and cancel_callback():
        return True
    print(f"\n{GREEN}Connecting to VPN via macOS helper (no sudo required)...{NC}\n")
    response = _daemon_request("connect", {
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
        print(f"{YELLOW}VPN helper error: {error.get('message', 'unknown error')}{NC}")
        return False
    result = response.get("result")
    if not isinstance(result, dict):
        return False
    if not result.get("success"):
        code = result.get("error_code", "")
        message = result.get("message") or "VPN connection failed"
        exit_status = result.get("exit_status")
        if code == "openconnect_exit" and type(exit_status) is int:
            message += f" (exit status {exit_status})"
        print(f"{YELLOW}{message}{NC}")
        if code in PERMANENT_DAEMON_ERRORS:
            raise RuntimeError(message)
        return False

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
                status = _daemon_request("status").get("result")
                if not isinstance(status, dict) or not status.get("connected"):
                    return False
            except (OSError, ValueError, TypeError):
                return False
            time.sleep(1.0)
    except KeyboardInterrupt:
        print()
        disconnect(force=False)
        return True


def connect_vpn(
    vpn_server: str,
    protocol: str,
    cookies: dict,
    no_dtls: bool = False,
    username: Optional[str] = None,
    allow_fallback: bool = False,
    connection_name: Optional[str] = None,
    cached_usergroup: Optional[str] = None,
    use_pkexec: bool = False,
    cancel_callback: Optional[Callable[[], bool]] = None,
    connected_callback: Optional[Callable[[], None]] = None,
    progress_callback: Optional[Callable[[str], None]] = None,
    gp_auth_interface: str = "portal",
    gp_os_version: Optional[str] = None,
    disconnect_force_callback: Optional[Callable[[], bool]] = None,
) -> bool:
    """Connect to VPN on macOS.

    Uses the installed root LaunchDaemon when available (zero sudo prompts),
    falling back to direct sudo openconnect when running without the package.
    Returns True only on intentional disconnect, False on failure/drop.
    """
    if protocol not in {"anyconnect", "gp"}:
        raise ValueError(f"Unsupported VPN protocol: {protocol}")
    if cancel_callback and cancel_callback():
        return True

    if _daemon_available():
        return _connect_via_daemon(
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

    from .connect import _redact_output, build_anyconnect_cookie_header, select_gp_cookie

    print(f"\n{GREEN}Connecting to VPN...{NC}\n")
    proto_flag = PROTOCOLS.get(protocol, {}).get("flag", protocol)
    binary = _find_macos_openconnect(protocol)
    cmd = [
        binary,
        "--verbose",
        f"--protocol={proto_flag}",
        "--non-inter",
        "--reconnect-timeout=300",
        f"--force-dpd={10 if protocol == 'gp' else 30}",
    ]
    if no_dtls:
        cmd.append("--no-dtls")

    env = os.environ.copy()
    gp_username = None
    if protocol == "gp":
        cookie, group = select_gp_cookie(cookies, gp_auth_interface)
        if "\r" in cookie or "\n" in cookie:
            raise ValueError("GlobalProtect cookie contains a line break")
        payload = (cookie + "\n").encode()
        cmd.extend([
            "--passwd-on-stdin",
            "--useragent=PAN GlobalProtect",
            "--os=mac-intel",
            f"--usergroup={group}",
        ])
        gp_username = cookies.get("saml-username") or username
        if gp_username:
            cmd.append(f"--user={gp_username}")
        hip_wrapper = "/Library/PrivilegedHelperTools/ms-sso-openconnect/ms-sso-hip-report"
        if os.path.isfile(hip_wrapper) and os.access(hip_wrapper, os.X_OK):
            cmd.append(f"--csd-wrapper={hip_wrapper}")
            env["MS_SSO_GP_OS_VERSION"] = (
                gp_os_version if gp_os_version and gp_os_version.lower() != "auto"
                else get_gp_os_version()
            )
    else:
        payload = ("cookie=" + build_anyconnect_cookie_header(cookies) + "\n").encode()
        cmd.append("--config=/dev/stdin")

    cmd.extend(["--", vpn_server])

    if os.geteuid() != 0:
        # Always authenticate sudo BEFORE redirecting stdin so both AnyConnect
        # (--config=/dev/stdin) and GlobalProtect (--passwd-on-stdin) work cleanly.
        subprocess.run(["sudo", "-v"], check=True)
        if protocol == "gp" and "MS_SSO_GP_OS_VERSION" in env:
            cmd = ["/usr/bin/env", "MS_SSO_GP_OS_VERSION=" + env["MS_SSO_GP_OS_VERSION"], *cmd]
        cmd = ["sudo", *cmd]

    process = None
    intentional = False
    ready = threading.Event()
    try:
        with tempfile.TemporaryFile() as secret_input:
            secret_input.write(payload)
            secret_input.seek(0)
            process = subprocess.Popen(
                cmd,
                stdin=secret_input,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
            )

        def read_output():
            try:
                for raw in iter(process.stdout.readline, b""):
                    line = raw.decode(errors="replace")
                    if re.match(r"^(?:Connected|Configured) as [0-9a-fA-F:.]+", line):
                        ready.set()
                    print(_redact_output(line), end="", flush=True)
                    if protocol == "gp" and gp_auth_interface == "portal" and connection_name:
                        match = re.search(r"portal-userauthcookie=(\S+)", line)
                        if match and match[1].lower() != "empty":
                            store_cookies(
                                connection_name,
                                {"portal-userauthcookie": match[1], "saml-username": gp_username or ""},
                                usergroup="portal:portal-userauthcookie",
                            )
            except (OSError, ValueError):
                pass

        reader = threading.Thread(target=read_output, daemon=True)
        reader.start()

        announced = False
        while process.poll() is None:
            if cancel_callback and cancel_callback():
                intentional = True
                force = bool(disconnect_force_callback and disconnect_force_callback())
                disconnect(force=force)
                break
            if not announced and ready.is_set():
                announced = True
                if progress_callback:
                    progress_callback("VPN tunnel established")
                if connected_callback:
                    connected_callback()
            time.sleep(0.2)

        process.wait(timeout=15)
        reader.join(timeout=2)
        if not intentional and process.returncode != 0:
            print(f"\n{YELLOW}Connection failed (exit code {process.returncode}).{NC}")
        return intentional
    except KeyboardInterrupt:
        print()
        disconnect(force=False)
        return True
    finally:
        if process is not None and process.poll() is None:
            try:
                process.send_signal(signal.SIGTERM)
            except (PermissionError, ProcessLookupError):
                disconnect(force=False)


def disconnect(force: bool = False) -> bool:
    """Stop the active VPN connection cleanly on macOS."""
    if _daemon_available():
        try:
            active_name = None
            if not force:
                try:
                    status = _daemon_request("status").get("result")
                    if isinstance(status, dict):
                        active_name = status.get("connection_name")
                except (OSError, ValueError, TypeError):
                    pass
            response = _daemon_request("disconnect", {"force": force})
            result = response.get("result")
            if isinstance(result, dict) and result.get("success") is True:
                if force:
                    clear_cookies()
                    print(f"{GREEN}VPN disconnected and session terminated.{NC}")
                else:
                    if active_name:
                        clear_cookies(active_name)
                    print(f"{GREEN}VPN disconnected.{NC}")
                return True
            message = result.get("message") if isinstance(result, dict) else "Failed to disconnect"
            print(f"{YELLOW}{message}{NC}")
            return False
        except (OSError, ValueError, TypeError):
            pass

    result = subprocess.run(
        ["sudo", "pkill", "-TERM", "-x", "openconnect"],
        capture_output=True,
    )
    if result.returncode == 0:
        clear_cookies()
        if force:
            print(f"{GREEN}VPN disconnected and session terminated.{NC}")
        else:
            print(f"{GREEN}VPN disconnected.{NC}")
        return True
    if force:
        clear_cookies()
    print(f"{YELLOW}No active VPN connection found.{NC}")
    return False
