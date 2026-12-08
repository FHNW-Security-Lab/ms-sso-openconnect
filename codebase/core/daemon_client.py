"""Shared JSON-RPC 2.0 client for the privileged macOS and Linux VPN daemons.

Consolidates bounded UNIX-socket framing, helper version verification, status
queries, disconnect handling, and CLI session monitoring across platforms so
macOS and Linux behave identically.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import time
from typing import Callable, Optional

MACOS_DAEMON_SOCKET = "/var/run/ms-sso-openconnect/daemon.sock"
LINUX_DAEMON_SOCKET = "/run/ms-sso-openconnect/daemon.sock"
MAX_DAEMON_MESSAGE = 1024 * 1024
MIN_HELPER_VERSION = (1, 3, 0)

PERMANENT_DAEMON_ERRORS = frozenset({
    "helper_stopping",
    "openconnect_missing",
    "hip_support_missing",
    "network_support_missing",
    "invalid_params",
    "permission_denied",
})

CONNECTION_ERRORS = {
    "helper_stopping": "VPN helper is stopping",
    "already_connected": "A VPN connection is already active",
    "openconnect_missing": "OpenConnect is not installed in a standard location",
    "hip_support_missing": "OpenConnect HIP report support is unavailable; reinstall OpenConnect",
    "network_support_missing": "VPN network support is unavailable; reinstall the macOS package",
    "network_setup_failed": "VPN routing or DNS could not be safely configured. The connection was stopped; try reconnecting.",
    "network_cleanup_failed": "VPN network settings could not be fully restored. Try disconnecting again.",
    "openconnect_exit": "OpenConnect exited before the VPN tunnel was ready",
    "openconnect_start_failed": "OpenConnect could not be started",
    "openconnect_timeout": "VPN tunnel did not become ready in time",
    "connection_cancelled": "Connection cancelled",
    "disconnect_in_progress": "VPN is still disconnecting; try again shortly",
    "permission_denied": "Active VPN connection is owned by another user",
}

RETRYABLE_ERROR_CODES = frozenset({
    "openconnect_exit",
    "openconnect_timeout",
    "disconnect_in_progress",
    "network_setup_failed",
})


def default_socket_path(platform: Optional[str] = None) -> str:
    """Return the configured UNIX socket path for the given platform."""
    target = platform or sys.platform
    if target == "darwin":
        return os.environ.get("MS_SSO_DAEMON_SOCKET", MACOS_DAEMON_SOCKET)
    return os.environ.get(
        "MS_SSO_LINUX_DAEMON_SOCKET",
        os.environ.get("MS_SSO_DAEMON_SOCKET", LINUX_DAEMON_SOCKET),
    )


def daemon_disabled() -> bool:
    return os.environ.get("MS_SSO_DISABLE_DAEMON", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def parse_version(value) -> Optional[tuple[int, int, int]]:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:[-+][\w.-]+)?", str(value or ""))
    return tuple(map(int, match.groups())) if match else None


def daemon_request(
    method: str,
    params: Optional[dict] = None,
    *,
    socket_path: Optional[str] = None,
    connect_timeout: float = 75,
    disconnect_timeout: float = 20,
    default_timeout: float = 5,
) -> dict:
    """Exchange one bounded, newline-delimited JSON-RPC 2.0 message."""
    request = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}
    payload = json.dumps(request).encode() + b"\n"
    if len(payload) > MAX_DAEMON_MESSAGE:
        raise ValueError("Helper request exceeds the message size limit")
    timeout = (
        connect_timeout if method == "connect"
        else disconnect_timeout if method == "disconnect"
        else default_timeout
    )
    deadline = time.monotonic() + timeout
    path = socket_path or default_socket_path()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(path)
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
    if (
        not isinstance(result, dict)
        or result.get("jsonrpc") != "2.0"
        or result.get("id") != request["id"]
    ):
        raise ValueError("Invalid VPN helper response")
    return result


def daemon_available(
    *,
    request_fn: Optional[Callable[[str, Optional[dict]], dict]] = None,
    socket_path: Optional[str] = None,
    min_version: Optional[tuple[int, int, int]] = MIN_HELPER_VERSION,
    require_socket_exists: bool = False,
) -> bool:
    """Return True when a compatible privileged VPN helper responds to ping."""
    if daemon_disabled():
        return False
    if require_socket_exists:
        path = socket_path or default_socket_path()
        if not os.path.exists(path):
            return False
    caller = request_fn or (lambda method, params=None: daemon_request(method, params, socket_path=socket_path))
    try:
        response = caller("ping", None) if request_fn is None else caller("ping")
        result = response.get("result") if isinstance(response, dict) else None
        if not isinstance(result, dict) or result.get("pong") is not True:
            return False
        if min_version is not None:
            parsed = parse_version(result.get("version"))
            return parsed is not None and parsed >= min_version
        return True
    except (OSError, ValueError, TypeError):
        return False


def daemon_is_connected(
    *,
    request_fn: Callable[..., dict],
) -> bool:
    try:
        result = request_fn("status").get("result")
        return isinstance(result, dict) and result.get("connected") is True
    except (OSError, ValueError, TypeError):
        return False


def daemon_active_connection_name(
    *,
    request_fn: Callable[..., dict],
) -> Optional[str]:
    try:
        result = request_fn("status").get("result")
        if isinstance(result, dict) and result.get("connected") is True:
            return result.get("connection_name")
    except (OSError, ValueError, TypeError):
        pass
    return None


def store_returned_portal_cookie(
    result: dict,
    *,
    protocol: str,
    gp_auth_interface: str,
    connection_name: Optional[str],
    cookies: dict,
    username: Optional[str],
    store_cookies_fn: Callable[..., object],
) -> None:
    """Persist any refreshed GlobalProtect portal cookie returned by the helper."""
    if protocol != "gp" or gp_auth_interface != "portal" or not connection_name:
        return
    portal_cookie = result.get("portal_userauthcookie")
    if isinstance(portal_cookie, str) and portal_cookie and portal_cookie.lower() != "empty":
        store_cookies_fn(
            connection_name,
            {
                "portal-userauthcookie": portal_cookie,
                "saml-username": (
                    result.get("saml_username")
                    or cookies.get("saml-username")
                    or username
                    or ""
                ),
            },
            usergroup="portal:portal-userauthcookie",
        )


def daemon_disconnect(
    force: bool = False,
    *,
    request_fn: Callable[..., dict],
    clear_cookies_fn: Callable[..., object],
) -> tuple[bool, Optional[str], Optional[str]]:
    """Ask the helper to stop its owned VPN tunnel and clear invalidated cookies.

    Returns ``(success, error_code, message)``.
    """
    active_name = None
    if not force:
        try:
            status = request_fn("status").get("result")
            if isinstance(status, dict):
                active_name = status.get("connection_name")
        except (OSError, ValueError, TypeError):
            pass
    response = request_fn("disconnect", {"force": force})
    result = response.get("result") if isinstance(response, dict) else None
    if isinstance(result, dict) and result.get("success") is True:
        if force:
            clear_cookies_fn()
        elif active_name:
            clear_cookies_fn(active_name)
        return True, None, result.get("message") or "Disconnected"
    error_code = result.get("error_code") if isinstance(result, dict) else None
    message = (
        result.get("message")
        if isinstance(result, dict) and result.get("message")
        else "Failed to disconnect"
    )
    return False, error_code, message


def connect_via_daemon(
    vpn_server: str,
    protocol: str,
    cookies: dict,
    *,
    request_fn: Callable[..., dict],
    disconnect_fn: Callable[..., bool],
    store_cookies_fn: Callable[..., object],
    sleep_fn: Callable[[float], None] = time.sleep,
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
    poll_interval: float = 0.5,
    banner: Optional[str] = None,
    warn_prefix: str = "",
    warn_suffix: str = "",
) -> bool:
    """Connect and monitor a tunnel managed by the privileged VPN daemon.

    Returns True only on intentional disconnect/cancellation, False on failure/drop.
    """
    if cancel_callback and cancel_callback():
        return True
    if banner:
        print(banner)
    response = request_fn("connect", {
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
    error = response.get("error") if isinstance(response, dict) else None
    if isinstance(error, dict):
        if error.get("code") == -32602:
            raise RuntimeError(error.get("message") or "Invalid VPN connection parameters")
        print(f"{warn_prefix}VPN helper error: {error.get('message', 'unknown error')}{warn_suffix}")
        return False
    result = response.get("result") if isinstance(response, dict) else None
    if not isinstance(result, dict):
        return False
    if not result.get("success"):
        code = result.get("error_code", "")
        message = result.get("message") or "VPN connection failed"
        exit_status = result.get("exit_status")
        if code == "openconnect_exit" and type(exit_status) is int:
            message += f" (exit status {exit_status})"
        print(f"{warn_prefix}{message}{warn_suffix}")
        if progress_callback:
            progress_callback(message)
        if code in PERMANENT_DAEMON_ERRORS:
            raise RuntimeError(message)
        return False

    store_returned_portal_cookie(
        result,
        protocol=protocol,
        gp_auth_interface=gp_auth_interface,
        connection_name=connection_name,
        cookies=cookies,
        username=username,
        store_cookies_fn=store_cookies_fn,
    )

    if cancel_callback and cancel_callback():
        disconnect_fn(force=bool(disconnect_force_callback and disconnect_force_callback()))
        return True

    if progress_callback:
        progress_callback("VPN tunnel established")
    if connected_callback:
        connected_callback()

    try:
        while True:
            if cancel_callback and cancel_callback():
                force = bool(disconnect_force_callback and disconnect_force_callback())
                disconnect_fn(force=force)
                return True
            try:
                status = request_fn("status").get("result")
                if not isinstance(status, dict) or not status.get("connected"):
                    return False
            except (OSError, ValueError, TypeError):
                return False
            sleep_fn(poll_interval)
    except KeyboardInterrupt:
        print()
        disconnect_fn(force=False)
        return True
