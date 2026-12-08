"""Unified VPN backend for macOS and Linux.

Both macOS (LaunchDaemon) and Linux (systemd helper) share the exact same
bounded JSON-RPC 2.0 helper IPC path for passwordless connections, status
polling, and clean disconnection. macOS requires the installed helper and fails
closed if it is unavailable; Linux uses the installed systemd helper whenever it
is running and falls back cleanly to pkexec when running without systemd.
"""

from __future__ import annotations

import os
import socket  # noqa: F401  (kept as module attribute for socket test monkeypatching)
import sys
from typing import Callable, Optional

from vpn_ui.backend.base import VPNConnectionError
from vpn_ui.backend.shared import SharedBackendMixin, core_connect_vpn

from core.daemon_client import (
    CONNECTION_ERRORS,
    LINUX_DAEMON_SOCKET,
    MACOS_DAEMON_SOCKET,
    MAX_DAEMON_MESSAGE,
    MIN_HELPER_VERSION,
    RETRYABLE_ERROR_CODES,
    daemon_disabled,
    daemon_request as core_daemon_request,
    parse_version,
    store_returned_portal_cookie,
)

_IS_MACOS = sys.platform == "darwin"
DAEMON_SOCKET = MACOS_DAEMON_SOCKET if _IS_MACOS else LINUX_DAEMON_SOCKET
HELPER_UNAVAILABLE_MESSAGE = (
    "The macOS VPN helper is unavailable. Install or reinstall the macOS package, "
    "then try again. Administrator approval is only required during installation."
    if _IS_MACOS
    else "The Linux VPN helper is unavailable. Restart ms-sso-openconnect-daemon "
    "or reinstall the package, then try again."
)
HELPER_OUTDATED_MESSAGE = (
    "The installed macOS VPN helper needs an update. Install the latest macOS "
    "package, then try again. Administrator approval is only required during installation."
    if _IS_MACOS
    else "The installed Linux VPN helper needs an update. Upgrade the package and "
    "restart ms-sso-openconnect-daemon, then try again."
)
HELPER_INVALID_PARAMS_MESSAGE = (
    "The macOS VPN helper rejected the connection settings. "
    "Check the server address, protocol and authentication settings."
    if _IS_MACOS
    else "The Linux VPN helper rejected the connection settings. "
    "Check the server address, protocol and authentication settings."
)
SAFE_INVALID_PARAM_REASONS = frozenset({
    "Unsupported connection option",
    "Invalid VPN address",
    "Unsupported VPN protocol",
    "Invalid no_dtls option",
    "Invalid GlobalProtect authentication interface",
    "Invalid GlobalProtect cookie group",
    "VPN authentication returned no cookies",
    "Invalid cookie name",
    "Invalid cookie value",
    "GlobalProtect authentication returned no usable cookie",
    "AnyConnect authentication returned no usable cookies",
})


def _connection_error(result: dict) -> VPNConnectionError:
    """Use known diagnostics rather than reflecting possible credentials in output."""
    code = result.get("error_code")
    if not isinstance(code, str) or code not in CONNECTION_ERRORS:
        return VPNConnectionError(
            "The VPN helper could not establish the connection. Check the connection settings "
            "and try again.",
            error_code="connection_failed",
        )
    message = CONNECTION_ERRORS[code]
    exit_status = result.get("exit_status")
    if code == "openconnect_exit" and type(exit_status) is int:
        message += f" (exit status {exit_status})"
    retryable = result.get("retryable") is True and code in RETRYABLE_ERROR_CODES
    return VPNConnectionError(message, retryable=retryable, error_code=code)


class MacOSHelperUnavailable(RuntimeError):
    """The installed privileged helper could not complete an IPC request."""


HelperUnavailableError = MacOSHelperUnavailable


class VPNBackend(SharedBackendMixin):
    """Shared account handling and unified helper-daemon VPN lifecycle."""

    def _socket_path(self) -> str:
        if _IS_MACOS:
            return os.environ.get("MS_SSO_DAEMON_SOCKET", DAEMON_SOCKET)
        return os.environ.get(
            "MS_SSO_LINUX_DAEMON_SOCKET",
            os.environ.get("MS_SSO_DAEMON_SOCKET", DAEMON_SOCKET),
        )

    def _daemon_request(self, method: str, params: Optional[dict] = None) -> dict:
        """Exchange one bounded, newline-delimited JSON-RPC message."""
        try:
            return core_daemon_request(
                method,
                params,
                socket_path=self._socket_path(),
                connect_timeout=60 if _IS_MACOS else 75,
            )
        except (OSError, ValueError, TypeError) as exc:
            raise MacOSHelperUnavailable(HELPER_UNAVAILABLE_MESSAGE) from exc

    def _daemon_result(self, method: str, params: Optional[dict] = None) -> dict:
        response = self._daemon_request(method, params)
        result = response.get("result") if isinstance(response, dict) else None
        error = response.get("error") if isinstance(response, dict) else None
        if isinstance(error, dict) and error.get("code") == -32602:
            raw_reason = error.get("message")
            message = HELPER_INVALID_PARAMS_MESSAGE
            if isinstance(raw_reason, str) and raw_reason in SAFE_INVALID_PARAM_REASONS:
                message = f"{HELPER_INVALID_PARAMS_MESSAGE} ({raw_reason})"
            raise VPNConnectionError(
                message,
                error_code="invalid_params",
            )
        if (
            not isinstance(response, dict)
            or "error" in response
            or not isinstance(result, dict)
            or "error" in result
        ):
            raise MacOSHelperUnavailable(HELPER_UNAVAILABLE_MESSAGE)
        return result

    def ensure_helper_available(self) -> None:
        """Fail before sign-in if the installed helper is unavailable or outdated."""
        result = self._daemon_result("ping")
        if result.get("pong") is not True:
            raise MacOSHelperUnavailable(HELPER_UNAVAILABLE_MESSAGE)
        version = parse_version(result.get("version"))
        if version is None or version < MIN_HELPER_VERSION:
            raise MacOSHelperUnavailable(HELPER_OUTDATED_MESSAGE)

    def uses_helper_daemon(self) -> bool:
        """Return True when VPN operations should use the privileged helper daemon."""
        if _IS_MACOS:
            # Respect tests that patch sys.platform='linux' against a macOS backend.
            return sys.platform == "darwin"
        if daemon_disabled():
            return False
        if not os.path.exists(self._socket_path()):
            return False
        try:
            result = self._daemon_result("ping")
        except (MacOSHelperUnavailable, VPNConnectionError):
            return False
        version = parse_version(result.get("version"))
        return result.get("pong") is True and version is not None and version >= MIN_HELPER_VERSION

    def _connect_via_helper(
        self,
        address: str,
        protocol: str,
        cookies: dict,
        no_dtls: bool = False,
        username: Optional[str] = None,
        connection_name: Optional[str] = None,
        cached_usergroup: Optional[str] = None,
        gp_auth_interface: str = "portal",
        gp_os_version: Optional[str] = None,
        cancel_callback: Optional[Callable[[], bool]] = None,
        verify_helper: bool = True,
    ) -> bool:
        """Connect through the installed helper without requesting interactive admin access."""
        cancelled = cancel_callback or (lambda: False)
        if cancelled():
            raise _connection_error({"error_code": "connection_cancelled"})
        if verify_helper:
            self.ensure_helper_available()
        if cancelled():
            raise _connection_error({"error_code": "connection_cancelled"})
        result = self._daemon_result("connect", {
            "address": address,
            "protocol": protocol,
            "cookies": cookies,
            "no_dtls": no_dtls,
            "username": username,
            "connection_name": connection_name,
            "cached_usergroup": cached_usergroup,
            "gp_auth_interface": gp_auth_interface,
            "gp_os_version": gp_os_version,
        })
        if not isinstance(result.get("success"), bool):
            raise MacOSHelperUnavailable(HELPER_UNAVAILABLE_MESSAGE)
        if not result["success"]:
            raise _connection_error(result)
        store_returned_portal_cookie(
            result,
            protocol=protocol,
            gp_auth_interface=gp_auth_interface,
            connection_name=connection_name,
            cookies=cookies,
            username=username,
            store_cookies_fn=self.store_cookies,
        )
        if cancelled():
            # Disconnect may have arrived before this request reached the
            # helper. Clean up only after it accepted our connection; a
            # rejected request must never disconnect another session.
            self._disconnect_via_helper()
            raise _connection_error({"error_code": "connection_cancelled"})
        return result["success"]

    def _disconnect_via_helper(self, force: bool = False) -> bool:
        """Ask the helper to gracefully stop only its own VPN process."""
        result = self._daemon_result("disconnect", {"force": force})
        if not isinstance(result.get("success"), bool):
            raise MacOSHelperUnavailable(HELPER_UNAVAILABLE_MESSAGE)
        if not result["success"]:
            raise _connection_error(result)
        if result["success"]:
            # Stopping OpenConnect logs the VPN session off at the gateway;
            # clear invalidated cached cookies so the next connect re-authenticates cleanly.
            if force:
                self.clear_stored_cookies()
            else:
                active = self.get_active_connection()
                if active:
                    self.clear_stored_cookies(active)
        return result["success"]

    def _is_connected_via_helper(self, require_helper: bool = False) -> bool:
        """Poll quietly for the tray, or fail an active session on helper loss."""
        try:
            result = self._daemon_result("status")
            if not isinstance(result.get("connected"), bool):
                raise MacOSHelperUnavailable(HELPER_UNAVAILABLE_MESSAGE)
            return result["connected"]
        except (MacOSHelperUnavailable, VPNConnectionError):
            if require_helper:
                raise
            return False

    def connect_vpn(
        self,
        address: str,
        protocol: str,
        cookies: dict,
        no_dtls: bool = False,
        username: Optional[str] = None,
        allow_fallback: bool = False,
        connection_name: Optional[str] = None,
        cached_usergroup: Optional[str] = None,
        gp_auth_interface: str = "portal",
        gp_os_version: Optional[str] = None,
        cancel_callback: Optional[Callable[[], bool]] = None,
        require_helper: bool = False,
        **options,
    ) -> bool:
        if _IS_MACOS or require_helper or self.uses_helper_daemon():
            return self._connect_via_helper(
                address=address,
                protocol=protocol,
                cookies=cookies,
                no_dtls=no_dtls,
                username=username,
                connection_name=connection_name,
                cached_usergroup=cached_usergroup,
                gp_auth_interface=gp_auth_interface,
                gp_os_version=gp_os_version,
                cancel_callback=cancel_callback,
                verify_helper=_IS_MACOS or require_helper,
            )
        return core_connect_vpn(
            address,
            protocol,
            cookies,
            no_dtls,
            username,
            allow_fallback,
            connection_name,
            cached_usergroup,
            use_pkexec=True,
            gp_auth_interface=gp_auth_interface,
            gp_os_version=gp_os_version,
            cancel_callback=cancel_callback,
            **options,
        )

    def disconnect(self, force: bool = False) -> bool:
        if _IS_MACOS or self.uses_helper_daemon():
            return self._disconnect_via_helper(force=force)
        from core.connect import disconnect
        return disconnect(force=force, use_pkexec=True)

    def cleanup_stale_route(self, address: str) -> int:
        """Ask the privileged helper to prune an orphaned off-subnet host route."""
        if not (_IS_MACOS or self.uses_helper_daemon()):
            return 0
        try:
            result = self._daemon_result("cleanup_stale_route", {"address": address})
            removed = result.get("removed", 0)
            return removed if isinstance(removed, int) else 0
        except (MacOSHelperUnavailable, VPNConnectionError):
            return 0

    def is_connected(self, require_helper: bool = False) -> bool:
        if _IS_MACOS or require_helper:
            return self._is_connected_via_helper(require_helper=require_helper)
        if self.uses_helper_daemon():
            return self._is_connected_via_helper(require_helper=False)
        from core.connect import is_connected
        return is_connected()
