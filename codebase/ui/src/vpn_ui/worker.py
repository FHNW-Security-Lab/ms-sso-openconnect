"""Cancellable workers with session-local, bounded reconnect intent."""

import json
import os
import re
import socket
import sys
import threading
import time
from typing import Optional, TYPE_CHECKING
from urllib.parse import quote, quote_plus, urlsplit

from PyQt6.QtCore import QObject, QThread, pyqtSignal
from vpn_ui.backend.base import VPNConnectionError

if TYPE_CHECKING:
    from vpn_ui.backend.base import VPNBackendProtocol


def sanitize_failure(message, secrets=(), limit=300):
    """Keep a useful headline without authentication URLs or secret values."""
    text = next((line.strip() for line in str(message).splitlines() if line.strip()),
                "The operation did not complete")
    text = re.sub(r"[\x00-\x1f\x7f]", " ", text)

    def safe_url(match):
        try:
            url = urlsplit(match.group())
            host = url.hostname
            if not host:
                return "[redacted URL]"
            if ":" in host:
                host = f"[{host}]"
            authority = host + (f":{url.port}" if url.port else "")
            suffix = "?[redacted]" if url.query or url.fragment else ""
            return f"{url.scheme}://{authority}{url.path}{suffix}"
        except ValueError:
            return "[redacted URL]"

    text = re.sub(r"https?://[^\s<>\"']+", safe_url, text, flags=re.IGNORECASE)
    text = re.sub(r"\b(?:set-cookie|cookie|authorization)\s*:\s*.*",
                  "[redacted authentication header]", text, flags=re.IGNORECASE)
    text = re.sub(
        r"([\"']?(?:password|passwd|pwd|access_token|id_token|refresh_token|token|secret|"
        r"samlresponse|prelogin-cookie|portal-userauthcookie|webvpn|webvpnc|otp|totp)"
        r"[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
        r"\1[redacted]", text, flags=re.IGNORECASE,
    )
    text = re.sub(r"\b(?:Bearer|Basic)\s+\S+", "[redacted authorization]", text,
                  flags=re.IGNORECASE)
    text = re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
                  "[redacted token]", text)
    variants = set()
    for secret in secrets:
        if isinstance(secret, str) and secret.strip():
            variants.update((secret, json.dumps(secret)[1:-1], quote(secret, safe=""),
                             quote_plus(secret, safe="")))
    for secret in sorted(variants, key=len, reverse=True):
        text = text.replace(secret, "[redacted]")
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def _bounded_env(name, default, lower, upper):
    try:
        return max(lower, min(upper, int(os.environ.get(name, str(default)))))
    except ValueError:
        return default


_OFFLINE_ERROR_MARKERS = (
    "err_address_invalid",
    "err_internet_disconnected",
    "err_name_not_resolved",
    "err_network_changed",
    "err_network_io_suspended",
    "err_address_unreachable",
    "can't assign requested address",
    "cannot assign requested address",
    "temporary failure in name resolution",
    "nodename nor servname",
    "network is unreachable",
    "no route to host",
)

_STALE_ROUTE_ERROR_MARKERS = (
    "err_address_invalid",
    "err_address_unreachable",
    "can't assign requested address",
    "cannot assign requested address",
    "no route to host",
    "network is unreachable",
)


def _is_offline_error(message: str) -> bool:
    text = str(message or "").lower()
    return any(marker in text for marker in _OFFLINE_ERROR_MARKERS)


def _is_stale_route_error(message: str) -> bool:
    text = str(message or "").lower()
    return any(marker in text for marker in _STALE_ROUTE_ERROR_MARKERS)


def _vpn_host_from_address(address: str) -> Optional[str]:
    text = (address or "").strip()
    if not text:
        return None
    try:
        parsed = urlsplit(text if "://" in text else f"https://{text}")
        return parsed.hostname
    except ValueError:
        return None


def _vpn_host_reachable(host: Optional[str]) -> bool:
    if not host:
        return True
    try:
        socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        return True
    except OSError:
        return False


def _uses_helper_daemon(backend) -> bool:
    """Return True when the backend uses the non-blocking privileged helper daemon."""
    if sys.platform == "darwin":
        return True
    probe = getattr(backend, "uses_helper_daemon", None)
    return callable(probe) and probe() is True


class VPNConnectWorker(QObject):
    started = pyqtSignal()
    connected = pyqtSignal(str)
    number_match = pyqtSignal(str)
    progress = pyqtSignal(str)
    finished = pyqtSignal(bool, str)
    error = pyqtSignal(str)

    def __init__(self, backend, connection_name, visible=False, debug=False,
                 no_cache=False, no_dtls=False, single_attempt=False,
                 monitor_existing=False):
        super().__init__()
        self.backend = backend
        self.connection_name = connection_name
        self.visible = visible
        self.debug = debug
        self.no_cache = no_cache
        self.no_dtls = no_dtls
        self.single_attempt = single_attempt
        self.monitor_existing = monitor_existing
        self._cancelled = threading.Event()
        self._cancel_force = False
        self._diagnostic_secrets = set()

    def _safe_error(self, message):
        return sanitize_failure(message, self._diagnostic_secrets)

    def _remember_cookie_secrets(self, cookies):
        if isinstance(cookies, dict):
            # Skip short non-secret flag cookies (e.g. Cisco's webvpnlogin=1)
            # so digits in progress messages like "in 10s" are not redacted.
            self._diagnostic_secrets.update(
                value for value in cookies.values()
                if isinstance(value, str) and len(value.strip()) >= 4
            )

    def cancel(self, force=False):
        self._cancel_force = force
        self._cancelled.set()

    def _show_number(self, number):
        if self._cancelled.is_set():
            return False
        self.number_match.emit(number)
        return True

    def _connected(self, name):
        self._connected_at = time.monotonic()
        self.connected.emit(name)

    def _auth_progress(self, event):
        text = event.lower()
        # Avoid misclassifying low-level diagnostic telemetry (which includes "otp=0")
        # as active TOTP entry in the tray progress label.
        if text.startswith(("password-transition-evidence", "transport-evidence")):
            self.progress.emit(f"auth-trace:{event}")
            return
        if "clean" in text or "recovery" in text:
            message = "Recovering sign-in with a clean browser session..."
        elif "totp" in text or "otp" in text:
            message = "Completing verification-code authentication..."
        elif "password" in text or "credential" in text:
            message = "Completing Microsoft sign-in..."
        elif "push" in text or "number" in text:
            message = "Waiting for Microsoft Authenticator approval..."
        else:
            message = "Waiting for VPN sign-in to complete..."
        self.progress.emit(message)

    def run(self):
        self.started.emit()
        try:
            self._run_session()
        except Exception as exc:
            if self._cancelled.is_set():
                self.finished.emit(False, "Cancelled")
            else:
                message = self._safe_error(exc)
                self.error.emit(message)
                self.finished.emit(False, message)

    def _run_session(self):
        from core import SamlSensitiveActionError
        config = self.backend.get_config(self.connection_name)
        if not config:
            self.finished.emit(False, f"Connection '{self.connection_name}' not found")
            return
        name, address, protocol, username, password, totp_secret = config
        address = (address or "").strip()
        self._diagnostic_secrets.update(value for value in (password, totp_secret)
                                        if isinstance(value, str) and value)
        options = self.backend.get_connection(name) or {}
        gp_interface = (options.get("gp_auth_interface") or "portal").strip().lower()
        if gp_interface not in ("portal", "gateway"):
            gp_interface = "portal"
        attempts = _bounded_env("MS_SSO_RECONNECT_MAX_ATTEMPTS", 0, 0, 1000)
        delay = _bounded_env("MS_SSO_RECONNECT_DELAY_SECONDS", 5, 0, 300)
        auto_reconnect = options.get("auto_reconnect", True) and not self.single_attempt
        if not auto_reconnect:
            attempts = 1
        cached = None if self.no_cache else self.backend.get_stored_cookies(name)
        if cached:
            self._remember_cookie_secrets(cached[0])
        # A direct gateway prelogin cookie is a single-use artifact.
        if protocol == "gp" and (gp_interface == "gateway" or not cached
                                 or not cached[0].get("portal-userauthcookie")):
            cached = None
        attempt = 0
        last_connection_error = None
        first_auth_failure = None
        offline_failure = False
        vpn_host = _vpn_host_from_address(address)
        self._connected_at = None
        use_helper = _uses_helper_daemon(self.backend)
        if self.monitor_existing and use_helper:
            self._connected_at = time.monotonic()
            while (self.backend.is_connected(require_helper=True)
                   and not self._cancelled.wait(1)):
                pass
            if self._cancelled.is_set():
                self.finished.emit(False, "Disconnected")
                return
            self.backend.clear_stored_cookies(name)
            cached = None
            if not auto_reconnect:
                self.finished.emit(False, "Disconnected")
                return
            self.progress.emit(f"Connection lost or expired. Reconnecting in {delay}s...")
            if self._cancelled.wait(delay):
                self.finished.emit(False, "Cancelled")
                return
        while not attempts or attempt < attempts:
            if self._cancelled.is_set():
                break
            if attempt:
                if offline_failure and auto_reconnect and not attempts:
                    # Wait lightly for DNS/network recovery after sleep/wake or outage
                    # instead of launching Chromium while offline or sleeping 300s after Wi-Fi returns.
                    if self._cancelled.wait(min(delay, 5)):
                        break
                    announced_wait = False
                    while not self._cancelled.is_set() and not _vpn_host_reachable(vpn_host):
                        if not announced_wait:
                            self.progress.emit("Waiting for network to return before reconnecting...")
                            announced_wait = True
                        if self._cancelled.wait(2):
                            break
                    if self._cancelled.is_set():
                        break
                    if announced_wait and self._cancelled.wait(1):
                        break
                    offline_failure = False
                else:
                    wait = min(300, delay * (2 ** min(attempt - 1, 10)))
                    budget = f"/{attempts}" if attempts else ""
                    message = f"Connection lost or expired. Reconnecting ({attempt + 1}{budget}) in {wait}s..."
                    retry_failure = first_auth_failure or last_connection_error
                    if retry_failure:
                        message += f" {retry_failure}"
                    self.progress.emit(self._safe_error(message))
                    if self._cancelled.wait(wait):
                        break
            candidates = [cached, None] if cached else [None]
            cached = None
            for candidate in candidates:
                if self._cancelled.is_set():
                    break
                if use_helper:
                    # Installation authorizes the helper once. Never start sign-in or
                    # replay authentication when that helper needs attention.
                    self.backend.ensure_helper_available()
                    if self._cancelled.is_set():
                        break
                if candidate:
                    cookies, group = candidate
                    self.progress.emit("Trying saved session...")
                else:
                    self.progress.emit(f"Authenticating to {name}...")
                    auth_ok = False
                    for auth_try in range(2):
                        try:
                            cookies = self.backend.do_saml_auth(
                                vpn_server=address, username=username, password=password,
                                totp_secret=totp_secret, protocol=protocol, headless=not self.visible,
                                debug=self.debug, gp_auth_interface=gp_interface,
                                gp_os_version=options.get("gp_os_version") or None,
                                mfa_preference=options.get("mfa_preference", "auto"),
                                cancel_callback=self._cancelled.is_set,
                                progress_callback=self._auth_progress,
                                number_match_callback=self._show_number,
                            )
                            auth_ok = True
                            break
                        except SamlSensitiveActionError:
                            # A credential may already have been dispatched.
                            raise
                        except Exception as exc:
                            exc_text = str(exc)
                            offline_failure = _is_offline_error(exc_text)
                            if auth_try == 0 and _is_stale_route_error(exc_text):
                                prune = getattr(self.backend, "cleanup_stale_route", None)
                                if callable(prune):
                                    try:
                                        removed = prune(address)
                                    except Exception:
                                        removed = 0
                                    if isinstance(removed, int) and removed > 0:
                                        offline_failure = False
                                        self.progress.emit("Cleared stale VPN route after network change; retrying...")
                                        if self._cancelled.is_set():
                                            break
                                        continue
                            message = self._safe_error(f"Sign-in unavailable: {exc}")
                            if first_auth_failure is None:
                                first_auth_failure = message
                            self.progress.emit(message)
                            break
                    if not auth_ok:
                        break
                    offline_failure = False
                    group = None
                    if self._cancelled.is_set():
                        break
                    if not cookies:
                        raise RuntimeError("Authentication did not complete. Reconnect to try again.")
                    self._remember_cookie_secrets(cookies)
                    if protocol != "gp":
                        self.backend.store_cookies(name, cookies)
                self.progress.emit(f"Establishing VPN tunnel to {name}...")
                kwargs = dict(address=address, protocol=protocol, cookies=cookies,
                              no_dtls=self.no_dtls, username=username, allow_fallback=True,
                              connection_name=name, cached_usergroup=group,
                              gp_auth_interface=gp_interface,
                              gp_os_version=options.get("gp_os_version") or None,
                              cancel_callback=self._cancelled.is_set)
                if not use_helper:
                    kwargs.update(disconnect_force_callback=lambda: self._cancel_force,
                                  connected_callback=lambda: self._connected(name),
                                  progress_callback=self.progress.emit)
                elif sys.platform != "darwin":
                    kwargs["require_helper"] = True
                try:
                    stopped = self.backend.connect_vpn(**kwargs)
                except VPNConnectionError as exc:
                    if not exc.retryable:
                        if candidate is not None and exc.error_code == "invalid_params":
                            self.backend.clear_stored_cookies(name)
                            stopped = False
                        else:
                            raise
                    else:
                        last_connection_error = self._safe_error(exc)
                        self.progress.emit(last_connection_error)
                        stopped = False
                if use_helper and stopped:
                    last_connection_error = None
                    first_auth_failure = None
                    self._connected(name)
                    while (self.backend.is_connected(require_helper=True)
                           and not self._cancelled.wait(1)):
                        pass
                    stopped = self._cancelled.is_set()
                if stopped or self._cancelled.is_set():
                    self.finished.emit(False, "Disconnected")
                    return
                self.backend.clear_stored_cookies(name)
            # A stable established session starts a new bounded recovery budget.
            if (auto_reconnect and self._connected_at is not None
                    and time.monotonic() - self._connected_at >= 60):
                attempt = 0
                self._connected_at = None
                if self._cancelled.wait(delay):
                    break
            else:
                attempt += 1
        message = f"VPN connection failed after {attempts} attempts"
        failure = first_auth_failure or last_connection_error
        if failure:
            message += f": {failure}"
        self.finished.emit(False, "Cancelled" if self._cancelled.is_set()
                           else self._safe_error(message))


class VPNDisconnectWorker(QObject):
    """Worker for VPN disconnection."""

    # Signals
    started = pyqtSignal()
    progress = pyqtSignal(str)
    finished = pyqtSignal(bool, str)
    error = pyqtSignal(str)

    def __init__(self, backend: "VPNBackendProtocol", force: bool = False):
        """Initialize disconnect worker.

        Args:
            backend: VPN backend instance
            force: If True, terminate session (SIGTERM).
                   If False, keep session alive with graceful SIGINT on Linux.
        """
        super().__init__()
        self.backend = backend
        self.force = force

    def run(self) -> None:
        """Execute the disconnect operation."""
        self.started.emit()
        self.progress.emit("Disconnecting...")

        try:
            success = self.backend.disconnect(self.force)
            if success:
                msg = "Disconnected (session terminated)" if self.force else "Disconnected"
                self.finished.emit(True, msg)
            else:
                self.finished.emit(False, "Failed to disconnect")
        except Exception as e:
            message = sanitize_failure(e)
            self.error.emit(message)
            self.finished.emit(False, message)


class VPNWorkerThread(QThread):
    """Thread wrapper for VPN workers."""

    # Forward signals from worker
    connected = pyqtSignal(str)
    number_match = pyqtSignal(str)
    started = pyqtSignal()
    progress = pyqtSignal(str)
    finished = pyqtSignal(bool, str)
    error = pyqtSignal(str)

    def __init__(self, worker: QObject):
        """Initialize the worker thread.

        Args:
            worker: Worker object (VPNConnectWorker or VPNDisconnectWorker)
        """
        super().__init__()
        self.worker = worker

        # Connect worker signals to thread signals
        if hasattr(self.worker, "connected"):
            self.worker.connected.connect(self.connected.emit)
            self.worker.number_match.connect(self.number_match.emit)
        self.worker.started.connect(self.started.emit)
        self.worker.progress.connect(self.progress.emit)
        self.worker.finished.connect(self._on_finished)
        self.worker.error.connect(self.error.emit)

        # Move worker to this thread
        self.worker.moveToThread(self)

    def _on_finished(self, success: bool, message: str) -> None:
        """Handle worker finished signal."""
        self.finished.emit(success, message)

    def run(self) -> None:
        """Run the worker."""
        self.worker.run()

    def cancel(self, force: bool = False) -> None:
        """Cancel the worker if possible."""
        if hasattr(self.worker, 'cancel'):
            self.worker.cancel(force=force)


def create_connect_thread(
    backend: "VPNBackendProtocol",
    connection_name: str,
    **kwargs
) -> VPNWorkerThread:
    """Create a connection worker thread.

    Args:
        backend: VPN backend instance
        connection_name: Name of the connection
        **kwargs: Additional arguments for VPNConnectWorker

    Returns:
        Configured VPNWorkerThread
    """
    worker = VPNConnectWorker(backend, connection_name, **kwargs)
    return VPNWorkerThread(worker)


def create_disconnect_thread(
    backend: "VPNBackendProtocol",
    force: bool = False
) -> VPNWorkerThread:
    """Create a disconnect worker thread.

    Args:
        backend: VPN backend instance
        force: If True, terminate the session

    Returns:
        Configured VPNWorkerThread
    """
    worker = VPNDisconnectWorker(backend, force)
    return VPNWorkerThread(worker)
