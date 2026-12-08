#!/usr/bin/env python3
"""Privileged Linux VPN helper daemon for passwordless VPN connections.

Runs under systemd as root and uses the exact same shared JSON-RPC 2.0 daemon
engine (`codebase/core/daemon_server.py`) as the macOS LaunchDaemon, with a
thin Linux adapter for SO_PEERCRED caller-UID enforcement, per-session tun
interfaces (`msso<hex>`), and `ip -j addr` tunnel readiness checks.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import uuid
from typing import Optional


def _ensure_daemon_server_path() -> None:
    try:
        import daemon_server  # noqa: F401
        return
    except ImportError:
        pass
    resolved = Path(__file__).resolve()
    candidates = [
        resolved.parent,
        Path("/opt/ms-sso-openconnect-ui/core"),
        Path("/usr/share/ms-sso-openconnect/core"),
        Path("/usr/lib/ms-sso-openconnect/core"),
    ]
    if len(resolved.parents) > 3:
        candidates.append(resolved.parents[3] / "codebase" / "core")
    for candidate in candidates:
        if (candidate / "daemon_server.py").is_file():
            path_str = str(candidate)
            if path_str not in sys.path:
                sys.path.append(path_str)
            return


_ensure_daemon_server_path()

import daemon_server  # noqa: E402
from daemon_server import (  # noqa: E402
    BaseVPNDaemon,
    CALLER_UID,
    DAEMON_VERSION,
    MAX_MESSAGE_BYTES,
    RPCError,
    _text,
    build_cookie_input as _cookie_input,
    private_input as _private_input,
    validate_connect_params as _validate_connect,
)

SOCKET_PATH = "/run/ms-sso-openconnect/daemon.sock"
PID_FILE = "/run/ms-sso-openconnect/daemon.pid"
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
    sibling = Path(__file__).resolve().parent / "ms-sso-openconnect-gp-hipreport"
    for path in (str(sibling), *HIP_WRAPPER_PATHS):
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


class LinuxVPNDaemon(BaseVPNDaemon):
    """Linux privileged VPN helper with SO_PEERCRED owner isolation."""

    SOCKET_PATH = SOCKET_PATH
    PID_FILE = PID_FILE
    CONNECT_TIMEOUT = CONNECT_TIMEOUT
    DISCONNECT_TIMEOUT = 15
    POLL_INTERVAL = 0.15
    DEAD_TUNNEL_GRACE_SECONDS = 15.0
    STARTUP_LABEL = "Linux VPN helper"

    def __init__(self) -> None:
        super().__init__()
        self._interface: Optional[str] = None
        self._owner_uid: Optional[int] = None
        self._tunnel_lost_since: Optional[float] = None

    def _find_openconnect(self) -> Optional[str]:
        return find_openconnect()

    def _connect_timeout(self) -> float:
        return CONNECT_TIMEOUT

    def _get_caller_uid(self, writer) -> Optional[int]:
        return _peer_uid(writer)

    def _configure_platform_command(
        self,
        cmd: list[str],
        env: dict[str, str],
        protocol: str,
        params: dict,
        connect_ctx: dict,
    ) -> Optional[dict]:
        interface = "msso" + uuid.uuid4().hex[:10]
        connect_ctx["interface"] = interface
        cmd.extend(["--verbose", "--interface=" + interface])
        if protocol == "gp":
            gp_username = params["cookies"].get("saml-username") or params.get("username")
            connect_ctx["gp_username"] = gp_username
            cmd.extend(["--useragent=PAN GlobalProtect", "--os=linux-64"])
            if gp_username:
                cmd.append("--user=" + gp_username)
            hip_wrapper = find_hip_wrapper()
            if hip_wrapper:
                cmd.append("--csd-wrapper=" + hip_wrapper)
            gp_os = (params.get("gp_os_version") or "").strip()
            if gp_os and gp_os.lower() != "auto":
                env["MS_SSO_GP_OS_VERSION"] = gp_os
        return None

    async def _after_spawn(
        self,
        process: subprocess.Popen,
        protocol: str,
        connect_ctx: dict,
        output_thread,
        output_hints: set[str],
    ) -> Optional[dict]:
        self._interface = connect_ctx["interface"]
        self._owner_uid = CALLER_UID.get()
        return None

    async def _poll_readiness(self, ready, connect_ctx: dict) -> tuple[bool, Optional[dict]]:
        tunnel_up = await asyncio.to_thread(_tunnel_ready, connect_ctx["interface"])
        return tunnel_up, None

    def _build_connect_success(self, connect_ctx: dict, captured_portal: dict) -> dict:
        result: dict = {
            "success": True,
            "message": "Connected",
            "interface": connect_ctx["interface"],
        }
        if captured_portal.get("cookie"):
            result["portal_userauthcookie"] = captured_portal["cookie"]
            if connect_ctx.get("gp_username"):
                result["saml_username"] = connect_ctx["gp_username"]
        return result

    def _clear_owned_state(self) -> None:
        super()._clear_owned_state()
        self._interface = None
        self._owner_uid = None
        self._tunnel_lost_since = None

    async def _watch_tick_failed(self, process: subprocess.Popen) -> bool:
        if self._connecting or not self._interface:
            self._tunnel_lost_since = None
            return False
        if await asyncio.to_thread(_tunnel_ready, self._interface):
            self._tunnel_lost_since = None
            return False
        now = time.monotonic()
        if self._tunnel_lost_since is None:
            self._tunnel_lost_since = now
            return False
        if now - self._tunnel_lost_since >= self.DEAD_TUNNEL_GRACE_SECONDS:
            print(
                f"[Daemon] Linux tunnel interface {self._interface} stayed down "
                f"for {self.DEAD_TUNNEL_GRACE_SECONDS:.0f}s; stopping stale OpenConnect process",
                flush=True,
            )
            return True
        return False

    def _authorize_disconnect(self, caller_uid: Optional[int]) -> Optional[dict]:
        if (
            self._openconnect_proc
            and self._openconnect_proc.poll() is None
            and self._owner_uid is not None
            and caller_uid is not None
            and caller_uid not in {0, self._owner_uid}
        ):
            return {
                "success": False,
                "retryable": False,
                "error_code": "permission_denied",
                "message": "Active VPN connection is owned by another user",
            }
        return None

    def _disconnect_signal(self, force: bool) -> int:
        return signal.SIGTERM if force else signal.SIGINT

    async def _active_status(self, process: subprocess.Popen) -> dict:
        # Report connected while our owned OpenConnect process is established;
        # if the tun interface disappears permanently, _watch_tick_failed stops
        # the stale child cleanly so reconnect never collides with already_connected.
        connected = not self._connecting
        return {
            "connected": connected,
            "connecting": self._connecting,
            "connection_name": self._current_connection if connected else None,
            "interface": self._interface,
            "pid": process.pid,
        }

    def _inactive_status(self) -> dict:
        return {
            "connected": False,
            "connection_name": None,
            "interface": None,
            "pid": None,
        }


def check_helper(path: str = SOCKET_PATH) -> bool:
    """Nonprivileged installer/startup health check; never starts a server."""
    return daemon_server.check_helper(path, expected_version=DAEMON_VERSION)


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
