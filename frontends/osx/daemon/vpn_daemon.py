#!/usr/bin/env python3
"""Installed macOS VPN helper; only installation needs administrator approval.

Uses the shared stdlib-only JSON-RPC daemon engine (`codebase/core/daemon_server.py`)
with a thin macOS adapter for LaunchDaemon network policy verification and
Apple HIP reporting. Has no dependency on UI or Playwright Python modules.
"""

from __future__ import annotations

import argparse
import asyncio
import html
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Optional

import network_policy


def _ensure_daemon_server_path() -> None:
    try:
        import daemon_server  # noqa: F401
        return
    except ImportError:
        pass
    resolved = Path(__file__).resolve()
    candidates = [resolved.parent]
    if len(resolved.parents) > 3:
        candidates.append(resolved.parents[3] / "codebase" / "core")
    for candidate in candidates:
        if (candidate / "daemon_server.py").is_file():
            path_str = str(candidate)
            if path_str not in sys.path:
                # Append (never insert at 0) to keep callers' sys.path[0] intact.
                sys.path.append(path_str)
            return


_ensure_daemon_server_path()

import daemon_server  # noqa: E402
from daemon_server import (  # noqa: E402
    BaseVPNDaemon,
    DAEMON_VERSION,
    MAX_MESSAGE_BYTES,
    RPCError,
    _text,
    build_cookie_input as _cookie_input,
    validate_connect_params as _validate_connect,
)

SOCKET_PATH = "/var/run/ms-sso-openconnect/daemon.sock"
PID_FILE = "/var/run/ms-sso-openconnect/daemon.pid"
CONNECT_TIMEOUT = 45
HIP_WRAPPER_PATH = "/Library/PrivilegedHelperTools/ms-sso-openconnect/ms-sso-hip-report"
NETWORK_WRAPPER_PATH = "/Library/PrivilegedHelperTools/ms-sso-openconnect/ms-sso-vpnc-script"
OPENCONNECT_PATHS = [
    "/opt/homebrew/bin/openconnect",
    "/usr/local/bin/openconnect",
    "/usr/bin/openconnect",
]


def find_openconnect() -> Optional[str]:
    for path in OPENCONNECT_PATHS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def find_base_hipreport() -> Optional[str]:
    for path in (
        "/opt/homebrew/opt/openconnect/libexec/openconnect/hipreport.sh",
        "/usr/local/opt/openconnect/libexec/openconnect/hipreport.sh",
        "/usr/local/libexec/openconnect/hipreport.sh",
        "/usr/local/lib/openconnect/hipreport.sh",
    ):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def run_hip_report(arguments) -> int:
    """Adapt OpenConnect's native Mac HIP report to the selected OS version."""
    base = find_base_hipreport()
    if not base:
        print("OpenConnect HIP report support is unavailable", file=sys.stderr)
        return 127
    try:
        result = subprocess.run(
            [base, *arguments],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        print("OpenConnect HIP report generation failed", file=sys.stderr)
        return 1
    if result.returncode:
        print("OpenConnect HIP report generation failed", file=sys.stderr)
        return result.returncode
    output = result.stdout
    version = (os.environ.get("MS_SSO_GP_OS_VERSION") or "").strip()
    if version and version.lower() != "auto":
        output = re.sub(
            r"<os>.*?</os>",
            lambda _: f"<os>{html.escape(version)}</os>",
            output,
            count=1,
            flags=re.DOTALL,
        )
    output = re.sub(
        r"<os-vendor>.*?</os-vendor>",
        "<os-vendor>Apple</os-vendor>",
        output,
        count=1,
        flags=re.DOTALL,
    )
    sys.stdout.write(output)
    return 0


class VPNDaemon(BaseVPNDaemon):
    """macOS privileged VPN helper with network_policy routing/DNS verification."""

    SOCKET_PATH = SOCKET_PATH
    PID_FILE = PID_FILE
    CONNECT_TIMEOUT = CONNECT_TIMEOUT
    DISCONNECT_TIMEOUT = 10
    POLL_INTERVAL = 0.1
    STARTUP_LABEL = "macOS VPN helper"

    def __init__(self) -> None:
        super().__init__()
        self._network_session: Optional[str] = None

    def _find_openconnect(self) -> Optional[str]:
        return find_openconnect()

    def _connect_timeout(self) -> float:
        return CONNECT_TIMEOUT

    @staticmethod
    def _network_error(code: str) -> dict:
        return {
            "success": False,
            # Transient route/gateway setup errors during sleep/wake or Wi-Fi roaming
            # are safe to retry once the child has been stopped and cleaned up;
            # failed cleanup remains non-retryable until network state is restored.
            "retryable": code == "network_setup_failed",
            "error_code": code,
            "message": "VPN network settings could not be safely applied or restored; reconnect or reinstall the macOS package",
        }

    def _configure_platform_command(
        self,
        cmd: list[str],
        env: dict[str, str],
        protocol: str,
        params: dict,
        connect_ctx: dict,
    ) -> Optional[dict]:
        if not os.access(NETWORK_WRAPPER_PATH, os.X_OK):
            return {
                "success": False,
                "retryable": False,
                "error_code": "network_support_missing",
                "message": "VPN network support is unavailable; reinstall the macOS package",
            }
        cmd.append("--script=" + NETWORK_WRAPPER_PATH)
        if protocol == "gp":
            username = params["cookies"].get("saml-username") or params.get("username")
            connect_ctx["gp_username"] = username
            cmd.extend(["--useragent=PAN GlobalProtect", "--os=mac-intel"])
            if not find_base_hipreport() or not os.access(HIP_WRAPPER_PATH, os.X_OK):
                return {
                    "success": False,
                    "retryable": False,
                    "error_code": "hip_support_missing",
                    "message": "OpenConnect HIP report support is unavailable; reinstall OpenConnect",
                }
            cmd.append("--csd-wrapper=" + HIP_WRAPPER_PATH)
            if username:
                cmd.append("--user=" + username)
            env["MS_SSO_GP_OS_VERSION"] = params.get("gp_os_version") or "auto"
        return None

    async def _cleanup_network(self) -> bool:
        if self._network_session:
            try:
                await asyncio.to_thread(network_policy.cleanup_session, self._network_session)
            except network_policy.NetworkPolicyError:
                return False
            self._network_session = None
        return True

    async def _before_spawn(self, env: dict[str, str], connect_ctx: dict) -> Optional[dict]:
        if not await self._cleanup_network():
            return self._network_error("network_cleanup_failed")
        try:
            self._network_session = await asyncio.to_thread(network_policy.new_session)
        except network_policy.NetworkPolicyError:
            return self._network_error("network_setup_failed")
        env["MS_SSO_NETWORK_SESSION"] = self._network_session
        return None

    async def _on_spawn_failed(self) -> None:
        await self._cleanup_network()

    async def _after_spawn(
        self,
        process: subprocess.Popen,
        protocol: str,
        connect_ctx: dict,
        output_thread,
        output_hints: set[str],
    ) -> Optional[dict]:
        try:
            await asyncio.to_thread(network_policy.bind_session, self._network_session, process.pid)
        except network_policy.NetworkPolicyError:
            code = process.poll()
            await self._stop_owned_process()
            if code is not None:
                output_thread.join(timeout=0.5)
                hint_text = ",".join(sorted(output_hints)) or "none"
                print(
                    f"[Daemon] OpenConnect exited during bind "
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
            print(f"[Daemon] Failed to bind network session (protocol={protocol})", flush=True)
            return self._network_error("network_setup_failed")
        return None

    async def _poll_readiness(self, ready, connect_ctx: dict) -> tuple[bool, Optional[dict]]:
        token = self._network_session
        protected = False
        try:
            # Policy inspection may wait for the script. Never prevent
            # Disconnect from signaling the child while these reads run.
            failed = await asyncio.to_thread(network_policy.session_failure, token)
            if ready.is_set() and not failed:
                protected = await asyncio.to_thread(network_policy.session_ready, token)
        except network_policy.NetworkPolicyError:
            failed = True
        if failed:
            return False, self._network_error("network_setup_failed")
        # OpenConnect prints Configured before its script and ignores script
        # failures. Wait for the verified ACK too.
        return protected, None

    def _build_connect_success(self, connect_ctx: dict, captured_portal: dict) -> dict:
        result = {"success": True, "message": "Connected"}
        if captured_portal.get("cookie"):
            result["portal_userauthcookie"] = captured_portal["cookie"]
            if connect_ctx.get("gp_username"):
                result["saml_username"] = connect_ctx["gp_username"]
        return result

    def _on_connect_timeout(self, ready, protocol: str, output_hints: set[str]) -> dict:
        if ready.is_set():
            print(f"[Daemon] Network policy verification timed out (protocol={protocol})", flush=True)
            return self._network_error("network_setup_failed")
        return super()._on_connect_timeout(ready, protocol, output_hints)

    async def _watch_tick_failed(self, process: subprocess.Popen) -> bool:
        token = self._network_session
        try:
            return bool(await asyncio.to_thread(network_policy.session_failure, token))
        except network_policy.NetworkPolicyError:
            return True

    def _allow_force_kill_after_timeout(self) -> bool:
        return True

    async def _ensure_network_restored(self) -> None:
        try:
            await asyncio.to_thread(network_policy.ensure_network_restored)
        except network_policy.NetworkPolicyError:
            pass

    async def _on_process_exited(self) -> None:
        self._clear_owned_state()
        if await self._cleanup_network():
            await self._ensure_network_restored()

    async def _cleanup_after_stop(self) -> Optional[dict]:
        if not await self._cleanup_network():
            return self._network_error("network_cleanup_failed")
        await self._ensure_network_restored()
        return None

    async def _cleanup_stale_state(self) -> None:
        await asyncio.to_thread(network_policy.cleanup_stale_sessions)

    async def _cleanup_stale_route(self, hostname: str) -> int:
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, hostname, None)
        except OSError:
            return 0
        addresses = sorted({info[4][0] for info in infos if info and info[4]})
        removed = 0
        for address in addresses:
            try:
                if await asyncio.to_thread(network_policy.prune_orphaned_host_route, address):
                    removed += 1
            except network_policy.NetworkPolicyError:
                pass
        if removed:
            print(f"[Daemon] Pruned {removed} orphaned VPN host route(s)", flush=True)
        return removed


def check_helper(path: str = SOCKET_PATH) -> bool:
    """Nonprivileged installer/startup health check; never starts a server."""
    return daemon_server.check_helper(path, expected_version=DAEMON_VERSION)


def main() -> int:
    if sys.argv[1:2] == ["--hip-report"]:
        return run_hip_report(sys.argv[2:])
    if sys.argv[1:] == ["--network-script"]:
        return network_policy.run_network_script()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check the installed helper without elevation")
    parser.add_argument("--version", action="version", version=DAEMON_VERSION)
    args = parser.parse_args()
    if args.check:
        return 0 if check_helper() else 1
    if os.geteuid() != 0:
        print("Error: Install the macOS package to start the VPN helper", file=sys.stderr)
        return 1
    asyncio.run(VPNDaemon().run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
