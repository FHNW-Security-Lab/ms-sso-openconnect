"""Cross-platform regressions for macOS CLI, Linux daemon/polkit, and Cisco AnyConnect."""

from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "codebase"), str(ROOT / "codebase/ui/src")]

from core import _connect_macos as mac_connect
from core import auth
from core import connect

LINUX_DAEMON_SPEC = importlib.util.spec_from_file_location(
    "linux_daemon_under_test", ROOT / "frontends/linux/daemon/vpn_daemon.py",
)
linux_daemon = importlib.util.module_from_spec(LINUX_DAEMON_SPEC)
LINUX_DAEMON_SPEC.loader.exec_module(linux_daemon)


class FakeProcess:
    def __init__(self, output: bytes = b"Configured as 10.0.0.1, with SSL connected\n", exit_status=None):
        self.stdout = io.BytesIO(output)
        self.exit_status = exit_status
        self.pid = 54321
        self.signals = []

    def poll(self):
        return self.exit_status

    def send_signal(self, signum):
        self.signals.append(signum)
        self.exit_status = 0

    def wait(self, timeout=None):
        return self.exit_status if self.exit_status is not None else 0


class MacOSCLIDaemonTests(unittest.TestCase):
    def test_macos_cli_uses_launchdaemon_without_sudo(self):
        responses = [
            {"jsonrpc": "2.0", "id": 1, "result": {"pong": True, "version": "1.3.0"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"success": True, "message": "Connected"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"connected": True, "connection_name": "FHNW"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"connected": False, "connection_name": None}},
        ]
        ready = Mock()
        with patch.object(mac_connect, "_daemon_request", side_effect=responses) as rpc, \
                patch.object(mac_connect.time, "sleep"), \
                patch("subprocess.Popen") as popen, \
                patch("subprocess.run") as run:
            intentional = mac_connect.connect_vpn(
                "vpn.example.test", "anyconnect", {"webvpn": "fixture-token"},
                connection_name="FHNW", connected_callback=ready,
            )
        self.assertFalse(intentional)
        ready.assert_called_once_with()
        popen.assert_not_called()
        run.assert_not_called()
        self.assertEqual([c.args[0] for c in rpc.call_args_list], ["ping", "connect", "status", "status"])

    def test_macos_cli_disconnect_uses_daemon_without_sudo_and_clears_cookies(self):
        responses = [
            {"jsonrpc": "2.0", "id": 1, "result": {"pong": True, "version": "1.3.0"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"connected": True, "connection_name": "FHNW"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"success": True, "message": "Disconnected"}},
        ]
        with patch.object(mac_connect, "_daemon_request", side_effect=responses), \
                patch.object(mac_connect, "clear_cookies") as clear, \
                patch("subprocess.run") as run:
            self.assertTrue(mac_connect.disconnect(force=False))
        clear.assert_called_once_with("FHNW")
        run.assert_not_called()

    def test_macos_cli_fallback_caches_sudo_and_filters_samlresponse_for_anyconnect(self):
        captured = {}
        proc = FakeProcess(exit_status=0)
        proc.returncode = 0

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["stdin"] = kwargs["stdin"].read()
            return proc

        with patch.object(mac_connect, "_daemon_available", return_value=False), \
                patch.object(mac_connect.os, "geteuid", return_value=501), \
                patch.object(mac_connect.subprocess, "run") as sudo_v, \
                patch.object(mac_connect.subprocess, "Popen", side_effect=fake_popen):
            intentional = mac_connect.connect_vpn(
                "vpn.example.test", "anyconnect",
                {"webvpn": "valid-session-token", "webvpnc": "meta", "SAMLResponse": "A" * 7000},
            )
        self.assertFalse(intentional)
        sudo_v.assert_called_once_with(["sudo", "-v"], check=True)
        self.assertEqual(captured["cmd"][0], "sudo")
        self.assertIn("--non-inter", captured["cmd"])
        self.assertIn("--config=/dev/stdin", captured["cmd"])
        self.assertEqual(captured["cmd"][-2:], ["--", "vpn.example.test"])
        self.assertIn(b"webvpn=valid-session-token", captured["stdin"])
        self.assertNotIn(b"SAMLResponse", captured["stdin"])


class LinuxDaemonAndConnectTests(unittest.IsolatedAsyncioTestCase):
    async def test_linux_daemon_connect_status_owner_enforcement_and_disconnect(self):
        daemon = linux_daemon.LinuxVPNDaemon()
        proc = FakeProcess(b"Connected\nportal-userauthcookie=renewed-cookie\n")
        captured = {}

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["payload"] = kwargs["stdin"].read()
            return proc

        with patch.object(linux_daemon, "find_openconnect", return_value="/usr/sbin/openconnect"), \
                patch.object(linux_daemon, "find_hip_wrapper", return_value="/usr/libexec/ms-sso-openconnect-gp-hipreport"), \
                patch.object(linux_daemon, "_tunnel_ready", return_value=True), \
                patch.object(linux_daemon.subprocess, "Popen", side_effect=fake_popen):
            res = await daemon._dispatch(
                "connect",
                {
                    "address": "vpn.example.test",
                    "protocol": "anyconnect",
                    "cookies": {"webvpn": "secret-token", "SAMLResponse": "ignored"},
                    "connection_name": "FHNW",
                },
                caller_uid=1000,
            )
            self.assertTrue(res["success"])
            self.assertEqual(captured["payload"], b"cookie=webvpn=secret-token\n")
            self.assertIn("--config=/dev/stdin", captured["cmd"])
            self.assertEqual(captured["cmd"][-2:], ["--", "vpn.example.test"])

            status = await daemon._dispatch("status", {}, caller_uid=1000)
            self.assertTrue(status["connected"])
            self.assertEqual(status["connection_name"], "FHNW")

            # Another non-root user cannot disconnect someone else's tunnel.
            denied = await daemon._dispatch("disconnect", {}, caller_uid=1001)
            self.assertFalse(denied["success"])
            self.assertEqual(denied["error_code"], "permission_denied")

            ok = await daemon._dispatch("disconnect", {"force": False}, caller_uid=1000)
            self.assertTrue(ok["success"])
            self.assertEqual(proc.signals, [signal.SIGINT])

    def test_linux_connect_uses_daemon_without_pkexec_when_available(self):
        responses = [
            {"jsonrpc": "2.0", "id": 1, "result": {"success": True, "message": "Connected"}},
            {"jsonrpc": "2.0", "id": 1, "result": {"connected": False}},
        ]
        ready = Mock()
        with patch.object(sys, "platform", "linux"), \
                patch.object(connect, "_linux_daemon_available", return_value=True), \
                patch.object(connect, "_linux_daemon_request", side_effect=responses), \
                patch.object(connect.time, "sleep"), \
                patch("subprocess.Popen") as popen, \
                patch("subprocess.run") as run:
            intentional = connect.connect_vpn(
                "vpn.example.test", "anyconnect", {"webvpn": "fixture"},
                use_pkexec=True, connected_callback=ready,
            )
        self.assertFalse(intentional)
        ready.assert_called_once_with()
        popen.assert_not_called()
        run.assert_not_called()

    def test_linux_pkexec_gp_default_avoids_env_wrapper_and_prefers_sbin(self):
        captured = {}

        class ShortProc:
            stdout = io.BytesIO(b"")
            def poll(self):
                return 0
            def wait(self, timeout=None):
                return 0

        def fake_popen(cmd, **kwargs):
            captured["cmd"] = cmd
            return ShortProc()

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(sys, "platform", "linux"), \
                patch.object(connect, "_linux_daemon_available", return_value=False), \
                patch.object(connect, "_state_dir", return_value=Path(tmp)), \
                patch.object(connect, "_owned_pids", return_value=[]), \
                patch.object(connect.os, "geteuid", return_value=1000), \
                patch.object(connect.os.path, "isfile", side_effect=lambda p: p == "/usr/sbin/openconnect"), \
                patch.object(connect.os, "access", return_value=True), \
                patch.object(connect, "get_gp_hip_report_wrapper", return_value="/usr/libexec/ms-sso-openconnect-gp-hipreport"), \
                patch.object(connect.subprocess, "Popen", side_effect=fake_popen):
            connect.connect_vpn(
                "vpn.example.test", "gp", {"prelogin-cookie": "secret"},
                use_pkexec=True, gp_os_version=None,
            )
        # Directly executes pkexec /usr/sbin/openconnect so org.openconnect.policy matches.
        self.assertEqual(captured["cmd"][:2], ["pkexec", "/usr/sbin/openconnect"])
        self.assertNotIn("/usr/bin/env", captured["cmd"])

    async def test_shared_daemon_engine_and_version_parity_across_macos_and_linux(self):
        macos_spec = importlib.util.spec_from_file_location(
            "macos_daemon_parity_check", ROOT / "frontends/osx/daemon/vpn_daemon.py",
        )
        macos_daemon = importlib.util.module_from_spec(macos_spec)
        sys.path.insert(0, str(ROOT / "frontends/osx/daemon"))
        try:
            macos_spec.loader.exec_module(macos_daemon)
        finally:
            sys.path.pop(0)

        self.assertEqual(macos_daemon.DAEMON_VERSION, linux_daemon.DAEMON_VERSION)
        self.assertEqual(linux_daemon.DAEMON_VERSION, "1.3.0")
        self.assertIs(macos_daemon.BaseVPNDaemon, linux_daemon.BaseVPNDaemon)
        self.assertTrue(issubclass(macos_daemon.VPNDaemon, macos_daemon.BaseVPNDaemon))
        self.assertTrue(issubclass(linux_daemon.LinuxVPNDaemon, linux_daemon.BaseVPNDaemon))

        # Verify both daemons run with bare stdlib Python (-S: no site-packages/venv).
        for script in (
            ROOT / "frontends/linux/daemon/vpn_daemon.py",
            ROOT / "frontends/osx/daemon/vpn_daemon.py",
        ):
            res = subprocess.run(
                [sys.executable, "-S", str(script), "--version"],
                capture_output=True, text=True, check=True, timeout=10,
            )
            self.assertEqual(res.stdout.strip(), "1.3.0")

    async def test_linux_daemon_socket_and_ui_backend_share_macos_nonblocking_flow(self):
        from vpn_ui.worker import VPNConnectWorker

        backend_spec = importlib.util.spec_from_file_location(
            "vpn_ui.platform._test_linux_unified_backend",
            ROOT / "codebase/ui/src/vpn_ui/platform/backend.py",
        )
        linux_backend_mod = importlib.util.module_from_spec(backend_spec)
        with patch.object(sys, "platform", "linux"):
            backend_spec.loader.exec_module(linux_backend_mod)

        with tempfile.TemporaryDirectory(prefix="msso-linux-", dir="/tmp") as td:
            sock_path = str(Path(td) / "daemon.sock")
            daemon = linux_daemon.LinuxVPNDaemon()
            await daemon._start_server(sock_path)
            try:
                self.assertTrue(await asyncio.to_thread(linux_daemon.check_helper, sock_path))

                proc = FakeProcess(b"Connected\nportal-userauthcookie=fresh-portal-token\n")
                backend = linux_backend_mod.VPNBackend()
                backend.get_config = Mock(
                    return_value=("WorkGP", "vpn.example.test", "gp", "alice@example.test", "pw", ""),
                )
                backend.get_connection = Mock(return_value={"gp_auth_interface": "portal", "auto_reconnect": False})
                backend.get_stored_cookies = Mock(return_value=None)
                backend.do_saml_auth = Mock(
                    return_value={"prelogin-cookie": "one-time-prelogin", "saml-username": "alice"},
                )
                backend.store_cookies = Mock(return_value=True)
                backend.clear_stored_cookies = Mock(return_value=True)
                backend.get_active_connection = Mock(return_value="WorkGP")

                from PyQt6.QtCore import Qt

                worker = VPNConnectWorker(backend, "WorkGP")
                connected_names = []
                errors = []
                finished = []
                worker.connected.connect(
                    lambda n: (connected_names.append(n), worker.cancel()),
                    Qt.ConnectionType.DirectConnection,
                )
                worker.error.connect(errors.append, Qt.ConnectionType.DirectConnection)
                worker.finished.connect(
                    lambda *args: finished.append(args),
                    Qt.ConnectionType.DirectConnection,
                )

                with patch.dict(os.environ, {
                    "MS_SSO_LINUX_DAEMON_SOCKET": sock_path,
                    "MS_SSO_RECONNECT_DELAY_SECONDS": "0",
                    "MS_SSO_RECONNECT_MAX_ATTEMPTS": "1",
                }), \
                        patch.object(sys, "platform", "linux"), \
                        patch.object(linux_daemon, "find_openconnect", return_value="/usr/sbin/openconnect"), \
                        patch.object(linux_daemon, "find_hip_wrapper", return_value=None), \
                        patch.object(linux_daemon, "_tunnel_ready", return_value=True), \
                        patch.object(linux_daemon.subprocess, "Popen", return_value=proc) as popen, \
                        patch.object(linux_backend_mod, "core_connect_vpn") as pkexec_fallback:
                    self.assertTrue(await asyncio.to_thread(backend.uses_helper_daemon))
                    await asyncio.to_thread(worker.run)
                    disconnected = await asyncio.to_thread(backend.disconnect, False)

                self.assertTrue(disconnected)
                self.assertEqual(connected_names, ["WorkGP"])
                self.assertEqual(errors, [])
                self.assertEqual(finished, [(False, "Disconnected")])
                pkexec_fallback.assert_not_called()
                self.assertEqual(popen.call_count, 1)
                self.assertEqual(proc.signals, [signal.SIGINT])
                backend.store_cookies.assert_called_once_with(
                    "WorkGP",
                    {"portal-userauthcookie": "fresh-portal-token", "saml-username": "alice"},
                    usergroup="portal:portal-userauthcookie",
                )
                backend.clear_stored_cookies.assert_called_once_with("WorkGP")
            finally:
                daemon._server.close()
                await daemon._server.wait_closed()

    def test_linux_worker_fails_closed_when_helper_dies_mid_session(self):
        from vpn_ui.worker import VPNConnectWorker

        backend_spec = importlib.util.spec_from_file_location(
            "vpn_ui.platform._test_linux_crash_backend",
            ROOT / "codebase/ui/src/vpn_ui/platform/backend.py",
        )
        linux_backend_mod = importlib.util.module_from_spec(backend_spec)
        with patch.object(sys, "platform", "linux"):
            backend_spec.loader.exec_module(linux_backend_mod)

        backend = linux_backend_mod.VPNBackend()
        backend.get_config = Mock(return_value=("Work", "vpn.example.test", "anyconnect", "fixture-user", "fixture-pass", ""))
        backend.get_connection = Mock(return_value={})
        backend.get_stored_cookies = Mock(return_value=None)
        backend.do_saml_auth = Mock(return_value={"webvpn": "fixture"})
        backend.store_cookies = Mock(return_value=True)
        backend.clear_stored_cookies = Mock(return_value=True)

        worker = VPNConnectWorker(backend, "Work")
        errors = []
        worker.error.connect(errors.append)

        health = {"result": {"pong": True, "version": "1.3.0"}}
        with patch.object(sys, "platform", "linux"), \
                patch.object(backend, "uses_helper_daemon", return_value=True), \
                patch.object(backend, "_daemon_request", side_effect=[
                    health,
                    health,
                    {"result": {"success": True, "message": "Connected"}},
                    linux_backend_mod.HelperUnavailableError("Linux helper offline"),
                ]) as rpc, \
                patch.object(linux_backend_mod, "core_connect_vpn") as pkexec_fallback:
            worker.run()

        self.assertEqual([c.args[0] for c in rpc.call_args_list], ["ping", "ping", "connect", "status"])
        pkexec_fallback.assert_not_called()
        backend.do_saml_auth.assert_called_once()
        self.assertEqual(errors, ["Linux helper offline"])

    async def test_status_synchronously_cleans_up_exited_process_before_reporting_disconnected(self):
        macos_spec = importlib.util.spec_from_file_location(
            "macos_daemon_status_cleanup_test", ROOT / "frontends/osx/daemon/vpn_daemon.py",
        )
        macos_daemon = importlib.util.module_from_spec(macos_spec)
        sys.path.insert(0, str(ROOT / "frontends/osx/daemon"))
        try:
            macos_spec.loader.exec_module(macos_daemon)
        finally:
            sys.path.pop(0)

        daemon = macos_daemon.VPNDaemon()
        proc = FakeProcess(exit_status=1)
        daemon._openconnect_proc = proc
        daemon._network_session = "b" * 32
        daemon._current_connection = "FHNW"

        with patch.object(macos_daemon.network_policy, "cleanup_session") as cleanup:
            status = await daemon._dispatch("status", {})

        self.assertFalse(status["connected"])
        cleanup.assert_called_once_with("b" * 32)
        self.assertIsNone(daemon._openconnect_proc)
        self.assertIsNone(daemon._network_session)

        # Transient network_setup_failed is retryable; network_cleanup_failed stays fail-closed.
        self.assertTrue(daemon._network_error("network_setup_failed")["retryable"])
        self.assertFalse(daemon._network_error("network_cleanup_failed")["retryable"])

    async def test_linux_daemon_stops_stale_process_after_dead_tunnel_grace_period(self):
        daemon = linux_daemon.LinuxVPNDaemon()
        proc = FakeProcess()
        daemon._openconnect_proc = proc
        daemon._interface = "msso0123456789"
        daemon._connecting = False
        daemon._current_connection = "Unibas"
        daemon.DEAD_TUNNEL_GRACE_SECONDS = 1.0

        now = [100.0]
        with patch.object(linux_daemon, "_tunnel_ready", return_value=False), \
                patch.object(linux_daemon.time, "monotonic", side_effect=lambda: now[0]):
            # First tick records loss timestamp without killing yet.
            self.assertFalse(await daemon._watch_tick_failed(proc))
            # Active status stays connected during brief flap so worker won't hit already_connected.
            status = await daemon._dispatch("status", {})
            self.assertTrue(status["connected"])
            # After grace period elapses with tunnel still down, watcher signals teardown.
            now[0] = 102.0
            self.assertTrue(await daemon._watch_tick_failed(proc))

    def test_worker_waits_for_network_recovery_and_does_not_redact_short_flag_cookies(self):
        from vpn_ui.worker import VPNConnectWorker
        import vpn_ui.worker as worker_mod

        backend = Mock()
        backend.get_config.return_value = ("FHNW", "vpn.fhnw.ch", "anyconnect", "alice", "fixture-password", "")
        backend.get_connection.return_value = {"auto_reconnect": True}
        backend.get_stored_cookies.return_value = ({"webvpnlogin": "1", "webvpn": "long-secret-cookie"}, None)
        backend.do_saml_auth.side_effect = [
            RuntimeError("Page.goto: net::ERR_ADDRESS_INVALID at https://vpn.fhnw.ch/+CSCOE+/saml/sp/login"),
            {"webvpn": "fresh-secret-cookie", "webvpnlogin": "1"},
        ]
        backend.connect_vpn.side_effect = [False, True]
        backend.is_connected.return_value = False
        backend.uses_helper_daemon.return_value = False

        worker = VPNConnectWorker(backend, "FHNW")
        progress = []
        worker.progress.connect(progress.append)
        worker._cancelled.wait = lambda _seconds: False

        # Host unreachable twice, then comes back online.
        reachability = iter([False, False, True])
        with patch.object(sys, "platform", "linux"), \
                patch.dict(os.environ, {"MS_SSO_RECONNECT_MAX_ATTEMPTS": "0", "MS_SSO_RECONNECT_DELAY_SECONDS": "5"}), \
                patch.object(worker_mod, "_vpn_host_reachable", side_effect=lambda _host: next(reachability)):
            worker.run()

        self.assertIn("Waiting for network to return before reconnecting...", progress)
        self.assertEqual(backend.do_saml_auth.call_count, 2)
        # Short flag cookie "1" must not corrupt digits in messages.
        self.assertEqual(worker._safe_error("Reconnecting in 10s"), "Reconnecting in 10s")
        self.assertNotIn("long-secret-cookie", worker._safe_error("leaked long-secret-cookie"))

    def test_worker_monitor_existing_supervises_running_tunnel_and_reconnects_on_drop(self):
        from vpn_ui.worker import VPNConnectWorker

        backend = Mock()
        backend.get_config.return_value = ("FHNW", "vpn.fhnw.ch", "anyconnect", "alice", "fixture-password", "")
        backend.get_connection.return_value = {"auto_reconnect": True}
        backend.get_stored_cookies.return_value = None
        backend.uses_helper_daemon.return_value = True
        backend.ensure_helper_available.return_value = None
        backend.do_saml_auth.return_value = {"webvpn": "renewed-token"}
        backend.connect_vpn.return_value = True
        # Existing tunnel stays up once, then drops; reconnected tunnel stays up until cancelled.
        connected_events = []
        worker = VPNConnectWorker(backend, "FHNW", monitor_existing=True)
        worker.connected.connect(lambda n: (connected_events.append(n), worker.cancel()))
        worker._cancelled.wait = lambda _seconds: worker._cancelled.is_set()
        backend.is_connected.side_effect = [True, False, True]

        with patch.object(sys, "platform", "linux"), \
                patch.dict(os.environ, {"MS_SSO_RECONNECT_MAX_ATTEMPTS": "0", "MS_SSO_RECONNECT_DELAY_SECONDS": "0"}):
            worker.run()

        backend.do_saml_auth.assert_called_once()
        backend.connect_vpn.assert_called_once()
        self.assertEqual(connected_events, ["FHNW"])

    async def test_macos_daemon_and_worker_self_heal_orphaned_host_route_on_err_address_invalid(self):
        from vpn_ui.worker import VPNConnectWorker

        macos_spec = importlib.util.spec_from_file_location(
            "macos_daemon_prune_route_test", ROOT / "frontends/osx/daemon/vpn_daemon.py",
        )
        macos_daemon = importlib.util.module_from_spec(macos_spec)
        sys.path.insert(0, str(ROOT / "frontends/osx/daemon"))
        try:
            macos_spec.loader.exec_module(macos_daemon)
        finally:
            sys.path.pop(0)

        daemon = macos_daemon.VPNDaemon()
        fake_addrinfo = [(2, 1, 6, "", ("147.86.3.240", 0))]
        with patch.object(macos_daemon.socket, "getaddrinfo", return_value=fake_addrinfo), \
                patch.object(macos_daemon.network_policy, "prune_orphaned_host_route", return_value=True) as prune:
            res = await daemon._dispatch("cleanup_stale_route", {"address": "vpn.fhnw.ch"})
        self.assertEqual(res, {"success": True, "removed": 1})
        prune.assert_called_once_with("147.86.3.240")

        # Worker invokes cleanup_stale_route when ERR_ADDRESS_INVALID or macOS Errno 49 hits
        # and retries immediately in-place even when auto_reconnect is disabled.
        for error_msg in (
            "Page.goto: net::ERR_ADDRESS_INVALID at https://vpn.fhnw.ch/+CSCOE+/saml/sp/login",
            "<urlopen error [Errno 49] Can't assign requested address>",
        ):
            with self.subTest(error_msg=error_msg):
                backend = Mock()
                backend.get_config.return_value = ("FHNW", "vpn.fhnw.ch", "anyconnect", "alice", "fixture-password", "")
                backend.get_connection.return_value = {"auto_reconnect": False}
                backend.get_stored_cookies.return_value = None
                backend.uses_helper_daemon.return_value = False
                backend.cleanup_stale_route.return_value = 1
                backend.do_saml_auth.side_effect = [
                    RuntimeError(error_msg),
                    {"webvpn": "fresh-token"},
                ]
                backend.connect_vpn.return_value = True

                worker = VPNConnectWorker(backend, "FHNW")
                progress = []
                worker.progress.connect(progress.append)
                worker._cancelled.wait = lambda _seconds: False
                with patch.object(sys, "platform", "linux"):
                    worker.run()

                backend.cleanup_stale_route.assert_called_once_with("vpn.fhnw.ch")
                self.assertIn("Cleared stale VPN route after network change; retrying...", progress)
                self.assertFalse(any("Connection lost or expired" in line for line in progress))
                self.assertEqual(backend.do_saml_auth.call_count, 2)
                backend.connect_vpn.assert_called_once()


class CiscoAnyConnectAuthTests(unittest.TestCase):
    def test_anyconnect_start_url_preserves_custom_tunnel_group_and_defaults_safely(self):
        self.assertEqual(
            auth._anyconnect_start_url("vpn.example.test", "vpn.example.test"),
            "https://vpn.example.test/+CSCOE+/saml/sp/login?tgname=DefaultWEBVPNGroup",
        )
        self.assertEqual(
            auth._anyconnect_start_url("vpn.example.test/StaffVPN", "vpn.example.test"),
            "https://vpn.example.test/+CSCOE+/saml/sp/login?tgname=StaffVPN",
        )
        self.assertEqual(
            auth._anyconnect_start_url("https://vpn.example.test/+CSCOE+/saml/sp/login?tgname=Custom", "vpn.example.test"),
            "https://vpn.example.test/+CSCOE+/saml/sp/login?tgname=Custom",
        )

    def test_valid_webvpn_value_rejects_placeholders_and_accepts_real_tokens(self):
        for bad in ("", "1", "<deleted>", "deleted", "short"):
            self.assertFalse(auth._is_valid_anyconnect_webvpn_value(bad))
        self.assertTrue(auth._is_valid_anyconnect_webvpn_value("A1B2C3D4E5F6G7H8I9J0"))

    def test_anyconnect_ssov2_prelogin_and_token_exchange(self):
        init_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<config-auth client="vpn" type="auth-request">'
            '<opaque isfor="sg"><tunnel-group>StaffVPN</tunnel-group></opaque>'
            '<auth id="main"><sso-v2-login>https://vpn.example.test/+CSCOE+/saml/sp/login?id=1</sso-v2-login>'
            '<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name></auth>'
            '</config-auth>'
        ).encode()
        reply_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<config-auth client="vpn" type="complete">'
            '<session-token>REAL_WEBVPN_SESSION_TOKEN_123456</session-token>'
            '</config-auth>'
        ).encode()

        class FakeResp:
            def __init__(self, body):
                self._body = body
            def __enter__(self):
                return self
            def __exit__(self, *a):
                pass
            def read(self, n=-1):
                return self._body

        with patch.object(auth.urllib.request, "urlopen", side_effect=[FakeResp(init_xml), FakeResp(reply_xml)]):
            prelogin = auth._get_anyconnect_sso_v2_prelogin("vpn.example.test", tunnel_group="StaffVPN")
            self.assertIsNotNone(prelogin)
            self.assertEqual(prelogin["token_cookie_name"], "acSamlv2Token")
            token = auth._exchange_anyconnect_sso_v2_token(prelogin, "sso-token-xyz")
            self.assertEqual(token, "REAL_WEBVPN_SESSION_TOKEN_123456")

    def test_auto_mfa_with_totp_secret_uses_clean_browser_session_for_anyconnect(self):
        with patch.dict(os.environ, {"MS_SSO_ENABLE_BROWSER_SESSION_CACHE": "",
                                     "MS_SSO_DISABLE_BROWSER_SESSION_CACHE": "",
                                     "MS_SSO_MFA_PREFERENCE": ""}), \
                patch("core.auth.do_saml_auth", return_value={"webvpn": "fixture"}) as do_auth:
            auth.do_saml_auth_with_recovery(
                "vpn.example.test", "alice", "fixture", totp_secret="JBSWY3DPEHPK3PXP",
                protocol="anyconnect", mfa_preference="auto",
            )
        self.assertTrue(do_auth.call_args.kwargs["disable_browser_session_cache"])

    def test_submission_fingerprint_changed_survives_multi_poll_transitions(self):
        # Unchanged form stays latched.
        self.assertFalse(auth._submission_fingerprint_changed(False, "fp-password", "fp-password"))
        self.assertFalse(auth._submission_fingerprint_changed(True, "fp-password", "fp-password"))
        # Once the DOM moved away from the submitted form baseline, subsequent polls
        # where fingerprint_changed is False still see the transition instead of
        # stalling for the 180s adaptive hard deadline.
        self.assertTrue(auth._submission_fingerprint_changed(True, "fp-kmsi", "fp-password"))
        self.assertTrue(auth._submission_fingerprint_changed(False, "fp-kmsi", "fp-password"))
        # Without an active submission baseline, falls back to single-poll change.
        self.assertFalse(auth._submission_fingerprint_changed(False, "fp-a", None))
        self.assertTrue(auth._submission_fingerprint_changed(True, "fp-a", None))

    def test_ui_log_helper_sanitizes_secrets_and_uses_private_permissions(self):
        from vpn_ui.main import _append_ui_log
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "ui.log"
            _append_ui_log(
                "Error",
                "Failed at https://login.example.test/auth?code=secret123 cookie: webvpn=topsecret",
                log_path=log_path,
            )
            content = log_path.read_text()
            self.assertIn("[Error]", content)
            self.assertNotIn("secret123", content)
            self.assertNotIn("topsecret", content)
            self.assertEqual(os.stat(log_path).st_mode & 0o777, 0o600)

    def test_visually_interactive_input_rejects_microsoft_move_off_screen_password_trap(self):
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page(viewport={"width": 1280, "height": 720})
                page.set_content("""
                    <form>
                      <input id="i0116" name="loginfmt" type="email" style="width:348px;height:36px;">
                      <input id="i0118" name="passwd" type="password" class="moveOffScreen"
                             tabindex="-1" aria-hidden="true"
                             style="position:fixed;left:1270px;top:707px;width:10px;height:13px;opacity:0;">
                      <input id="real-pass" name="real_passwd" type="password" style="width:348px;height:36px;">
                    </form>
                """)
                # Playwright considers Microsoft's moveOffScreen trap visible,
                # so our filter must explicitly exclude it.
                self.assertTrue(page.locator("#i0118").is_visible())
                self.assertFalse(auth._is_visually_interactive_input(page.locator("#i0118")))
                self.assertTrue(auth._is_visually_interactive_input(page.locator("#i0116")))
                self.assertTrue(auth._is_visually_interactive_input(page.locator("#real-pass")))
            finally:
                browser.close()

    def test_gp_callback_artifact_extractor_handles_all_panos_formats(self):
        import base64

        # 1. PAN-OS HTML comment format
        html_comment = (
            "<html><body><!-- <saml-auth-status>1</saml-auth-status>"
            "<prelogin-cookie>cookie-from-comment</prelogin-cookie>"
            "<saml-username>alice@unibas.ch</saml-username> --></body></html>"
        )
        self.assertEqual(
            auth._extract_gp_callback_artifacts(html_comment),
            {"prelogin_cookie": "cookie-from-comment", "saml_username": "alice@unibas.ch"},
        )

        # 2. PAN-OS default-browser plaintext globalprotectcallback:cas-as=1 URI
        meta_plain = (
            '<meta http-equiv="refresh" content="0;url=globalprotectcallback:'
            'cas-as=1&amp;un=alice%40unibas.ch&amp;token=tok-cas-123">'
        )
        self.assertEqual(
            auth._extract_gp_callback_artifacts(meta_plain),
            {"prelogin_cookie": "tok-cas-123", "saml_username": "alice@unibas.ch"},
        )

        # 3. PAN-OS default-browser base64 XML globalprotectcallback:<b64>
        xml_payload = base64.b64encode(
            b"<prelogin-cookie>tok-b64-xml</prelogin-cookie><saml-username>bob@unibas.ch</saml-username>"
        ).decode()
        self.assertEqual(
            auth._extract_gp_callback_artifacts(f'location.href="globalprotectcallback:{xml_payload}"'),
            {"prelogin_cookie": "tok-b64-xml", "saml_username": "bob@unibas.ch"},
        )

        # 4. PAN-OS default-browser base64 query globalprotectcallback:<b64>
        qs_payload = base64.b64encode(b"cas-as=1&un=carol%40unibas.ch&token=tok-b64-qs").decode()
        self.assertEqual(
            auth._extract_gp_callback_artifacts(f"globalprotectcallback:{qs_payload}"),
            {"prelogin_cookie": "tok-b64-qs", "saml_username": "carol@unibas.ch"},
        )

        # 5. Placeholder "empty" tokens are ignored
        self.assertEqual(
            auth._extract_gp_callback_artifacts("<prelogin-cookie>empty</prelogin-cookie>"),
            {},
        )

    def test_gp_prelogin_uses_embedded_browser_mode_and_falls_back_to_default_browser(self):
        calls = []

        class FakeResp:
            def __init__(self, body):
                self.status = 200
                self._body = body

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

            def read(self):
                return self._body

        def fake_urlopen(req, timeout=10, context=None):
            calls.append(req.data.decode("utf-8"))
            if "default-browser=0" in calls[-1]:
                return FakeResp(b"<prelogin-response><status>Error</status></prelogin-response>")
            return FakeResp(
                b"<prelogin-response><status>Success</status>"
                b"<saml-request>aHR0cHM6Ly9sb2dpbi5leGFtcGxlLnRlc3Qv</saml-request></prelogin-response>"
            )

        with patch.object(auth.socket, "gethostname", return_value="Mac.fritz.box"), \
                patch.object(auth.urllib.request, "urlopen", side_effect=fake_urlopen):
            cookie, saml_req, gw_ip = auth._get_gp_prelogin("vpn.unibas.ch")
        self.assertIsNone(cookie)
        self.assertEqual(saml_req, "aHR0cHM6Ly9sb2dpbi5leGFtcGxlLnRlc3Qv")
        self.assertIsNone(gw_ip)
        self.assertEqual(len(calls), 2)
        self.assertIn("default-browser=0", calls[0])
        self.assertIn("default-browser=1", calls[1])
        # Dotted hostnames like Mac.fritz.box must never be sent raw to PAN-OS prelogin.esp.
        self.assertNotIn("Mac.fritz.box", calls[0])
        self.assertIn("host-id=" + auth._gp_prelogin_host_id("Mac.fritz.box"), calls[0])

    def test_gp_acs_response_with_globalprotectcallback_and_delayed_headers_is_captured(self):
        import base64
        from contextlib import ExitStack, nullcontext
        from types import SimpleNamespace
        from urllib.parse import urlsplit
        from playwright.sync_api import sync_playwright

        start_url = "https://login.microsoftonline.com/unibas/saml2"
        acs_url = "https://vpn.unibas.ch/SAML20/SP/ACS"
        b64_cb = base64.b64encode(
            b"<prelogin-cookie>unibas-real-cookie</prelogin-cookie>"
            b"<saml-username>alice@unibas.ch</saml-username>"
        ).decode()

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            context = browser.new_context()
            try:
                def route_request(route):
                    req = route.request
                    parsed = urlsplit(req.url)
                    if req.url == start_url:
                        # Immediately simulate IdP posting SAMLResponse to GlobalProtect ACS
                        route.fulfill(
                            content_type="text/html",
                            body=f"""
                                <form method="post" action="{acs_url}">
                                  <input name="SAMLResponse" value="fake-saml-assertion">
                                </form>
                                <script>document.querySelector('form').submit();</script>
                            """,
                        )
                    elif parsed.hostname == "vpn.unibas.ch" and parsed.path == "/SAML20/SP/ACS":
                        # PAN-OS default-browser ACS response without HTTP prelogin-cookie header,
                        # delivering credentials via HTML globalprotectcallback meta-refresh.
                        route.fulfill(
                            status=200,
                            content_type="text/html",
                            body=(
                                '<html><head><meta http-equiv="refresh" '
                                f'content="0;url=globalprotectcallback:{b64_cb}">'
                                "</head><body>Authentication Complete</body></html>"
                            ),
                        )
                    else:
                        route.abort()

                context.route("**/*", route_request)
                chromium = SimpleNamespace(
                    executable_path=p.chromium.executable_path,
                    launch_persistent_context=lambda *args, **kwargs: context,
                )
                with ExitStack() as stack:
                    stack.enter_context(patch.object(auth, "sync_playwright", lambda: nullcontext(SimpleNamespace(chromium=chromium))))
                    stack.enter_context(patch.object(
                        auth, "_get_gp_prelogin",
                        lambda *args, **kwargs: (None, base64.b64encode(start_url.encode()).decode(), None),
                    ))
                    stack.enter_context(patch.object(auth, "_parse_saml_timeout", lambda protocol: 10.0))
                    result = auth.do_saml_auth(
                        "vpn.unibas.ch", "alice@unibas.ch", "fixture-password",
                        protocol="gp", disable_browser_session_cache=True,
                    )
            finally:
                context.close()
                browser.close()

        self.assertEqual(result.get("prelogin-cookie"), "unibas-real-cookie")
        self.assertEqual(result.get("saml-username"), "alice@unibas.ch")
        self.assertNotIn("SAMLResponse", result)


if __name__ == "__main__":
    unittest.main()
