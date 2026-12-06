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


if __name__ == "__main__":
    unittest.main()
