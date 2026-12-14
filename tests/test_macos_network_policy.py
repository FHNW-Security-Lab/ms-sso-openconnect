"""Nonprivileged route/DNS lifecycle tests; all system commands are fakes."""

from contextlib import ExitStack
import ipaddress
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "frontends/osx/daemon"))
import network_policy as policy
sys.path.pop(0)
REAL_PROCESS_INFO = policy._process_info


class FakeNetwork:
    def __init__(self):
        self.routes = {}
        self.calls = []
        self.dns = {}
        self.tunnel = False
        self.full6 = False
        self.fail_add = None
        self.fail_dns = False
        self.outer_exception = True

    def route(self, prefix, *, interface="lo0", gateway="::1", flags=None):
        return {"prefix": prefix, "interface": interface, "gateway": gateway,
                "flags": flags or {"UP", "GATEWAY", "STATIC", "REJECT", "PROTO1", "PROTO2"}}

    def run(self, argv, **kwargs):
        self.calls.append((list(argv), kwargs))
        if argv[0] == "/usr/sbin/netstat":
            names = {"UP": "U", "GATEWAY": "G", "REJECT": "R", "STATIC": "S", "PROTO1": "1",
                     "PROTO2": "2", "HOST": "H", "IFSCOPE": "I", "BLACKHOLE": "B"}
            rows = ["Destination Gateway Flags Netif Expire"]
            for route in self.routes.values():
                if ipaddress.ip_network(route["prefix"]).version == 6:
                    flags = "".join(names[flag] for flag in sorted(route["flags"]) if flag in names)
                    rows.append(f"{route['prefix']} {route['gateway']} {flags} {route['interface']}")
            return subprocess.CompletedProcess(argv, 0, "\n".join(rows), "")
        if argv[0] != policy.ROUTE:
            env = kwargs["env"]
            if env["reason"] == "connect":
                self.tunnel = True
            elif env["reason"] == "disconnect":
                self.tunnel = False
            if ":" in env["VPNGATEWAY"] and self.outer_exception:
                prefix = env["VPNGATEWAY"] + "/128"
                self.routes[prefix] = self.route(prefix, interface="en0", gateway="fe80::1%en0",
                                                 flags={"UP", "GATEWAY", "HOST", "STATIC"})
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[2] == "add":
            prefix = argv[5]
            if prefix == self.fail_add or prefix in self.routes:
                return subprocess.CompletedProcess(argv, 1, "", "fake add failure")
            self.routes[prefix] = self.route(prefix)
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[2] == "delete":
            self.routes.pop(argv[5], None)
            return subprocess.CompletedProcess(argv, 0, "", "")
        self.assert_get(argv)
        version = 6 if argv[3] == "-inet6" else 4
        address = ipaddress.ip_address(argv[4].split("/")[0])
        matching = [route for prefix, route in self.routes.items()
                    if ipaddress.ip_network(prefix).version == version
                    and address in ipaddress.ip_network(prefix)]
        if matching:
            route = max(matching, key=lambda value: ipaddress.ip_network(value["prefix"]).prefixlen)
        else:
            interface = "utun4" if self.tunnel and (version == 4 or self.full6) else "en0"
            route = self.route("::/0" if version == 6 else "0.0.0.0/0", interface=interface,
                               gateway="fe80::1%en0" if version == 6 else "192.0.2.1",
                               flags={"UP", "GATEWAY"})
        network = ipaddress.ip_network(route["prefix"])
        output = (f"destination: {network.network_address}\n"
                  f"mask: {'default' if network.prefixlen == 0 else network.netmask}\n"
                  f"gateway: {route['gateway']}\ninterface: {route['interface']}\n"
                  f"flags: <{','.join(sorted(route['flags']))}>\n")
        return subprocess.CompletedProcess(argv, 0, output, "")

    @staticmethod
    def assert_get(argv):
        if argv[2] != "get":
            raise AssertionError("Unexpected command in isolated test")

    def apply_dns(self, key, config):
        if self.fail_dns:
            raise policy.network_dns.NetworkDNSError("fake DNS failure")
        if key in self.dns and self.dns[key] != config:
            raise policy.network_dns.NetworkDNSError("fake DNS conflict")
        self.dns[key] = config

    def verify_dns(self, key, config):
        return self.dns.get(key) == config

    def remove_dns(self, key, config):
        if key in self.dns and self.dns[key] != config:
            raise policy.network_dns.NetworkDNSError("fake ownership conflict")
        self.dns.pop(key, None)


class NetworkPolicyTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory(prefix="msso-policy-test-")))
        self.state_dir = directory / "state"
        self.vpnc_run_dir = directory / "vpnc"
        self.vpnc_run_dir.mkdir(mode=0o700)
        self.base_script = directory / "base-script"
        self.base_script.write_text("#!/bin/sh\nexit 99\n")
        self.base_script.chmod(0o700)
        self.network = FakeNetwork()
        self.child_alive = True
        self.owner_alive = True
        self.child_identity = "fixture child identity"
        for name, value in (("STATE_DIR", self.state_dir),
                            ("VPNC_RUN_DIR", self.vpnc_run_dir),
                            ("BASE_SCRIPTS", (str(self.base_script),)),
                            ("_require_root", lambda: None),
                            ("_run", self.network.run),
                            ("_process_info", self.process_info)):
            self.stack.enter_context(patch.object(policy, name, value))
        for name in ("apply_dns", "verify_dns", "remove_dns"):
            self.stack.enter_context(patch.object(policy.network_dns, name, getattr(self.network, name)))
        self.stack.enter_context(patch.object(policy.network_dns, "read_global_router", return_value=None))
        self.stack.enter_context(patch.object(policy.network_dns, "cleanup_orphaned_dns", return_value=0))
        self.stack.enter_context(patch.object(policy.network_dns, "flush_dns_cache", return_value=None))
        # Last-line protection against accidentally introducing real commands
        # or signals as this implementation evolves.
        self.stack.enter_context(patch.object(subprocess, "run", side_effect=AssertionError("Real command forbidden")))
        self.signal_mock = self.stack.enter_context(patch.object(os, "kill", side_effect=AssertionError("Real signal forbidden")))
        self.token = policy.new_session()
        self.env = {policy.SESSION_ENV: self.token, "reason": "connect", "VPNPID": "424242",
                    "TUNDEV": "utun4", "VPNGATEWAY": "198.51.100.10",
                    "INTERNAL_IP4_ADDRESS": "10.1.2.3", "INTERNAL_IP4_DNS": "10.2.3.4",
                    "CISCO_DEF_DOMAIN": "fixture.test"}

    def process_info(self, pid):
        if pid == os.getpid() and self.owner_alive:
            return {"uid": 0, "ppid": 1, "identity": "fixture helper identity", "command": "helper"}
        if pid == 424242 and self.child_alive:
            return {"uid": 0, "ppid": os.getpid(), "identity": self.child_identity,
                    "command": "/opt/homebrew/bin/openconnect"}
        return None

    def script(self, **changes):
        with patch.dict(os.environ, self.env | changes, clear=True):
            return policy.run_network_script()

    def state(self):
        return json.loads((self.state_dir / (self.token + ".json")).read_text())

    def connect(self, **changes):
        self.assertEqual(self.script(**changes), 0)
        self.assertTrue(policy.session_ready(self.token))

    def test_full_ipv4_installs_owned_guards_and_dns_before_ack(self):
        self.assertFalse(policy.session_ready(self.token))
        self.connect()
        self.assertEqual(self.state()["routes"], list(policy.GUARD_PREFIXES))
        self.assertEqual(set(self.network.routes), set(policy.GUARD_PREFIXES))
        self.assertEqual(len(self.network.dns), 1)
        base_env = self.network.calls[0][1]["env"]
        self.assertEqual(base_env["INTERNAL_IP4_DNS"], "")
        self.assertEqual(base_env["INTERNAL_IP6_DNS"], "")

    def test_wrapper_can_bind_before_parent_without_race(self):
        self.assertEqual(self.script(reason="pre-init", TUNDEV=""), 0)
        policy.bind_session(self.token, 424242)
        self.connect()
        with self.assertRaises(policy.NetworkPolicyError):
            policy.bind_session(self.token, 999999)

    def test_split_and_explicit_zero_includes_do_not_block_ipv6(self):
        for count in ("0", "1"):
            with self.subTest(count=count):
                self.connect(CISCO_SPLIT_INC=count, CISCO_SPLIT_INC_0_ADDR="10.0.0.0",
                             CISCO_SPLIT_INC_0_MASKLEN="8", CISCO_SPLIT_INC_0_MASK="255.0.0.0")
                self.assertEqual(self.state()["routes"], [])
                self.assertEqual(self.network.routes, {})

    def test_two_ipv4_halves_are_a_full_tunnel(self):
        self.connect(CISCO_SPLIT_INC="2", CISCO_SPLIT_INC_0_ADDR="0.0.0.0",
                     CISCO_SPLIT_INC_0_MASKLEN="1", CISCO_SPLIT_INC_1_ADDR="128.0.0.0",
                     CISCO_SPLIT_INC_1_MASKLEN="1")
        self.assertEqual(self.state()["routes"], list(policy.GUARD_PREFIXES))

    def test_verified_full_ipv6_is_preserved(self):
        self.network.full6 = True
        self.connect(INTERNAL_IP6_ADDRESS="fd00::123")
        self.assertEqual(self.state()["routes"], [])

    def test_ipv6_address_with_only_split_routes_still_needs_guard(self):
        self.connect(INTERNAL_IP6_ADDRESS="fd00::123", CISCO_IPV6_SPLIT_INC="1",
                     CISCO_IPV6_SPLIT_INC_0_ADDR="fd00::", CISCO_IPV6_SPLIT_INC_0_MASKLEN="64")
        self.assertEqual(self.state()["routes"], list(policy.GUARD_PREFIXES))

    def test_ipv6_outer_gateway_requires_specific_physical_route(self):
        self.connect(VPNGATEWAY="2001:db8::10")
        self.assertIn("2001:db8::10/128", self.network.routes)
        self.child_alive = False
        policy.cleanup_session(self.token)
        self.assertEqual(set(self.network.routes), {"2001:db8::10/128"})

    def test_missing_ipv6_outer_exception_fails_without_guards(self):
        self.network.outer_exception = False
        self.assertEqual(self.script(VPNGATEWAY="2001:db8::10"), 1)
        self.assertIsNotNone(policy.session_failure(self.token))
        self.assertEqual(self.network.routes, {})

    def test_preexisting_identical_route_is_not_adopted_or_deleted(self):
        self.network.routes["::/1"] = self.network.route("::/1")
        self.assertEqual(self.script(), 1)
        self.assertEqual(self.state()["routes"], [])
        self.child_alive = False
        policy.cleanup_session(self.token)
        self.assertEqual(set(self.network.routes), {"::/1"})

    def test_partial_failure_keeps_protection_until_child_exits_then_rolls_back(self):
        self.network.fail_add = "8000::/1"
        self.assertEqual(self.script(), 1)
        self.assertEqual(set(self.network.routes), {"::/1"})
        self.assertIsNotNone(policy.session_failure(self.token))
        with self.assertRaises(policy.NetworkPolicyError):
            policy.cleanup_session(self.token)
        self.child_alive = False
        policy.cleanup_session(self.token)
        self.assertEqual(self.network.routes, {})
        self.assertEqual(self.network.dns, {})

    def test_external_route_change_is_preserved_on_cleanup(self):
        self.connect()
        self.network.routes["::/1"]["gateway"] = "2001:db8::1"
        self.child_alive = False
        with self.assertRaises(policy.NetworkPolicyError):
            policy.cleanup_session(self.token)
        self.assertEqual(self.network.routes["::/1"]["gateway"], "2001:db8::1")

    def test_reconnect_reconciles_missing_guard_without_claiming_other_routes(self):
        self.connect()
        del self.network.routes["8000::/1"]
        self.assertFalse(policy.session_ready(self.token))
        self.assertEqual(self.script(reason="attempt-reconnect"), 0)
        self.assertFalse(policy.session_ready(self.token))
        self.assertEqual(self.script(reason="reconnect"), 0)
        self.assertTrue(policy.session_ready(self.token))
        self.assertEqual(set(self.network.routes), set(policy.GUARD_PREFIXES))

    def test_reconnect_dns_failure_retains_working_guards(self):
        self.connect()
        self.network.fail_dns = True
        self.assertEqual(self.script(reason="reconnect"), 1)
        self.assertEqual(set(self.network.routes), set(policy.GUARD_PREFIXES))
        self.assertFalse(policy.session_ready(self.token))
        self.assertIsNotNone(policy.session_failure(self.token))

    def test_disconnect_and_parent_cleanup_are_idempotent(self):
        self.connect()
        self.assertEqual(self.script(reason="disconnect"), 0)
        self.assertEqual(self.network.routes, {})
        self.assertEqual(self.network.dns, {})
        self.child_alive = False
        policy.cleanup_session(self.token)
        policy.cleanup_session(self.token)
        base_calls = [kwargs["env"] for argv, kwargs in self.network.calls if argv[0] == str(self.base_script)]
        self.assertTrue(all(env["INTERNAL_IP4_DNS"] == env["INTERNAL_IP6_DNS"] == "" for env in base_calls))

    def test_stale_live_owned_child_gets_only_sigterm_before_cleanup(self):
        self.connect()
        self.owner_alive = False
        self.signal_mock.side_effect = lambda pid, signum: setattr(self, "child_alive", False)
        policy.cleanup_stale_sessions()
        self.signal_mock.assert_called_once_with(424242, signal.SIGTERM)
        self.assertEqual(self.network.routes, {})

    def test_stale_child_timeout_retains_protection(self):
        self.connect()
        self.owner_alive = False
        self.signal_mock.side_effect = None
        with patch.object(policy.time, "monotonic", side_effect=[0, 11]):
            with self.assertRaises(policy.NetworkPolicyError):
                policy.cleanup_stale_sessions()
        self.signal_mock.assert_called_once_with(424242, signal.SIGTERM)
        self.assertEqual(set(self.network.routes), set(policy.GUARD_PREFIXES))

    def test_reused_pid_is_never_signaled(self):
        self.connect()
        self.owner_alive = False
        self.child_identity = "different process birth identity"
        policy.cleanup_stale_sessions()
        self.signal_mock.assert_not_called()

    def test_spawn_failure_unbound_session_can_be_cleaned(self):
        policy.cleanup_session(self.token)
        self.assertFalse((self.state_dir / (self.token + ".json")).exists())

    def test_journal_contains_only_validated_network_fields(self):
        self.connect(COOKIE="private-cookie-fixture", CISCO_BANNER="private-banner-fixture",
                     OTHER_SECRET="private-secret-fixture")
        raw = (self.state_dir / (self.token + ".json")).read_text()
        self.assertNotIn("private-", raw)
        self.assertEqual(self.state_dir.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.state_dir / (self.token + ".json")).stat().st_mode & 0o777, 0o600)

    def test_invalid_network_fields_fail_before_system_commands(self):
        cases = ({"TUNDEV": "en0"}, {"VPNGATEWAY": "-interface"},
                 {"CISCO_SPLIT_INC": "$(id)"}, {"INTERNAL_IP4_ADDRESS": "10.0.0.1\nother"})
        for case in cases:
            with self.subTest(case=next(iter(case))):
                self.assertEqual(self.script(**case), 1)
        self.assertEqual(self.network.calls, [])

    def test_unprivileged_entry_rejects_before_any_commands(self):
        with patch.object(policy, "_require_root", side_effect=policy.NetworkPolicyError("root required")):
            self.assertEqual(self.script(), 1)
        self.assertEqual(self.network.calls, [])

    def test_exact_guard_ownership_survives_more_specific_shadow_route(self):
        self.network.routes["8000::/64"] = self.network.route(
            "8000::/64", interface="en0", gateway="fe80::1%en0", flags={"UP", "GATEWAY"})
        self.connect()
        self.child_alive = False
        policy.cleanup_session(self.token)
        self.assertEqual(set(self.network.routes), {"8000::/64"})

    def test_full_tunnel_dns_cannot_escape_on_more_specific_physical_route(self):
        self.network.routes["10.2.3.4/32"] = self.network.route(
            "10.2.3.4/32", interface="en0", gateway="192.0.2.1", flags={"UP", "GATEWAY", "HOST"})
        self.assertEqual(self.script(), 1)
        self.assertEqual(self.network.dns, {})
        self.assertIsNotNone(policy.session_failure(self.token))

    def test_public_cleanup_normalizes_dns_error(self):
        self.connect()
        self.child_alive = False
        with patch.object(policy.network_dns, "remove_dns", side_effect=policy.network_dns.NetworkDNSError("fixture failure")):
            with self.assertRaises(policy.NetworkPolicyError):
                policy.cleanup_session(self.token)

    def test_status_reads_do_not_take_script_lock(self):
        self.connect()
        with patch.object(policy, "_locked", side_effect=AssertionError("Status must not lock")):
            self.assertTrue(policy.session_ready(self.token))
            self.assertIsNone(policy.session_failure(self.token))

    def test_large_cisco_split_routes_and_empty_netaddr_are_accepted(self):
        extra = {"INTERNAL_IP4_NETMASK": "255.255.255.0", "INTERNAL_IP4_NETMASKLEN": "24",
                 "INTERNAL_IP4_NETADDR": "", "CISCO_SPLIT_INC": "300"}
        for idx in range(300):
            extra[f"CISCO_SPLIT_INC_{idx}_ADDR"] = f"10.{idx // 256}.{idx % 256}.0"
            extra[f"CISCO_SPLIT_INC_{idx}_MASKLEN"] = "24"
            extra[f"CISCO_SPLIT_INC_{idx}_MASK"] = "255.255.255.0"
        self.connect(**extra)

    def test_ipv6_outer_gateway_and_full_ipv6_tunnel_recover_from_broken_vpnc_script(self):
        # Simulate real macOS netstat -rn -f inet6 with unscoped en0 default + scoped utun defaults,
        # where Homebrew's vpnc-script fails to add the /128 gateway route and fails to switch default IPv6.
        routes = {}

        def fake_run(argv, **kwargs):
            if argv[0] == "/usr/sbin/netstat":
                rows = [
                    "Destination Gateway Flags Netif Expire",
                    "default fe80::52e6:36ff:fe6b:54ff%en0 UGcg en0",
                    "default fe80::%utun0 UGcIg utun0",
                ]
                flag_map = {"UP": "U", "GATEWAY": "G", "REJECT": "R", "STATIC": "S",
                            "PROTO1": "1", "PROTO2": "2", "HOST": "H"}
                for route in routes.values():
                    flags = "".join(flag_map[f] for f in sorted(route["flags"]) if f in flag_map)
                    rows.append(f"{route['prefix']} {route['gateway']} {flags} {route['interface']}")
                return subprocess.CompletedProcess(argv, 0, "\n".join(rows), "")
            if argv[0] != policy.ROUTE:
                # Base vpnc-script succeeds for IPv4 but leaves IPv6 unconfigured.
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[2] == "add":
                if "-host" in argv:
                    addr, gw = argv[5], argv[6]
                    prefix = f"{addr}/128"
                    routes[prefix] = {"prefix": prefix, "gateway": gw, "interface": "en0",
                                      "flags": {"UP", "GATEWAY", "HOST", "STATIC", "PROTO1", "PROTO2"}}
                elif "-interface" in argv:
                    prefix, iface = argv[5], argv[7]
                    routes[prefix] = {"prefix": prefix, "gateway": iface, "interface": iface,
                                      "flags": {"UP", "STATIC", "PROTO1", "PROTO2"}}
                else:
                    prefix = argv[5]
                    routes[prefix] = {"prefix": prefix, "gateway": "::1", "interface": "lo0",
                                      "flags": {"UP", "GATEWAY", "STATIC", "REJECT", "PROTO1", "PROTO2"}}
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[2] == "delete":
                key = argv[5] + "/128" if "-host" in argv else argv[5]
                routes.pop(key, None)
                return subprocess.CompletedProcess(argv, 0, "", "")
            # route -n get
            version = 6 if argv[3] == "-inet6" else 4
            addr = ipaddress.ip_address(argv[4])
            if version == 4:
                output = "destination: default\nmask: default\ngateway: 10.1.2.3\ninterface: utun4\nflags: <UP,GATEWAY>\n"
                return subprocess.CompletedProcess(argv, 0, output, "")
            matching = [r for p, r in routes.items() if addr in ipaddress.ip_network(p)]
            if matching:
                r = max(matching, key=lambda v: ipaddress.ip_network(v["prefix"]).prefixlen)
                net = ipaddress.ip_network(r["prefix"])
                output = (f"destination: {net.network_address}\nmask: {net.netmask}\n"
                          f"gateway: {r['gateway']}\ninterface: {r['interface']}\n"
                          f"flags: <{','.join(sorted(r['flags']))}>\n")
            else:
                output = "destination: default\nmask: default\ngateway: fe80::52e6:36ff:fe6b:54ff%en0\ninterface: en0\nflags: <UP,GATEWAY>\n"
            return subprocess.CompletedProcess(argv, 0, output, "")

        with patch.object(policy, "_run", fake_run):
            # Case 1: IPv6 outer gateway + IPv4-only full tunnel
            self.connect(VPNGATEWAY="2001:db8::10")
            self.assertIn("2001:db8::10/128", routes)
            self.assertEqual(routes["2001:db8::10/128"]["gateway"], "fe80::52e6:36ff:fe6b:54ff%en0")
            self.assertIn("::/1", routes)
            self.assertIn("8000::/1", routes)
            self.assertEqual(self.script(reason="disconnect"), 0)
            self.assertEqual(routes, {})

            # Case 2: IPv6 outer gateway + dual-stack full IPv6 tunnel
            self.connect(VPNGATEWAY="2001:db8::10", INTERNAL_IP6_ADDRESS="fd00::123")
            self.assertIn("2001:db8::10/128", routes)
            self.assertEqual(routes["::/1"]["interface"], "utun4")
            self.assertEqual(routes["8000::/1"]["interface"], "utun4")
            self.assertEqual(self.script(reason="disconnect"), 0)
            self.assertEqual(routes, {})

    def test_ps_uses_wide_flag_and_treats_defunct_as_dead(self):
        def fake_ps(argv, **kwargs):
            self.assertIn("-ww", argv)
            return subprocess.CompletedProcess(argv, 0, "    0 1234 Sat Dec  5 22:49:18 2026     <defunct>\n", "")

        with patch.object(policy, "_run", fake_ps):
            self.assertIsNone(REAL_PROCESS_INFO(99999))

    def test_roaming_to_new_wifi_cleans_up_stale_vpngateway_route_and_prunes_orphans(self):
        # Simulate connecting to 147.86.3.240 at work (gw 10.138.243.166),
        # then roaming home to FRITZ!Box (gw 192.168.178.1) where upstream
        # vpnc-script fails to delete the old host route because default gw changed.
        current_gw = ["10.138.243.166"]
        inet_routes = {
            "0.0.0.0/0": {"prefix": "0.0.0.0/0", "gateway": "10.138.243.166", "interface": "en0",
                          "flags": {"UP", "GATEWAY", "STATIC"}},
        }
        inet6_routes = {}

        def fake_run(argv, **kwargs):
            if argv[0] == "/usr/sbin/netstat":
                is6 = argv[3] == "inet6"
                table = inet6_routes if is6 else inet_routes
                flag_map = {"UP": "U", "GATEWAY": "G", "REJECT": "R", "STATIC": "S",
                            "PROTO1": "1", "PROTO2": "2", "HOST": "H"}
                rows = ["Destination Gateway Flags Netif Expire"]
                for r in table.values():
                    dst = "default" if r["prefix"] in {"0.0.0.0/0", "::/0"} else r["prefix"].split("/")[0] if "HOST" in r["flags"] else r["prefix"]
                    flags = "".join(flag_map[f] for f in sorted(r["flags"]) if f in flag_map)
                    rows.append(f"{dst} {r['gateway']} {flags} {r['interface']}")
                return subprocess.CompletedProcess(argv, 0, "\n".join(rows), "")
            if argv[0] != policy.ROUTE:
                env = kwargs["env"]
                gw_ip = env["VPNGATEWAY"]
                if env["reason"] in {"connect", "attempt-reconnect"}:
                    if gw_ip + "/32" not in inet_routes:
                        inet_routes[gw_ip + "/32"] = {
                            "prefix": gw_ip + "/32", "gateway": current_gw[0], "interface": "en0",
                            "flags": {"UP", "GATEWAY", "HOST", "STATIC"},
                        }
                elif env["reason"] == "disconnect":
                    # Mirror real macOS vpnc-script bug: only deletes if gw matches current default gw.
                    existing = inet_routes.get(gw_ip + "/32")
                    if existing and existing["gateway"] == current_gw[0]:
                        del inet_routes[gw_ip + "/32"]
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[2] == "add":
                prefix = argv[5]
                inet6_routes[prefix] = {
                    "prefix": prefix, "gateway": "::1", "interface": "lo0",
                    "flags": {"UP", "GATEWAY", "STATIC", "REJECT", "PROTO1", "PROTO2"},
                }
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[2] == "delete":
                if "-inet" in argv and "-host" in argv:
                    addr, gw = argv[5], argv[6]
                    existing = inet_routes.get(addr + "/32")
                    if existing and existing["gateway"] == gw:
                        del inet_routes[addr + "/32"]
                        return subprocess.CompletedProcess(argv, 0, "", "")
                    return subprocess.CompletedProcess(argv, 1, "", "not in table")
                inet6_routes.pop(argv[5], None)
                return subprocess.CompletedProcess(argv, 0, "", "")
            # route -n get
            version = 6 if argv[3] == "-inet6" else 4
            target = argv[4]
            if version == 4:
                if target == current_gw[0]:
                    # Active gateway is directly on-link (no GATEWAY flag).
                    out = (f"destination: {target}\ninterface: en0\n"
                           "flags: <UP,HOST,DONE,LLINFO,WASCLONED>\n")
                elif target == "10.20.30.1":
                    # Live secondary Ethernet NIC gateway is directly on-link on en5.
                    out = ("destination: 10.20.30.0\nmask: 255.255.255.0\n"
                           "interface: en5\nflags: <UP,DONE,CLONING,STATIC>\n")
                elif target == "10.138.243.166":
                    # Old office gateway is off-subnet after roaming home.
                    out = (f"destination: default\nmask: default\ngateway: {current_gw[0]}\n"
                           "interface: en0\nflags: <UP,GATEWAY,DONE,STATIC>\n")
                else:
                    out = "destination: default\nmask: default\ngateway: 10.1.2.3\ninterface: utun4\nflags: <UP,GATEWAY>\n"
                return subprocess.CompletedProcess(argv, 0, out, "")
            out = "destination: ::\nmask: 8000::\ngateway: ::1\ninterface: lo0\nflags: <UP,GATEWAY,REJECT>\n"
            return subprocess.CompletedProcess(argv, 0, out, "")

        with patch.object(policy, "_run", fake_run):
            # 1. Connect at work (10.138.243.166)
            self.connect(VPNGATEWAY="147.86.3.240")
            self.assertEqual(inet_routes["147.86.3.240/32"]["gateway"], "10.138.243.166")

            # 2. Roam home (192.168.178.1); attempt-reconnect replaces stale route with new gateway!
            current_gw[0] = "192.168.178.1"
            inet_routes["0.0.0.0/0"]["gateway"] = "192.168.178.1"
            self.assertEqual(self.script(reason="attempt-reconnect", VPNGATEWAY="147.86.3.240"), 0)
            self.assertEqual(inet_routes["147.86.3.240/32"]["gateway"], "192.168.178.1")

            # 3. Roam again before disconnect; disconnect cleans up even though vpnc-script missed it!
            inet_routes["147.86.3.240/32"]["gateway"] = "10.138.243.166"
            state = self.state()
            state["vpnc_gateway_route"]["gateway"] = "10.138.243.166"
            (self.state_dir / (self.token + ".json")).write_text(json.dumps(state))
            self.assertEqual(self.script(reason="disconnect", VPNGATEWAY="147.86.3.240"), 0)
            self.assertNotIn("147.86.3.240/32", inet_routes)

            # 4. Self-heal an already-orphaned route with no session state left behind.
            inet_routes["147.86.3.240/32"] = {
                "prefix": "147.86.3.240/32", "gateway": "10.138.243.166", "interface": "en0",
                "flags": {"UP", "GATEWAY", "HOST", "STATIC"},
            }
            self.assertTrue(policy.prune_orphaned_host_route("147.86.3.240"))
            self.assertNotIn("147.86.3.240/32", inet_routes)

            # 5. Never delete a host route pointing to the active on-link gateway.
            inet_routes["147.86.3.240/32"] = {
                "prefix": "147.86.3.240/32", "gateway": "192.168.178.1", "interface": "en0",
                "flags": {"UP", "GATEWAY", "HOST", "STATIC"},
            }
            self.assertFalse(policy.prune_orphaned_host_route("147.86.3.240"))
            self.assertIn("147.86.3.240/32", inet_routes)

            # 6. Cross-interface roaming (unplugged Ethernet en5 -> home Wi-Fi en0) IS pruned,
            #    while a live secondary NIC gateway (en5 on-link) or tunnel interface (utun3) is NOT.
            inet_routes["147.86.3.240/32"] = {
                "prefix": "147.86.3.240/32", "gateway": "10.138.243.166", "interface": "en5",
                "flags": {"UP", "GATEWAY", "HOST", "STATIC"},
            }
            self.assertTrue(policy.prune_orphaned_host_route("147.86.3.240"))
            self.assertNotIn("147.86.3.240/32", inet_routes)

            inet_routes["147.86.3.240/32"] = {
                "prefix": "147.86.3.240/32", "gateway": "10.20.30.1", "interface": "en5",
                "flags": {"UP", "GATEWAY", "HOST", "STATIC"},
            }
            self.assertFalse(policy.prune_orphaned_host_route("147.86.3.240"))
            self.assertIn("147.86.3.240/32", inet_routes)

            inet_routes["147.86.3.240/32"] = {
                "prefix": "147.86.3.240/32", "gateway": "10.138.243.166", "interface": "utun3",
                "flags": {"UP", "GATEWAY", "HOST", "STATIC"},
            }
            self.assertFalse(policy.prune_orphaned_host_route("147.86.3.240"))
            self.assertIn("147.86.3.240/32", inet_routes)

    def test_roaming_disconnect_preserves_new_default_route_and_recovers_missing_default(self):
        # Reproduce the real Dec 14 08:55 failure:
        # 1. Connect at home (192.168.178.1), vpnc-script writes defaultroute.424242.
        # 2. Roam to campus (10.223.11.1); macOS DHCP sets default -> 10.223.11.1.
        # 3. Disconnect must unlink stale defaultroute.424242 before vpnc-script runs so
        #    vpnc-script does NOT delete 10.223.11.1, and must restore default via scutil
        #    if a crash or unclean disconnect leaves no default route at all.
        current_router = ["192.168.178.1"]
        inet_routes = {
            "0.0.0.0/0": {"prefix": "0.0.0.0/0", "gateway": "192.168.178.1", "interface": "en0",
                          "flags": {"UP", "GATEWAY", "STATIC"}},
        }
        inet6_routes = {}
        default_route_file = self.vpnc_run_dir / "defaultroute.424242"

        def fake_run(argv, **kwargs):
            if argv[0] == "/usr/sbin/netstat":
                is6 = argv[3] == "inet6"
                table = inet6_routes if is6 else inet_routes
                flag_map = {"UP": "U", "GATEWAY": "G", "REJECT": "R", "STATIC": "S",
                            "PROTO1": "1", "PROTO2": "2", "HOST": "H"}
                rows = ["Destination Gateway Flags Netif Expire"]
                for r in table.values():
                    dst = "default" if r["prefix"] in {"0.0.0.0/0", "::/0"} else r["prefix"].split("/")[0] if "HOST" in r["flags"] else r["prefix"]
                    flags = "".join(flag_map[f] for f in sorted(r["flags"]) if f in flag_map)
                    rows.append(f"{dst} {r['gateway']} {flags} {r['interface']}")
                return subprocess.CompletedProcess(argv, 0, "\n".join(rows), "")
            if argv[0] != policy.ROUTE:
                env = kwargs["env"]
                gw_ip = env["VPNGATEWAY"]
                if env["reason"] == "connect":
                    old_gw = inet_routes["0.0.0.0/0"]["gateway"]
                    default_route_file.write_text(old_gw + "\n")
                    inet_routes["0.0.0.0/0"] = {
                        "prefix": "0.0.0.0/0", "gateway": env["INTERNAL_IP4_ADDRESS"],
                        "interface": env["TUNDEV"], "flags": {"UP", "GATEWAY", "STATIC"},
                    }
                    inet_routes[gw_ip + "/32"] = {
                        "prefix": gw_ip + "/32", "gateway": old_gw, "interface": "en0",
                        "flags": {"UP", "GATEWAY", "HOST", "STATIC"},
                    }
                elif env["reason"] == "disconnect":
                    # Mirror real macOS vpnc-script reset_ipv4_default_route() bug:
                    if default_route_file.exists() and default_route_file.read_text().strip():
                        saved = default_route_file.read_text().strip()
                        inet_routes.pop("0.0.0.0/0", None)
                        if saved == current_router[0]:
                            inet_routes["0.0.0.0/0"] = {
                                "prefix": "0.0.0.0/0", "gateway": saved, "interface": "en0",
                                "flags": {"UP", "GATEWAY", "STATIC"},
                            }
                        default_route_file.unlink()
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[2] == "add":
                if "-inet" in argv and argv[4] == "default":
                    gw = argv[5]
                    inet_routes["0.0.0.0/0"] = {
                        "prefix": "0.0.0.0/0", "gateway": gw, "interface": "en0",
                        "flags": {"UP", "GATEWAY", "STATIC"},
                    }
                    return subprocess.CompletedProcess(argv, 0, "", "")
                prefix = argv[5]
                inet6_routes[prefix] = {
                    "prefix": prefix, "gateway": "::1", "interface": "lo0",
                    "flags": {"UP", "GATEWAY", "STATIC", "REJECT", "PROTO1", "PROTO2"},
                }
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[2] == "delete":
                if "-inet" in argv and argv[4] == "default":
                    inet_routes.pop("0.0.0.0/0", None)
                    return subprocess.CompletedProcess(argv, 0, "", "")
                if "-inet" in argv and "-host" in argv:
                    inet_routes.pop(argv[5] + "/32", None)
                    return subprocess.CompletedProcess(argv, 0, "", "")
                inet6_routes.pop(argv[5], None)
                return subprocess.CompletedProcess(argv, 0, "", "")
            # route -n get
            version = 6 if argv[3] == "-inet6" else 4
            target = argv[4]
            if version == 4:
                if target == current_router[0]:
                    out = f"destination: {target}\ninterface: en0\nflags: <UP,HOST,DONE,LLINFO>\n"
                elif target == "192.168.178.1":
                    # Home router is off-subnet after roaming to campus.
                    if "0.0.0.0/0" in inet_routes:
                        out = (f"destination: default\nmask: default\ngateway: {inet_routes['0.0.0.0/0']['gateway']}\n"
                               "interface: en0\nflags: <UP,GATEWAY,DONE,STATIC>\n")
                    else:
                        return subprocess.CompletedProcess(argv, 1, "", "not in table")
                else:
                    out = "destination: default\nmask: default\ngateway: 10.1.2.3\ninterface: utun4\nflags: <UP,GATEWAY>\n"
                return subprocess.CompletedProcess(argv, 0, out, "")
            out = "destination: ::\nmask: 8000::\ngateway: ::1\ninterface: lo0\nflags: <UP,GATEWAY,REJECT>\n"
            return subprocess.CompletedProcess(argv, 0, out, "")

        with patch.object(policy, "_run", fake_run), \
             patch.object(policy.network_dns, "read_global_router",
                          side_effect=lambda v=4: (current_router[0], "en0") if v == 4 else None):
            # Case A: Connect at home, roam to campus (DHCP already set default -> 10.223.11.1), disconnect.
            self.connect(VPNGATEWAY="147.86.3.240")
            self.assertTrue(default_route_file.exists())
            current_router[0] = "10.223.11.1"
            inet_routes["0.0.0.0/0"] = {
                "prefix": "0.0.0.0/0", "gateway": "10.223.11.1", "interface": "en0",
                "flags": {"UP", "GATEWAY", "STATIC"},
            }
            self.assertEqual(self.script(reason="disconnect", VPNGATEWAY="147.86.3.240"), 0)
            self.assertFalse(default_route_file.exists())
            self.assertEqual(inet_routes["0.0.0.0/0"]["gateway"], "10.223.11.1")
            self.assertNotIn("147.86.3.240/32", inet_routes)

            # Case B: OpenConnect crashes/SIGKILL without running reason=disconnect while default
            # still points to dead utun4; cleanup_session restores default -> 10.223.11.1 via scutil
            # and removes redundant same-network IPv4 VPNGATEWAY/32!
            self.token = policy.new_session()
            self.env[policy.SESSION_ENV] = self.token
            self.connect(VPNGATEWAY="147.86.3.240")
            self.assertEqual(inet_routes["0.0.0.0/0"]["interface"], "utun4")
            # Simulate kernel dropping utun4 + default route on crash without running disconnect script
            inet_routes.pop("0.0.0.0/0", None)
            default_route_file.unlink(missing_ok=True)
            self.child_alive = False
            policy.cleanup_session(self.token)
            self.assertEqual(inet_routes["0.0.0.0/0"]["gateway"], "10.223.11.1")
            self.assertNotIn("147.86.3.240/32", inet_routes)
            self.assertEqual(inet6_routes, {})

    def test_cleanup_removes_remaining_routes_even_when_dns_or_one_guard_fails(self):
        self.connect()
        self.child_alive = False
        # Even if remove_dns fails, IPv6 reject guards must NOT be left behind!
        with patch.object(policy.network_dns, "remove_dns",
                          side_effect=policy.network_dns.NetworkDNSError("transient scutil error")):
            with self.assertRaises(policy.NetworkPolicyError):
                policy.cleanup_session(self.token)
        self.assertEqual(self.network.routes, {})

        # Even if ::/1 was externally altered, 8000::/1 must still be removed.
        self.token = policy.new_session()
        self.env[policy.SESSION_ENV] = self.token
        self.child_alive = True
        self.connect()
        self.network.routes["::/1"]["gateway"] = "2001:db8::1"
        self.child_alive = False
        with self.assertRaises(policy.NetworkPolicyError):
            policy.cleanup_session(self.token)
        self.assertEqual(set(self.network.routes), {"::/1"})

    def test_cleanup_stale_sessions_removes_orphan_locks_and_invokes_network_restore(self):
        orphan_lock = self.state_dir / ("f" * 32 + ".lock")
        self.state_dir.mkdir(mode=0o700, exist_ok=True)
        orphan_lock.write_text("")
        orphan_lock.chmod(0o600)
        # Clean current active test session first so no live helper owns it
        self.child_alive = False
        policy.cleanup_session(self.token)
        with patch.object(policy.network_dns, "cleanup_orphaned_dns", return_value=2) as clean_dns, \
             patch.object(policy.network_dns, "flush_dns_cache") as flush_dns:
            policy.cleanup_stale_sessions()
        self.assertFalse(orphan_lock.exists())
        clean_dns.assert_called_once_with(set())
        flush_dns.assert_called_once()


if __name__ == "__main__":
    unittest.main()
