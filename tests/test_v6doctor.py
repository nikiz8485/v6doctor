import copy
import io
import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from v6doctor import checks, cli, collect

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def snap(name, offline=False, iface=None):
    run_fn, read_fn, probes = cli.load_replay(os.path.join(FIX, name))
    return cli.build_snapshot(run_fn, read_fn, probes, iface, offline)


def ids(s):
    return [f["id"] for f in checks.diagnose(s)]


def mutated(fn, name="healthy"):
    s = copy.deepcopy(snap(name))
    fn(s)
    return s


def main_out(*argv, **kw):
    out = io.StringIO()
    code = cli.main(list(argv), out=out, **kw)
    return code, out.getvalue()


class FindingTests(unittest.TestCase):
    def test_healthy_is_ok_only(self):
        self.assertEqual(ids(snap("healthy")), ["ok"])

    def test_no_finding_fires_on_healthy(self):
        for bad in ("kernel-disabled", "ra-ignored", "nm-ipv6-disabled", "nm-ipv6-ignore", "no-global-address",
                    "address-problems", "no-default-route", "broken-ipv6-slow", "ipv6-slower",
                    "pmtu-blackhole", "dns-no-aaaa", "privacy-extensions", "no-network"):
            self.assertNotIn(bad, ids(snap("healthy")))

    def test_kernel_disabled(self):
        self.assertEqual(ids(snap("kernel-disabled")), ["kernel-disabled"])

    def test_kernel_disabled_cmdline(self):
        s = mutated(lambda s: s.update(cmdline="ro ipv6.disable=1 quiet\n"))
        self.assertEqual(ids(s), ["kernel-disabled"])

    def test_ra_ignored_forwarding(self):
        self.assertEqual(ids(snap("forwarding-ra")), ["ra-ignored"])

    def test_ra_ignored_accept_ra_zero(self):
        def f(s):
            s["sysctl"]["eth0"]["accept_ra"] = 0
            s["addr6"][1]["addr_info"] = s["addr6"][1]["addr_info"][2:]
            s["route6"] = []
        self.assertEqual(ids(mutated(f)), ["ra-ignored"])

    def test_nm_disabled(self):
        self.assertEqual(ids(snap("nm-ipv6-disabled")), ["nm-ipv6-disabled"])

    def test_nm_ignore(self):
        def f(s):
            s["manager"]["ipv6_method"] = "ignore"
            s["addr6"][1]["addr_info"] = s["addr6"][1]["addr_info"][2:]
            s["route6"] = []
        self.assertEqual(ids(mutated(f)), ["nm-ipv6-ignore"])

    def test_link_local_only(self):
        fs = checks.diagnose(snap("link-local-only"))
        self.assertEqual([f["id"] for f in fs], ["no-global-address"])
        self.assertIn("only link-local", fs[0]["detail"])

    def test_ula_only(self):
        fs = checks.diagnose(snap("ula-only"))
        self.assertEqual([f["id"] for f in fs], ["no-global-address"])
        self.assertIn("ULA", fs[0]["detail"])
        self.assertIn("fd12:3456:789a:1:", fs[0]["detail"])

    def test_address_problems(self):
        def f(s):
            for ai in s["addr6"][1]["addr_info"]:
                if ai["scope"] == "global":
                    ai["dadfailed"] = True
        fs = checks.diagnose(mutated(f))
        self.assertEqual([x["id"] for x in fs], ["address-problems"])
        self.assertEqual(fs[0]["severity"], "error")

    def test_tentative_link_local_is_not_a_problem(self):
        # seen for real in Docker: fe80:: is tentative right after link-up
        def f(s):
            for ai in s["addr6"][1]["addr_info"]:
                if ai["scope"] == "link":
                    ai["tentative"] = True
        self.assertEqual(ids(mutated(f)), ["ok"])

    def test_address_problems_deprecated_all(self):
        def f(s):
            for ai in s["addr6"][1]["addr_info"]:
                if ai["scope"] == "global":
                    ai.update(deprecated=True, preferred_life_time=0)
        self.assertEqual(ids(mutated(f)), ["address-problems"])

    def test_no_default_route(self):
        self.assertEqual(ids(snap("gua-no-default-route")), ["no-default-route"])

    def test_broken_ipv6_slow(self):
        fs = checks.diagnose(snap("broken-v6"))
        self.assertEqual([f["id"] for f in fs], ["broken-ipv6-slow"])
        self.assertEqual(fs[0]["severity"], "error")
        self.assertIn("gai.conf", fs[0]["fix"])

    def test_broken_ipv6_immediate_failure_is_not_called_slow(self):
        # seen for real in Docker: ENETUNREACH fails fast, no Happy Eyeballs wait
        def f(s):
            for h, r in s["probes"]["tcp"].items():
                if ":" in h:
                    r.update(ok=False, ms=None, error="OSError: [Errno 101] Network is unreachable")
        fs = checks.diagnose(mutated(f, "broken-v6"))
        self.assertEqual(fs[0]["id"], "broken-ipv6-slow")
        self.assertNotIn("slow loading", fs[0]["title"])
        self.assertIn("immediate", fs[0]["detail"])

    def test_pmtu_blackhole(self):
        fs = checks.diagnose(snap("pmtu-blackhole"))
        self.assertEqual([f["id"] for f in fs], ["pmtu-blackhole"])
        self.assertIn("1492", fs[0]["detail"])
        self.assertIn("PPPoE", fs[0]["detail"])

    def test_pmtu_from_tracepath_only(self):
        def f(s):
            s["probes"]["tls6"] = {"ok": False, "ms": None, "error": "x", "handshake": False, "bytes": 0}
            s["tracepath"] = "     Resume: pmtu 1200\n"
        self.assertEqual(ids(mutated(f)), ["pmtu-blackhole"])

    def test_pmtu_handshake_stall(self):
        def f(s):
            s["probes"]["tls6"] = {"ok": False, "ms": None, "error": "TimeoutError: timed out",
                                   "handshake": False, "bytes": 0}
        self.assertEqual(ids(mutated(f)), ["pmtu-blackhole"])

    def test_pmtu_not_on_dns_error(self):
        def f(s):
            s["probes"]["tls6"] = {"ok": False, "ms": None, "error": "gaierror: no address",
                                   "handshake": False, "bytes": 0}
        self.assertNotIn("pmtu-blackhole", ids(mutated(f)))

    def test_ipv6_slower(self):
        def f(s):
            for h in ("2606:4700:4700::1111", "2001:4860:4860::8888"):
                s["probes"]["tcp"][h]["ms"] = 400.0
        self.assertEqual(ids(mutated(f)), ["ipv6-slower"])

    def test_ipv6_not_slower_when_both_fast(self):
        def f(s):
            s["probes"]["tcp"]["2606:4700:4700::1111"]["ms"] = 30.0  # 2x+ but < 100 ms more
            s["probes"]["tcp"]["2001:4860:4860::8888"]["ms"] = 30.0
        self.assertNotIn("ipv6-slower", ids(mutated(f)))

    def test_dns_no_aaaa(self):
        def f(s):
            for r in s["probes"]["dns"].values():
                r.update(ok=False, error="gaierror: no data")
        fs = checks.diagnose(mutated(f))
        self.assertEqual([x["id"] for x in fs], ["dns-no-aaaa"])
        self.assertEqual(fs[0]["severity"], "warn")

    def test_privacy_extensions(self):
        s = mutated(lambda s: s["sysctl"]["eth0"].update(use_tempaddr=0))
        fs = checks.diagnose(s)
        self.assertEqual([f["id"] for f in fs], ["ok", "privacy-extensions"])
        self.assertEqual(fs[1]["severity"], "info")

    def test_no_network(self):
        fs = checks.diagnose(snap("no-network"))
        self.assertEqual([f["id"] for f in fs], ["no-network"])

    def test_findings_have_schema(self):
        for name in os.listdir(FIX):
            for f in checks.diagnose(snap(name)):
                self.assertEqual(set(f), {"id", "severity", "title", "detail", "fix"})
                self.assertIn(f["severity"], ("error", "warn", "info", "ok"))


class SuppressionTests(unittest.TestCase):
    def test_root_causes_hide_consequences(self):
        for name, root in (("kernel-disabled", "kernel-disabled"), ("nm-ipv6-disabled", "nm-ipv6-disabled"),
                           ("forwarding-ra", "ra-ignored")):
            self.assertEqual(ids(snap(name)), [root])

    def test_nm_disabled_mentions_consequence(self):
        self.assertIn("consequence", checks.diagnose(snap("nm-ipv6-disabled"))[0]["detail"])


class CollectTests(unittest.TestCase):
    def test_iface_default_v6_route(self):
        self.assertEqual(snap("healthy")["iface"], "eth0")

    def test_iface_falls_back_to_v4_route(self):
        self.assertEqual(snap("kernel-disabled")["iface"], "eth0")

    def test_iface_first_up(self):
        addr = [{"ifname": "lo", "flags": ["LOOPBACK", "UP"]}, {"ifname": "wlan0", "flags": ["UP"]},
                {"ifname": "eth1", "flags": ["UP"]}]
        self.assertEqual(collect.pick_iface(addr, [], []), "wlan0")
        self.assertIsNone(collect.pick_iface([addr[0]], [], []))

    def test_iface_forced(self):
        self.assertEqual(snap("healthy", iface="wlan9")["iface"], "wlan9")

    def test_iface_prefers_lowest_metric_default(self):
        r = [{"dst": "default", "dev": "a", "metric": 600}, {"dst": "default", "dev": "b", "metric": 100}]
        self.assertEqual(collect.pick_iface([], r, []), "b")

    def test_networkd_detected(self):
        out = {"networkctl list --no-legend": "  1 lo loopback carrier unmanaged\n  2 eth0 ether routable configured\n"}
        m = collect._manager(lambda c: out.get(" ".join(c)), "eth0")
        self.assertEqual(m["name"], "systemd-networkd")

    def test_missing_binaries_do_not_crash(self):
        s = collect.collect(lambda c: None, lambda p: None)
        self.assertEqual(checks.diagnose(s)[0]["id"], "no-network")
        code, out = main_out(run_fn=lambda c: None, read_fn=lambda p: None)
        self.assertEqual(code, 1)
        self.assertIn("No network at all", out)

    def test_resolvers(self):
        r = collect._resolvers("nameserver 192.0.2.1\nnameserver 2001:db8::1\n# x\n")
        self.assertEqual(r, {"v4": ["192.0.2.1"], "v6": ["2001:db8::1"]})


class CliTests(unittest.TestCase):
    def replay(self, name, *extra):
        return main_out("--replay", os.path.join(FIX, name), *extra)

    def test_exit_codes(self):
        self.assertEqual(self.replay("healthy")[0], 0)
        self.assertEqual(self.replay("gua-no-default-route")[0], 0)  # warn only
        self.assertEqual(self.replay("broken-v6")[0], 1)
        with self.assertRaises(SystemExit) as cm:
            main_out("--bogus")
        self.assertEqual(cm.exception.code, 2)

    def test_internal_error_exit_2(self):
        def boom(cmd):
            raise RuntimeError("boom")
        self.assertEqual(main_out("--offline", run_fn=boom)[0], 2)

    def test_version(self):
        with self.assertRaises(SystemExit) as cm:
            main_out("--version")
        self.assertEqual(cm.exception.code, 0)

    def test_json_schema(self):
        code, out = self.replay("broken-v6", "--json")
        d = json.loads(out)
        self.assertEqual(set(d), {"version", "summary", "findings", "probes"})
        self.assertEqual(set(d["summary"]), {"interface", "addresses", "default_route_v6", "default_route_v4",
                                             "manager", "connection", "nm_ipv6_method", "resolvers", "sysctl",
                                             "offline"})
        self.assertEqual(set(d["summary"]["addresses"]), {"gua", "ula", "ll"})
        self.assertEqual(d["findings"][0]["id"], "broken-ipv6-slow")

    def test_text_output(self):
        code, out = self.replay("broken-v6")
        self.assertIn("[ERR]", out)
        self.assertIn("fix:", out)
        self.assertNotIn("\033", out)  # StringIO is not a TTY

    def test_offline_skips_probes(self):
        called = []
        def trap(*a):
            called.append(a)
            raise AssertionError("probe called")
        probes = SimpleNamespace(dns_aaaa=trap, tcp_connect=trap, tls_fetch=trap)
        cmds = []
        def run_fn(cmd):
            cmds.append(cmd[0])
            return None
        base = os.path.join(FIX, "healthy")
        real_run, real_read, _ = cli.load_replay(base)
        def spy(cmd):
            cmds.append(cmd[0])
            return real_run(cmd)
        code, out = main_out("--offline", run_fn=spy, read_fn=real_read, probes=probes)
        self.assertEqual(called, [])
        self.assertNotIn("tracepath", cmds)
        self.assertNotIn("rdisc6", cmds)
        self.assertIn("offline", out)
        self.assertEqual(code, 0)
        self.assertIn("not probed", out)

    def test_probes_run_without_offline(self):
        calls = []
        _, _, p = cli.load_replay(os.path.join(FIX, "healthy"))
        spy = SimpleNamespace(dns_aaaa=lambda n, t: calls.append(n) or p.dns_aaaa(n, t),
                              tcp_connect=p.tcp_connect, tls_fetch=p.tls_fetch)
        real_run, real_read, _ = cli.load_replay(os.path.join(FIX, "healthy"))
        main_out(run_fn=real_run, read_fn=real_read, probes=spy)
        self.assertTrue(calls)


if __name__ == "__main__":
    unittest.main()
