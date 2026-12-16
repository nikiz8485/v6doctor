"""Pure checks over a snapshot dict. diagnose(snapshot) -> list of findings."""
import re

from .collect import classify, default_route

SEV_ORDER = {"error": 0, "warn": 1, "info": 2, "ok": 3}


def F(id_, severity, title, detail, fix=""):
    return {"id": id_, "severity": severity, "title": title, "detail": detail, "fix": fix}


def _addrs(s):
    """addr_info entries of the chosen interface, grouped by kind."""
    g = {"gua": [], "ula": [], "ll": []}
    for a in s["addr6"]:
        if a.get("ifname") == s["iface"]:
            for ai in a.get("addr_info", []):
                kind = classify(ai.get("local", ""))
                if kind:
                    g[kind].append(ai)
    return g


def _fmt(ai):
    return f"{ai['local']}/{ai.get('prefixlen', '?')}"


def _usable(ai):
    return not (ai.get("dadfailed") or ai.get("tentative") or ai.get("deprecated")
                or ai.get("preferred_life_time") == 0)


def _faulty(ai, is_gua):
    # tentative alone is normal for ~1 s after link-up (DAD running), so it is not a fault
    return bool(ai.get("dadfailed")) or (is_gua and (ai.get("deprecated") or ai.get("preferred_life_time") == 0))


def _route_str(r):
    if not r:
        return None
    via = f"via {r['gateway']} " if r.get("gateway") else ""
    return f"{via}dev {r.get('dev')}" + (f" ({r['protocol']})" if r.get("protocol") else "")


def summarize(s):
    g = _addrs(s)
    d6 = default_route([r for r in s["route6"] if r.get("dev") == s["iface"]])
    m = s["manager"]
    return {
        "interface": s["iface"],
        "addresses": {k: [_fmt(a) for a in v] for k, v in g.items()},
        "default_route_v6": _route_str(d6),
        "default_route_v4": _route_str(default_route(s["route4"])),
        "manager": m["name"],
        "connection": m["connection"],
        "nm_ipv6_method": m["ipv6_method"],
        "resolvers": s["resolvers"],
        "sysctl": s["sysctl"].get(s["iface"]) if s["iface"] else None,
        "offline": s["offline"],
    }


def _enable_hint(s):
    m, i = s["manager"], s["iface"]
    conn = m["connection"] or "<conn>"
    parts = []
    if m["name"] != "systemd-networkd":
        parts.append(f"NetworkManager: nmcli connection modify '{conn}' ipv6.method auto && "
                     f"nmcli connection up '{conn}'")
    if m["name"] != "NetworkManager":
        parts.append("systemd-networkd: set IPv6AcceptRA=yes in the interface's .network file, "
                     "then networkctl reload")
    parts.append(f"sysctl: sudo sysctl -w net.ipv6.conf.{i}.accept_ra=2")
    return "; ".join(parts)


def _router_fix():
    return ("Router/ISP: enable IPv6 on the router (WAN: DHCPv6 with prefix delegation / native IPv6; "
            "LAN: send Router Advertisements), and confirm the ISP offers IPv6.")


def _root_causes(s, i):
    out = []
    m, sc = s["manager"], s["sysctl"]
    cmd = re.search(r"(^|\s)ipv6\.disable=1(\s|$)", s["cmdline"])
    all_off = sc["all"]["disable_ipv6"] == 1
    if_off = sc.get(i, {}).get("disable_ipv6") == 1
    nm_off = m["ipv6_method"] == "disabled"
    if nm_off:
        out.append(F("nm-ipv6-disabled", "error", "NetworkManager has IPv6 disabled on this connection",
                     f"Connection '{m['connection']}' on {i} has ipv6.method=disabled"
                     + (f"; the kernel flag disable_ipv6=1 on {i} is a consequence" if if_off else "")
                     + ". Missing global address and route are consequences, not separate faults.",
                     f"nmcli connection modify '{m['connection']}' ipv6.method auto && "
                     f"nmcli connection up '{m['connection']}'"))
    elif m["ipv6_method"] in ("ignore", "link-local") and not _addrs(s)["gua"]:
        out.append(F("nm-ipv6-ignore", "error", "NetworkManager does not configure IPv6 on this connection",
                     f"Connection '{m['connection']}' on {i} has ipv6.method={m['ipv6_method']}, "
                     "so no global address is requested or assigned.",
                     f"nmcli connection modify '{m['connection']}' ipv6.method auto && "
                     f"nmcli connection up '{m['connection']}'"))
    why = []
    if cmd:
        why.append("kernel command line contains ipv6.disable=1")
    if all_off:
        why.append("net.ipv6.conf.all.disable_ipv6=1")
    if if_off and not nm_off:
        why.append(f"net.ipv6.conf.{i}.disable_ipv6=1")
    if why:
        fix = []
        if cmd:
            fix.append("remove ipv6.disable=1 from the bootloader config (e.g. /etc/default/grub, then "
                       "update-grub or grub2-mkconfig) and reboot")
        if len(why) > bool(cmd):
            fix.append(f"sudo sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.{i}.disable_ipv6=0, "
                       "and remove the setting from /etc/sysctl.conf or /etc/sysctl.d/*.conf")
        out.append(F("kernel-disabled", "error", "IPv6 is disabled in the kernel",
                     "Found: " + "; ".join(why) + ". No IPv6 addresses can exist, so a missing global "
                     "address or route is a consequence. If this is intended, ignore this finding.",
                     "; ".join(fix)))
    if out:
        return out
    ra, fw = sc.get(i, {}).get("accept_ra"), sc.get(i, {}).get("forwarding")
    d6 = default_route([r for r in s["route6"] if r.get("dev") == i])
    if (ra == 0 or (fw == 1 and ra is not None and ra < 2)) and not (_addrs(s)["gua"] and d6):
        why = "accept_ra=0 (Router Advertisements are ignored)" if ra == 0 else \
            f"forwarding=1 with accept_ra={ra} (a host acting as router silently ignores RAs unless accept_ra=2)"
        out.append(F("ra-ignored", "error", f"Router Advertisements are ignored on {i}",
                     f"net.ipv6.conf.{i}: {why}. Without RAs there is no SLAAC address and no default route; "
                     "the missing address/route is a consequence.",
                     f"sudo sysctl -w net.ipv6.conf.{i}.accept_ra=2 (persist in /etc/sysctl.d/); "
                     "or " + _enable_hint(s).rsplit("; sysctl", 1)[0]))
    return out


def _rdisc_note(s):
    r = s["rdisc6"]
    if not r or not r.strip():
        return ""
    if "Prefix" in r:
        return " rdisc6 did see an RA with a prefix, so the router sends one and the host is not using it."
    return " rdisc6 saw an RA without any prefix, so the router advertises no IPv6 prefix."


def _addr_route_checks(s, i):
    g = _addrs(s)
    if not g["gua"]:
        if g["ula"]:
            return [F("no-global-address", "error", "Only a ULA address, no global IPv6 address",
                      f"{i} has ULA {', '.join(map(_fmt, g['ula']))} but no global (2000::/3) address. The "
                      "router speaks IPv6 internally but hands out no upstream prefix: no ISP prefix, "
                      f"no DHCPv6-PD.{_rdisc_note(s)}", _router_fix())]
        return [F("no-global-address", "error", "Only a link-local IPv6 address",
                  f"{i} has only link-local {', '.join(map(_fmt, g['ll'])) or '(nothing)'}. No Router "
                  "Advertisement with a prefix was accepted: the router sends none, or the host ignores it."
                  f"{_rdisc_note(s)}", _router_fix() + " Host side: " + _enable_hint(s))]
    bad = [a for a in g["gua"] if _faulty(a, True)] + [a for a in g["ll"] if _faulty(a, False)]
    usable = [a for a in g["gua"] if _usable(a)]
    if bad:
        def why(a):
            return "dadfailed" if a.get("dadfailed") else "deprecated"
        f = F("address-problems", "warn" if usable else "error", "Problem with IPv6 address state",
              "; ".join(f"{_fmt(a)} is {why(a)}" for a in bad)
              + ("." if usable else ". No usable global address is left.")
              + " dadfailed means another host uses the same address; deprecated means the lifetime ran out "
              "(RAs stopped renewing it).",
              "Check for duplicate addresses/MACs on the LAN; renew with 'nmcli connection up <conn>' or "
              "'networkctl renew'; check the router still sends RAs with a non-zero preferred lifetime.")
        if not usable:
            return [f]
        return [f] + _route_check(s, i)
    return _route_check(s, i)


def _route_check(s, i):
    if default_route([r for r in s["route6"] if r.get("dev") == i]):
        return []
    return [F("no-default-route", "warn", "Global address but no IPv6 default route",
              f"{i} has a global address but no IPv6 default route, so IPv6 destinations fail fast "
              "(apps fall back to IPv4 quickly). The router's RA likely has router lifetime 0, or the "
              f"RA was ignored for routing (accept_ra_defrtr=0).{_rdisc_note(s)}",
              "Router: make it advertise itself as default router (RA router lifetime > 0). Host: "
              + _enable_hint(s))]


def _ms(results):
    ms = [r["ms"] for r in results if r.get("ok") and r.get("ms") is not None]
    return min(ms) if ms else None


def _probe_checks(s, i):
    p = s["probes"]
    tcp6 = [r for h, r in p["tcp"].items() if ":" in h]
    tcp4 = [r for h, r in p["tcp"].items() if ":" not in h]
    v6ok, v4ok = any(r["ok"] for r in tcp6), any(r["ok"] for r in tcp4)
    aaaa = [n for n, r in p["dns"].items() if r["ok"]]
    out = []
    if not v6ok:
        errs = "; ".join(f"{h}: {r['error']}" for h, r in p["tcp"].items() if ":" in h and not r["ok"])
        if not v4ok:
            return [F("no-internet", "warn", "Neither IPv6 nor IPv4 reaches the internet",
                      f"TCP connects on port 443 failed over both families ({errs}). Cannot judge IPv6 "
                      "in isolation.", "Check upstream connectivity first (router, ISP, firewall).")]
        sev = "error" if aaaa else "warn"
        slow = any("timed out" in (r["error"] or "") or "TimeoutError" in (r["error"] or "") for r in tcp6)
        effect = ("Clients try IPv6 first and wait for the timeout before falling back to IPv4 "
                  "(Happy Eyeballs delay)." if slow else
                  "The failure is immediate, so clients fall back to IPv4 quickly, but IPv6 is unusable.")
        out.append(F("broken-ipv6-slow", sev, "IPv6 looks configured but does not work"
                     + (" (slow loading)" if slow else ""),
                     f"Global address and default route are present"
                     + (f" and DNS returns AAAA for {len(aaaa)}/{len(p['dns'])} names" if aaaa
                        else ", but DNS returns no AAAA (currently hides the problem)")
                     + f", yet IPv6 TCP connects fail ({errs}) while IPv4 works. {effect}",
                     "Fix the router/ISP IPv6 path (firewall, missing upstream route, broken prefix). "
                     f"Last resort: sudo sysctl -w net.ipv6.conf.{i}.disable_ipv6=1 (also hides the "
                     "symptom, loses IPv6), or prefer IPv4 in /etc/gai.conf with 'precedence ::ffff:0:0/96 100'."))
    tls6, tls4 = p["tls6"], p["tls4"]
    pm = [int(x) for x in re.findall(r"pmtu (\d+)", s["tracepath"] or "")]
    small = bool(pm) and pm[-1] < 1280
    # blackholes usually stall in the handshake already (certificate > 1280 bytes), so any timeout counts
    err = tls6.get("error") or ""
    stalled = not tls6["ok"] and ("TimeoutError" in err or "timed out" in err)
    if v6ok and tls4["ok"] and (stalled or small):
        out.append(F("pmtu-blackhole", "error", "Suspected IPv6 path-MTU blackhole",
                     f"TCP connect over IPv6 works, but a TLS download over IPv6 failed "
                     f"({tls6['error']}; handshake {'ok' if tls6.get('handshake') else 'failed'}, "
                     f"{tls6.get('bytes', 0)} bytes read) while IPv4 works."
                     + (f" tracepath reports pmtu {pm[-1]}." if pm else "")
                     + " Large packets are dropped and ICMPv6 Packet Too Big does not arrive. Typical "
                     "causes: PPPoE (MTU 1492), DS-Lite or other tunnels, filtered ICMPv6.",
                     "On the router: clamp TCP MSS to the path MTU and allow ICMPv6 type 2 (Packet Too Big). "
                     f"Host workaround: sudo ip link set dev {i} mtu 1280 (IPv6 minimum)."))
    if v6ok and v4ok:
        a, b = _ms(tcp6), _ms(tcp4)
        if a > 2 * b and a - b > 100:
            out.append(F("ipv6-slower", "warn", "IPv6 connects much slower than IPv4",
                         f"Best TCP connect time: IPv6 {a} ms, IPv4 {b} ms. Tunnel/NAT64 hop or a poor "
                         "IPv6 path adds latency.",
                         "Compare 'tracepath -6' and 'tracepath -4'; check for tunnel brokers/6rd/DS-Lite "
                         "on the router; ask the ISP."))
    if v6ok and not aaaa:
        ns = s["resolvers"]
        out.append(F("dns-no-aaaa", "warn", "Resolver returns no AAAA records",
                     "IPv6 connectivity works but the resolver returned no AAAA for any of: "
                     f"{', '.join(p['dns'])}. Resolvers: v4 {ns['v4'] or '-'}, v6 {ns['v6'] or '-'}. "
                     "A filtering resolver or a DNS64/AAAA-stripping setup is likely; apps will use IPv4 only.",
                     "Use a resolver that returns AAAA (e.g. the router's, or 2606:4700:4700::1111), and "
                     "check the router/Pi-hole for 'filter AAAA' options."))
    return out


def diagnose(s):
    i = s["iface"]
    if not s["route4"] and not any(r.get("dst") == "default" for r in s["route6"]):
        return [F("no-network", "error", "No network at all",
                  "There is neither an IPv4 nor an IPv6 default route"
                  + (f" (interface {i})" if i else " and no active interface") + ".",
                  "Bring a link up first (cable/Wi-Fi, 'nmcli device status', 'ip link').")]
    findings = _root_causes(s, i)
    if findings:
        return findings
    findings = _addr_route_checks(s, i)
    if any(f["id"] in ("no-global-address", "no-default-route") or f["severity"] == "error"
           for f in findings):
        return findings
    if s["probes"]:
        findings += _probe_checks(s, i)
    if s["sysctl"].get(i, {}).get("use_tempaddr") == 0:
        findings.append(F("privacy-extensions", "info", "IPv6 privacy extensions are off",
                          f"net.ipv6.conf.{i}.use_tempaddr=0: outgoing connections use the stable "
                          "address derived from the interface, which can be tracked.",
                          f"sudo sysctl -w net.ipv6.conf.{i}.use_tempaddr=2 (persist in /etc/sysctl.d/)."))
    if not any(f["severity"] in ("error", "warn") for f in findings):
        sm, g = summarize(s), _addrs(s)
        p = s["probes"]
        if p:
            t6 = _ms([r for h, r in p["tcp"].items() if ":" in h])
            t4 = _ms([r for h, r in p["tcp"].items() if ":" not in h])
            n = sum(r["ok"] for r in p["dns"].values())
            probe = f"; IPv6 TCP connect {t6} ms (IPv4 {t4} ms), AAAA resolved for {n}/{len(p['dns'])} names"
        else:
            probe = "; network not probed (--offline), only local state checked"
        findings.insert(0, F("ok", "ok", "IPv6 looks healthy",
                             f"Global address {', '.join(sm['addresses']['gua'][:2])} on {i}, default route "
                             f"{sm['default_route_v6']}{probe}."))
    return findings
