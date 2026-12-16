"""Collect system state into one plain dict (the snapshot). All access goes
through run() and read_file(), which tests replace."""
import ipaddress
import json
import re
import subprocess

SYSCTL_KEYS = ["disable_ipv6", "accept_ra", "forwarding", "use_tempaddr", "mtu"]
_LL, _ULA, _GUA = (ipaddress.ip_network(n) for n in ("fe80::/10", "fc00::/7", "2000::/3"))


def run(cmd, timeout=5):
    """Run a command; stdout, or None if missing/failing/timed out."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def read_file(path):
    try:
        with open(path) as f:
            return f.read()
    except (OSError, ValueError):
        return None


def classify(addr):
    """'gua' | 'ula' | 'll' | None (loopback etc.)"""
    try:
        ip = ipaddress.IPv6Address(addr.split("%")[0])
    except ValueError:
        return None
    for kind, net in (("ll", _LL), ("ula", _ULA), ("gua", _GUA)):
        if ip in net:
            return kind
    return None


def _json(run_fn, cmd):
    try:
        data = json.loads(run_fn(cmd) or "[]")
    except ValueError:
        return []
    return data if isinstance(data, list) else []


def default_route(routes):
    """Lowest-metric default route or None."""
    d = [r for r in routes if r.get("dst") == "default"]
    return min(d, key=lambda r: r.get("metric", 0)) if d else None


def pick_iface(addr6, route6, route4):
    for r in (default_route(route6), default_route(route4)):
        if r and r.get("dev"):
            return r["dev"]
    for a in addr6:
        if a.get("ifname") != "lo" and "UP" in a.get("flags", []) and "LOOPBACK" not in a.get("flags", []):
            return a["ifname"]
    return None


def _sysctl(read_fn, name):
    out = {}
    for key in SYSCTL_KEYS:
        try:
            out[key] = int((read_fn(f"/proc/sys/net/ipv6/conf/{name}/{key}") or "").strip())
        except ValueError:
            out[key] = None
    return out


def _manager(run_fn, iface):
    m = {"name": None, "connection": None, "ipv6_method": None}
    for line in (run_fn(["nmcli", "-t", "-f", "DEVICE,STATE,CONNECTION", "device"]) or "").splitlines():
        parts = re.split(r"(?<!\\):", line, maxsplit=2)
        if len(parts) == 3 and parts[0] == iface and parts[1].startswith("connected") and parts[2] not in ("", "--"):
            conn = parts[2].replace("\\:", ":")
            method = run_fn(["nmcli", "-g", "ipv6.method", "connection", "show", conn])
            return {"name": "NetworkManager", "connection": conn,
                    "ipv6_method": method.strip() if method else None}
    for line in (run_fn(["networkctl", "list", "--no-legend"]) or "").splitlines():
        f = line.split()
        if len(f) >= 2 and f[1] == iface and f[-1] != "unmanaged":
            m["name"] = "systemd-networkd"
    return m


def _resolvers(text):
    ns = [p[1] for p in (l.split() for l in (text or "").splitlines()) if len(p) > 1 and p[0] == "nameserver"]
    return {"v6": [n for n in ns if ":" in n], "v4": [n for n in ns if ":" not in n]}


def collect(run_fn=run, read_fn=read_file, iface=None, offline=False):
    addr6 = _json(run_fn, ["ip", "-j", "-6", "addr", "show"])
    route6 = _json(run_fn, ["ip", "-j", "-6", "route", "show"])
    route4 = _json(run_fn, ["ip", "-j", "-4", "route", "show", "default"])
    iface = iface or pick_iface(addr6, route6, route4)
    sysctl = {n: _sysctl(read_fn, n) for n in ("all", "default")}
    if iface:
        sysctl[iface] = _sysctl(read_fn, iface)
    has_gua = any(classify(ai.get("local", "")) == "gua"
                  for a in addr6 if a.get("ifname") == iface for ai in a.get("addr_info", []))
    has_def6 = any(r.get("dst") == "default" and r.get("dev") == iface for r in route6)
    rdisc6 = None
    if iface and not offline and not (has_gua and has_def6):
        rdisc6 = run_fn(["rdisc6", "-1", "-w", "1500", iface])
    return {
        "iface": iface, "addr6": addr6, "route6": route6, "route4": route4,
        "sysctl": sysctl, "cmdline": read_fn("/proc/cmdline") or "",
        "manager": _manager(run_fn, iface) if iface else {"name": None, "connection": None, "ipv6_method": None},
        "resolvers": _resolvers(read_fn("/etc/resolv.conf")),
        "rdisc6": rdisc6, "tracepath": None, "probes": None, "offline": offline,
    }


def run_tracepath(run_fn, target="2606:4700:4700::1111"):
    return run_fn(["tracepath", "-6", "-n", "-m", "12", target])
