import argparse
import json
import os
import sys
from types import SimpleNamespace

from . import __version__, collect as C, probes as P
from .checks import diagnose, summarize
from .report import render_json, render_text, want_color


def build_snapshot(run_fn=C.run, read_fn=C.read_file, probes=P, iface=None, offline=False):
    s = C.collect(run_fn, read_fn, iface, offline)
    no_net = not s["route4"] and not any(r.get("dst") == "default" for r in s["route6"])
    if not offline and not no_net:
        s["probes"] = P.run_probes(probes)
        p = s["probes"]
        v6ok = any(r["ok"] for h, r in p["tcp"].items() if ":" in h)
        if v6ok and not p["tls6"]["ok"] and p["tls4"]["ok"]:
            s["tracepath"] = C.run_tracepath(run_fn)
    return s


def load_replay(d):
    """Fake run/read_file/probes from a fixture directory (see tests/fixtures)."""
    def load(name, default=None):
        try:
            with open(os.path.join(d, name)) as f:
                return f.read()
        except OSError:
            return default
    cmds = json.loads(load("cmds.json", "{}"))
    cmds["ip -j -6 addr show"] = load("addr6.json", "[]")
    cmds["ip -j -6 route show"] = load("route6.json", "[]")
    cmds["ip -j -4 route show default"] = load("route4.json", "[]")
    files = json.loads(load("files.json", "{}"))
    pr = json.loads(load("probes.json", "{}"))
    probes = SimpleNamespace(
        dns_aaaa=lambda n, t: pr["dns"][n],
        tcp_connect=lambda h, port, t: pr["tcp"][h],
        tls_fetch=lambda h, fam, t: pr[f"tls{fam}"],
    )
    return (lambda cmd: cmds.get(" ".join(cmd))), files.get, probes


def main(argv=None, run_fn=C.run, read_fn=C.read_file, probes=P, out=None):
    ap = argparse.ArgumentParser(
        prog="v6doctor",
        description="Explain why IPv6 does not work (or is slow) on this machine. Read-only.",
        epilog="Exit codes: 0 no error findings, 1 at least one error finding, 2 usage/internal error.")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--offline", action="store_true", help="skip all network probes")
    ap.add_argument("--iface", metavar="NAME", help="check this interface instead of the default-route one")
    ap.add_argument("--version", action="version", version=f"v6doctor {__version__}")
    ap.add_argument("--replay", metavar="DIR", help=argparse.SUPPRESS)  # testing: use a fixture dir
    args = ap.parse_args(argv)
    out = out or sys.stdout
    try:
        if args.replay:
            run_fn, read_fn, probes = load_replay(args.replay)
        s = build_snapshot(run_fn, read_fn, probes, args.iface, args.offline)
        findings = diagnose(s)
        summary = summarize(s)
        if args.json:
            out.write(render_json(summary, findings, s["probes"]) + "\n")
        else:
            out.write(render_text(summary, findings, want_color(out)))
    except Exception as e:  # noqa: BLE001
        print(f"v6doctor: internal error: {type(e).__name__}: {e}", file=sys.stderr)
        return 2
    return 1 if any(f["severity"] == "error" for f in findings) else 0
