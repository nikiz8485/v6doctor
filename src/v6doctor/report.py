import json
import os
import textwrap

from . import __version__

MARK = {"error": "[ERR]", "warn": "[WARN]", "info": "[INFO]", "ok": "[OK]"}
COLOR = {"error": "31", "warn": "33", "info": "36", "ok": "32"}


def render_json(summary, findings, probes):
    return json.dumps({"version": __version__, "summary": summary, "findings": findings,
                       "probes": probes}, indent=2, sort_keys=True)


def render_text(summary, findings, color=False):
    a = summary["addresses"]
    mgr = summary["manager"] or "unknown"
    if summary["connection"]:
        mgr += f" (connection '{summary['connection']}', ipv6.method={summary['nm_ipv6_method']})"
    lines = [
        f"v6doctor {__version__}",
        f"interface:     {summary['interface'] or '-'}",
        f"  global:      {', '.join(a['gua']) or '-'}",
        f"  ULA:         {', '.join(a['ula']) or '-'}",
        f"  link-local:  {', '.join(a['ll']) or '-'}",
        f"default route: v6 {summary['default_route_v6'] or '-'}; v4 {summary['default_route_v4'] or '-'}",
        f"manager:       {mgr}",
    ]
    if summary["offline"]:
        lines.append("mode:          offline (network probes skipped, local state only)")
    lines.append("")
    for f in findings:
        mark = MARK[f["severity"]]
        if color:
            mark = f"\033[{COLOR[f['severity']]}m{mark}\033[0m"
        lines.append(f"{mark} {f['title']} ({f['id']})")
        for text in (f["detail"], f["fix"] and "fix: " + f["fix"]):
            if text:
                lines.append(textwrap.fill(text, 90, initial_indent="      ", subsequent_indent="      "))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def want_color(stream):
    return stream.isatty() and "NO_COLOR" not in os.environ
