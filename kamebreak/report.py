"""Reporters: console summary, JSON, and a self-contained HTML report."""

from __future__ import annotations

import html
import json
from typing import Dict, List, Optional

from .engine import Finding

NOTICE = (
    "Authorized use only — only test systems you own or have explicit written "
    "permission to test."
)

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
TYPE_LABEL = {
    "horizontal": "Horizontal / cross-tenant (IDOR / BOLA)",
    "vertical": "Vertical / privilege escalation",
}


def _sorted(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.type, f.route_path),
    )


# --------------------------------------------------------------------------
# Console
# --------------------------------------------------------------------------

def render_console(findings: List[Finding], probes: Optional[int] = None) -> str:
    lines: List[str] = []
    lines.append("=" * 72)
    lines.append("kameBreak — authorization matrix results")
    lines.append("=" * 72)
    if probes is not None:
        lines.append(f"Probes sent: {probes}")

    if not findings:
        lines.append("")
        lines.append("No authorization gaps detected.")
        lines.append("(Absence of findings is not proof the target is secure.)")
        return "\n".join(lines)

    by_type: Dict[str, int] = {}
    for f in findings:
        by_type[f.type] = by_type.get(f.type, 0) + 1
    lines.append(
        f"Suspected gaps: {len(findings)} "
        f"(horizontal={by_type.get('horizontal', 0)}, vertical={by_type.get('vertical', 0)})"
    )

    current_sev = None
    for f in _sorted(findings):
        if f.severity != current_sev:
            current_sev = f.severity
            lines.append("")
            lines.append(f"[{f.severity}]")
        lines.append(f"  - {TYPE_LABEL.get(f.type, f.type)}")
        lines.append(f"      route      : {f.route_method} {f.route_path}")
        lines.append(
            f"      actor      : {f.actor_label}"
            + (f" (tenant={f.actor_tenant})" if f.actor_tenant else "")
        )
        lines.append(
            f"      owner      : {f.owner_label}"
            + (f" (tenant={f.owner_tenant})" if f.owner_tenant else "")
        )
        lines.append(
            f"      status     : actor={f.actor_status} owner={f.owner_status} "
            f"similarity={f.similarity:.2f}"
        )
        lines.append(f"      detail     : {f.detail}")
        lines.append(f"      request    : {f.evidence_request}")

    lines.append("")
    lines.append("Review each finding manually before reporting. Confirm real cross-tenant")
    lines.append("data exposure or privilege escalation — do not auto-file.")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------

def render_json(findings: List[Finding], meta: Optional[Dict] = None) -> str:
    payload = {
        "tool": "kameBreak",
        "notice": NOTICE,
        "meta": meta or {},
        "summary": {
            "total": len(findings),
            "horizontal": sum(1 for f in findings if f.type == "horizontal"),
            "vertical": sum(1 for f in findings if f.type == "vertical"),
        },
        "findings": [f.to_dict() for f in _sorted(findings)],
    }
    return json.dumps(payload, indent=2)


# --------------------------------------------------------------------------
# HTML (self-contained, inline CSS, no external assets)
# --------------------------------------------------------------------------

_CSS = """
* { box-sizing: border-box; }
body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
       margin: 0; padding: 0 0 3rem; color: #1a1d21; background: #f4f6f8; }
header { background: #14202e; color: #f4f6f8; padding: 1.4rem 1.6rem; }
header h1 { margin: 0 0 .3rem; font-size: 1.3rem; }
.notice { background: #b23b2e; color: #fff; font-weight: 700; padding: .7rem 1.6rem;
          font-size: .92rem; }
.wrap { max-width: 1000px; margin: 1.5rem auto; padding: 0 1rem; }
.summary { display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.4rem; }
.stat { background: #fff; border: 1px solid #dde3e9; border-radius: 8px;
        padding: .8rem 1.1rem; min-width: 120px; }
.stat .n { font-size: 1.6rem; font-weight: 700; }
.stat .l { font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; color: #5a6672; }
table.meta { border-collapse: collapse; background: #fff; border: 1px solid #dde3e9;
             border-radius: 8px; overflow: hidden; margin-bottom: 1.4rem; width: 100%; }
table.meta th, table.meta td { text-align: left; padding: .45rem .8rem; font-size: .85rem;
             border-bottom: 1px solid #eef1f4; }
table.meta th { width: 220px; color: #5a6672; font-weight: 600; }
.card { background: #fff; border: 1px solid #dde3e9; border-left: 5px solid #b23b2e;
        border-radius: 8px; padding: 1rem 1.2rem; margin-bottom: 1.1rem; }
.card.vertical { border-left-color: #9a5b00; }
.card .hdr { display: flex; align-items: center; gap: .6rem; margin-bottom: .6rem; }
.sev { font-size: .72rem; font-weight: 700; text-transform: uppercase; letter-spacing: .04em;
       padding: .15rem .5rem; border-radius: 4px; color: #fff; background: #b23b2e; }
.sev-critical { background: #7a1f16; } .sev-high { background: #b23b2e; }
.sev-medium { background: #9a5b00; } .sev-low { background: #55606b; } .sev-info { background: #33689a; }
.card .type { font-weight: 600; }
table.kv { border-collapse: collapse; width: 100%; margin: .3rem 0 .7rem; }
table.kv th, table.kv td { text-align: left; padding: .3rem .5rem; font-size: .85rem;
       border-bottom: 1px solid #eef1f4; vertical-align: top; }
table.kv th { width: 150px; color: #5a6672; font-weight: 600; }
.ev-h { font-size: .72rem; text-transform: uppercase; letter-spacing: .04em; color: #5a6672;
        margin-top: .5rem; }
pre { background: #10151b; color: #d7e2ee; padding: .7rem .9rem; border-radius: 6px;
      overflow-x: auto; font-size: .8rem; white-space: pre-wrap; word-break: break-word; }
.none { background: #fff; border: 1px solid #dde3e9; border-radius: 8px; padding: 1rem 1.2rem; }
footer { max-width: 1000px; margin: 1.5rem auto 0; padding: 0 1rem; color: #5a6672;
         font-size: .8rem; }
"""


def _html_card(f: Finding) -> str:
    actor = html.escape(f.actor_label)
    if f.actor_tenant:
        actor += f" (tenant={html.escape(str(f.actor_tenant))})"
    owner = html.escape(f.owner_label)
    if f.owner_tenant:
        owner += f" (tenant={html.escape(str(f.owner_tenant))})"
    return (
        f'<div class="card {html.escape(f.type)}">'
        f'<div class="hdr">'
        f'<span class="sev sev-{html.escape(f.severity.lower())}">{html.escape(f.severity)}</span>'
        f'<span class="type">{html.escape(TYPE_LABEL.get(f.type, f.type))}</span>'
        f'</div>'
        f'<table class="kv">'
        f'<tr><th>Route</th><td>{html.escape(f.route_method)} {html.escape(f.route_path)}</td></tr>'
        f'<tr><th>Target URL</th><td>{html.escape(f.target_url)}</td></tr>'
        f'<tr><th>Actor identity</th><td>{actor}</td></tr>'
        f'<tr><th>Owner identity</th><td>{owner}</td></tr>'
        f'<tr><th>Actor status</th><td>{html.escape(str(f.actor_status))}</td></tr>'
        f'<tr><th>Owner status</th><td>{html.escape(str(f.owner_status))}</td></tr>'
        f'<tr><th>Similarity</th><td>{f.similarity:.2f}</td></tr>'
        f'<tr><th>Detail</th><td>{html.escape(f.detail)}</td></tr>'
        f'</table>'
        f'<div class="ev-h">Request</div><pre>{html.escape(f.evidence_request)}</pre>'
        f'<div class="ev-h">Response body (redacted, truncated)</div>'
        f'<pre>{html.escape(f.evidence_body)}</pre>'
        f'</div>'
    )


def render_html(findings: List[Finding], meta: Optional[Dict] = None) -> str:
    meta = meta or {}
    total = len(findings)
    horizontal = sum(1 for f in findings if f.type == "horizontal")
    vertical = sum(1 for f in findings if f.type == "vertical")

    if findings:
        cards = "\n".join(_html_card(f) for f in _sorted(findings))
    else:
        cards = (
            '<p class="none">No authorization gaps detected. '
            "(Absence of findings is not proof the target is secure.)</p>"
        )

    meta_rows = "".join(
        f"<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>"
        for k, v in meta.items()
    )

    parts: List[str] = []
    parts.append("<!doctype html>")
    parts.append('<html lang="en"><head><meta charset="utf-8">')
    parts.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    parts.append("<title>kameBreak authorization report</title>")
    parts.append("<style>" + _CSS + "</style></head><body>")
    parts.append(f'<div class="notice">{html.escape(NOTICE)}</div>')
    parts.append("<header><h1>kameBreak — authorization matrix report</h1>")
    parts.append(
        "<div>Multi-tenant authorization (IDOR / BOLA / privilege-escalation) findings</div>"
        "</header>"
    )
    parts.append('<div class="wrap">')
    parts.append('<div class="summary">')
    parts.append(f'<div class="stat"><div class="n">{total}</div><div class="l">Total</div></div>')
    parts.append(
        f'<div class="stat"><div class="n">{horizontal}</div>'
        f'<div class="l">Horizontal</div></div>'
    )
    parts.append(
        f'<div class="stat"><div class="n">{vertical}</div>'
        f'<div class="l">Vertical</div></div>'
    )
    parts.append("</div>")
    if meta_rows:
        parts.append('<table class="meta">' + meta_rows + "</table>")
    parts.append(cards)
    parts.append("</div>")
    parts.append(
        "<footer>Generated by kameBreak. Each suspected finding must be manually "
        "verified before disclosure. Absence of findings is not proof of security.</footer>"
    )
    parts.append("</body></html>")
    return "\n".join(parts)
