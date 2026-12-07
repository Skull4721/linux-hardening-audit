"""Report renderers (console, JSON, HTML) and before/after comparison. All pure."""

from __future__ import annotations

import json
from html import escape
from typing import Any

from .models import CheckResult, Report, Severity, Status
from .runner import failed_by_severity, sort_results

STATUS_LABEL = {
    Status.PASS: "PASS",
    Status.FAIL: "FAIL",
    Status.NOT_APPLICABLE: "N/A",
    Status.NEEDS_ROOT: "ROOT",
    Status.ERROR: "ERROR",
}

# --------------------------------------------------------------------------- JSON


def to_dict(report: Report) -> dict[str, Any]:
    return {
        "tool": "linux-hardening-audit",
        "version": report.tool_version,
        "generated_at": report.generated_at,
        "host": report.host.to_dict(),
        "score": report.score,
        "grade": report.grade,
        "counts": report.counts,
        "results": [r.to_dict() for r in report.results],
    }


def to_json(report: Report) -> str:
    return json.dumps(to_dict(report), indent=2, sort_keys=False) + "\n"


# --------------------------------------------------------------------------- console

_COLORS = {
    Status.PASS: "\033[32m",
    Status.FAIL: "\033[31m",
    Status.NEEDS_ROOT: "\033[33m",
    Status.ERROR: "\033[35m",
    Status.NOT_APPLICABLE: "\033[90m",
}
_RESET = "\033[0m"


def to_console(report: Report, color: bool = False, verbose: bool = False) -> str:
    def paint(status: Status, text: str) -> str:
        return f"{_COLORS[status]}{text}{_RESET}" if color else text

    h = report.host
    lines = [
        f"Linux hardening audit v{report.tool_version} - {h.hostname} ({h.os_name})",
        f"Generated {report.generated_at}; running as {'root' if h.running_as_root else 'non-root'}"
        + (f"; audit root {h.audit_root}" if h.audit_root != "/" else ""),
    ]
    if h.container:
        lines.append(f"Container detected: {h.container}. Host-level checks may fail by design.")
    lines.append("")
    for r in sort_results(report.results):
        if r.status is Status.NOT_APPLICABLE and not verbose:
            continue
        label = paint(r.status, f"[{STATUS_LABEL[r.status]:>5}]")
        lines.append(f"{label} {r.check_id:<8} {r.severity.value:<8} {r.title}")
        if r.status in (Status.FAIL, Status.ERROR) or verbose:
            for ev in r.evidence:
                lines.append(f"{'':16}- {ev}")
    c = report.counts
    lines += [
        "",
        f"Score: {report.score if report.score is not None else 'n/a'} / 100  (grade {report.grade})",
        f"Passed {c.get('pass', 0)}, failed {c.get('fail', 0)}, needs root {c.get('needs_root', 0)}, "
        f"not applicable {c.get('not_applicable', 0)}, errors {c.get('error', 0)}",
    ]
    if c.get("needs_root"):
        lines.append("Re-run with sudo to assess the checks marked ROOT.")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- HTML

_SEV_COLOR = {
    Severity.CRITICAL: "#b42318",
    Severity.HIGH: "#c4320a",
    Severity.MEDIUM: "#b54708",
    Severity.LOW: "#475467",
}
_STATUS_CLASS = {
    Status.PASS: "pass",
    Status.FAIL: "fail",
    Status.NEEDS_ROOT: "root",
    Status.NOT_APPLICABLE: "na",
    Status.ERROR: "error",
}

_CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#101828;--muted:#475467;--line:#e4e7ec;
--pass:#067647;--fail:#b42318;--root:#b54708;--na:#667085;--error:#6941c6}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:var(--bg);color:var(--text)}main{max-width:1100px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.meta{color:var(--muted);font-size:14px}.banner{background:#fffaeb;border:1px solid #fedf89;
border-radius:8px;padding:10px 14px;margin:16px 0;font-size:14px}
.grid{display:grid;grid-template-columns:240px 1fr;gap:16px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px}
.score{text-align:center}.ring{width:150px;height:150px;border-radius:50%;margin:0 auto 8px;
display:grid;place-items:center}.ring>div{width:118px;height:118px;border-radius:50%;background:#fff;
display:grid;place-items:center;font-size:34px;font-weight:700}.grade{font-size:14px;color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}.stat{border:1px solid var(--line);
border-radius:8px;padding:10px}.stat b{display:block;font-size:22px}.stat span{font-size:13px;color:var(--muted)}
.sev{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:12px}
.sev div{border-radius:8px;padding:10px;color:#fff}.sev b{font-size:22px;display:block}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}
th{background:#f9fafb;font-weight:600;color:var(--muted)}tr:last-child td{border-bottom:0}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff;white-space:nowrap}
.pass{background:var(--pass)}.fail{background:var(--fail)}.root{background:var(--root)}.na{background:var(--na)}.error{background:var(--error)}
.sevtag{font-weight:600;text-transform:capitalize}code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;
background:#f2f4f7;padding:1px 4px;border-radius:4px;word-break:break-word}
td.id code{white-space:nowrap;word-break:normal}details summary{cursor:pointer;font-weight:600}ul.ev{margin:6px 0;padding-left:18px}ul.ev li{word-break:break-word}
.fix{margin-top:6px}.cis{color:var(--muted);font-size:12px;margin-top:4px}
@media (max-width:760px){.grid{grid-template-columns:1fr}.stats{grid-template-columns:repeat(2,1fr)}}
"""


def _ring_color(score: float | None) -> str:
    if score is None:
        return "#98a2b3"
    if score >= 80:
        return "#12b76a"
    if score >= 60:
        return "#f79009"
    return "#f04438"


def _row(r: CheckResult) -> str:
    evidence = "".join(f"<li><code>{escape(e)}</code></li>" for e in r.evidence)
    fix = ""
    if r.status is Status.FAIL:
        tag = (
            f'<div class="fix"><b>Automate:</b> Ansible role <code>hardening</code>, '
            f"tag <code>{escape(r.ansible_tag)}</code></div>"
            if r.ansible_tag
            else ""
        )
        fix = f'<div class="fix"><b>Fix:</b> {escape(r.remediation)}</div>{tag}'
    return (
        f'<tr><td><span class="badge {_STATUS_CLASS[r.status]}">{STATUS_LABEL[r.status]}</span></td>'
        f'<td class="id"><code>{escape(r.check_id)}</code></td>'
        f'<td><span class="sevtag" style="color:{_SEV_COLOR[r.severity]}">{r.severity.value}</span></td>'
        f"<td><details{' open' if r.status is Status.FAIL else ''}><summary>{escape(r.title)}</summary>"
        f'<ul class="ev">{evidence}</ul>{fix}<div class="cis">{escape(r.cis_area)}</div></details></td></tr>'
    )


def to_html(report: Report) -> str:
    h = report.host
    c = report.counts
    score_txt = "n/a" if report.score is None else f"{report.score:g}"
    pct = report.score or 0
    ring = f"background:conic-gradient({_ring_color(report.score)} {pct * 3.6}deg,#eaecf0 0)"
    by_sev = failed_by_severity(report.results)
    sev_cards = "".join(
        f'<div style="background:{_SEV_COLOR[s]}"><b>{len(by_sev[s])}</b>{s.value} findings</div>'
        for s in Severity
    )
    banner = ""
    if h.container:
        banner += (
            f'<div class="banner"><b>Container detected:</b> {escape(h.container)}. Containers share '
            "the host kernel and usually have no init system, firewall or auditd of their own, so "
            "several host-level checks fail here by design.</div>"
        )
    if c.get("needs_root"):
        banner += (
            f'<div class="banner">{c["needs_root"]} check(s) need root and are not included in the '
            "score. Re-run with <code>sudo</code> for full coverage.</div>"
        )
    stats = "".join(
        f'<div class="stat"><b>{c.get(key, 0)}</b><span>{label}</span></div>'
        for key, label in (
            ("pass", "Passed"),
            ("fail", "Failed"),
            ("needs_root", "Needs root"),
            ("not_applicable", "Not applicable"),
            ("error", "Errors"),
        )
    )
    rows = "".join(_row(r) for r in sort_results(report.results))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hardening audit - {escape(h.hostname)}</title><style>{_CSS}</style></head>
<body><main>
<h1>Linux hardening audit: {escape(h.hostname)}</h1>
<div class="meta">{escape(h.os_name)} &middot; kernel {escape(h.kernel)} &middot;
run as {"root" if h.running_as_root else "non-root"} &middot; {escape(report.generated_at)} &middot;
linux-hardening-audit v{escape(report.tool_version)}</div>
{banner}
<div class="grid">
<div class="card score"><div class="ring" style="{ring}"><div>{score_txt}</div></div>
<div class="grade">Grade {escape(report.grade)} &middot; severity-weighted</div></div>
<div class="card"><div class="stats">{stats}</div><div class="sev">{sev_cards}</div></div>
</div>
<h2>Findings</h2>
<table><thead><tr><th>Status</th><th>ID</th><th>Severity</th><th>Check, evidence and remediation</th></tr></thead>
<tbody>{rows}</tbody></table>
<p class="meta">Scoring: critical 10, high 5, medium 3, low 1 point. Score = points passed / points
assessed. Not-applicable and needs-root checks are excluded. CIS references name benchmark areas, not
control numbers.</p>
</main></body></html>
"""


# --------------------------------------------------------------------------- compare


def compare(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Diff two JSON reports: score delta, fixed checks and regressions."""
    b = {r["id"]: r["status"] for r in before.get("results", [])}
    a = {r["id"]: r["status"] for r in after.get("results", [])}
    fixed = sorted(i for i in a if b.get(i) == "fail" and a[i] == "pass")
    regressed = sorted(i for i in a if b.get(i) == "pass" and a[i] == "fail")
    still_failing = sorted(i for i in a if b.get(i) == "fail" and a[i] == "fail")
    bs, as_ = before.get("score"), after.get("score")
    delta = None if bs is None or as_ is None else round(as_ - bs, 1)
    return {
        "score_before": bs,
        "score_after": as_,
        "delta": delta,
        "fixed": fixed,
        "regressed": regressed,
        "still_failing": still_failing,
    }


def compare_text(diff: dict[str, Any]) -> str:
    lines = [
        f"Score: {diff['score_before']} -> {diff['score_after']} (delta {diff['delta']})",
        f"Fixed ({len(diff['fixed'])}): {', '.join(diff['fixed']) or '-'}",
        f"Regressed ({len(diff['regressed'])}): {', '.join(diff['regressed']) or '-'}",
        f"Still failing ({len(diff['still_failing'])}): {', '.join(diff['still_failing']) or '-'}",
    ]
    return "\n".join(lines) + "\n"
