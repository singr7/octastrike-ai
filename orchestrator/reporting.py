"""Render a polished, print-ready HTML (and optional PDF) assessment report.

Assembles the three artifacts a run already produces — the LLM's Markdown report,
the decision log, and the security-event log — into one self-contained HTML file:

    cover + Run Overview  ->  Executive Summary / detailed findings
                          ->  Data Redaction (what was masked, by rule)
                          ->  Annexure A: LLM Decision Log
                          ->  Annexure B: Security Events

The HTML inlines its CSS (no external assets) and carries print styles, so
"Print -> Save as PDF" in any browser produces a clean PDF. If the optional
`weasyprint` package is importable, a PDF is also written directly.

Usage:
    python -m orchestrator.report [--run <run_id>] [--pdf]

With no --run, the most recent run found in the decision log is used. All inputs
are already redacted upstream; cell values are additionally HTML-escaped.
"""

from __future__ import annotations

import argparse
import glob
import html
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import markdown as _md

from redaction import get_redactor

from . import config

DECISION_LOG = config.DECISION_LOG
SECURITY_LOG = os.environ.get("OCTASTRIKE_SECURITY_LOG", "orchestrator_security.jsonl")


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

def _load_jsonl(path: str, run_id: Optional[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not os.path.exists(path):
        return rows
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if run_id is None or rec.get("run_id") == run_id:
                rows.append(rec)
    return rows


def _latest_run_id() -> Optional[str]:
    rows = _load_jsonl(DECISION_LOG, None)
    return rows[-1].get("run_id") if rows else None


def _report_md_path(run_id: str) -> Optional[str]:
    p = f"orchestrator_report_{run_id}.md"
    if os.path.exists(p):
        return p
    hits = sorted(glob.glob("orchestrator_report_*.md"))
    return hits[-1] if hits else None


# ---------------------------------------------------------------------------
# HTML building blocks
# ---------------------------------------------------------------------------

def _esc(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def _fmt_args(args: Optional[Dict[str, Any]]) -> str:
    if not args:
        return "<span class='muted'>—</span>"
    return ", ".join(
        f"<code>{_esc(k)}={_esc(v)}</code>"
        for k, v in args.items() if v not in ("", None, False)
    ) or "<span class='muted'>—</span>"


def _status(d: Dict[str, Any]) -> str:
    """What happened when the tool ran (not whether the decision was right).

    "completed" means the tool process ran and exited cleanly; it says nothing
    about whether a vulnerability was found or the target was reachable.
    """
    if d.get("node") != "act":
        return "<span class='muted'>n/a</span>"
    rd = d.get("result_digest") or {}
    flags = d.get("security_flags") or []
    rc = rd.get("return_code") if isinstance(rd, dict) else None
    exit_note = f"<div class='muted small'>exit code {_esc(rc)}</div>" if rc is not None else ""
    if "blocked_tool_args" in flags:
        return "<span class='badge fail'>blocked: unsafe args</span>"
    if isinstance(rd, dict) and rd.get("out_of_scope"):
        return "<span class='badge fail'>blocked: out of scope</span>"
    if d.get("success") is True:
        return f"<span class='badge ok'>completed</span>{exit_note}"
    if d.get("success") is False:
        return f"<span class='badge fail'>tool error</span>{exit_note}"
    return "<span class='badge na'>unknown</span>"


def _step_redactions(d: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    rd = d.get("result_digest")
    if not isinstance(rd, dict):
        return None
    reds = rd.get("redactions")
    return reds if isinstance(reds, list) else None


def _redacted_cell(d: Dict[str, Any]) -> str:
    reds = _step_redactions(d)
    if reds is None:
        return "<span class='muted'>—</span>"
    total = sum(int(r.get("count") or 0) for r in reds if isinstance(r, dict))
    if not total:
        return "<span class='muted'>0</span>"
    return f"<span class='badge warn'>{total}</span>"


def _flags(flags: Any) -> str:
    if not flags:
        return "<span class='muted'>—</span>"
    return " ".join(f"<span class='badge warn'>{_esc(f)}</span>" for f in flags)


def _overview(run_id: str, decisions: List[Dict], security: List[Dict],
              meta: Dict[str, Any]) -> str:
    acts = [d for d in decisions if d.get("node") == "act"]
    blocked = [d for d in acts if "blocked" in _status(d)]
    ran = [d for d in acts if d not in blocked]
    ok = sum(1 for d in ran if d.get("success") is True)
    failed = sum(1 for d in ran if d.get("success") is False)
    totals, _, tracked = _redaction_totals(decisions)
    redacted = sum(totals.values()) if tracked else "not recorded"
    cells = [
        ("Target", meta.get("target", "—")),
        ("Tool runs", len(acts)),
        ("Completed / Errors / Blocked", f"{ok} / {failed} / {len(blocked)}"),
        ("Values redacted", redacted),
        ("Security events", len(security)),
        ("Decisions logged", len(decisions)),
    ]
    tiles = "".join(
        f"<div class='tile'><div class='tile-k'>{_esc(k)}</div>"
        f"<div class='tile-v'>{_esc(v)}</div></div>"
        for k, v in cells
    )
    return f"<div class='tiles'>{tiles}</div>"


def _decision_rows(decisions: List[Dict]) -> str:
    out = []
    for d in decisions:
        preview = ""
        rd = d.get("result_digest") or {}
        if isinstance(rd, dict) and rd.get("stdout_preview"):
            preview = f"<div class='preview'>{_esc(rd['stdout_preview'][:400])}</div>"
        out.append(
            "<tr>"
            f"<td class='num'>{_esc(d.get('step'))}</td>"
            f"<td>{_esc(d.get('node'))}</td>"
            f"<td>{_esc(d.get('tool_selected') or '—')}</td>"
            f"<td>{_fmt_args(d.get('tool_args'))}</td>"
            f"<td>{_status(d)}</td>"
            f"<td class='num'>{_redacted_cell(d)}</td>"
            f"<td>{_flags(d.get('security_flags'))}</td>"
            f"<td class='rationale'>{_esc(d.get('llm_rationale') or '')}{preview}</td>"
            "</tr>"
        )
    if not out:
        out.append("<tr><td colspan='8' class='muted'>No decisions recorded.</td></tr>")
    return "\n".join(out)


def _redaction_totals(decisions: List[Dict]):
    """Per-rule totals across the run, the steps each rule fired in, and whether
    any step recorded redaction counts at all (older runs did not)."""
    totals: Dict[str, int] = {}
    steps: Dict[str, List[Any]] = {}
    tracked = False
    for d in decisions:
        reds = _step_redactions(d)
        if reds is None:
            continue
        tracked = True
        for r in reds:
            if not isinstance(r, dict):
                continue
            name, n = str(r.get("rule")), int(r.get("count") or 0)
            if n <= 0:
                continue
            totals[name] = totals.get(name, 0) + n
            label = f"{d.get('step')} ({d.get('tool_selected') or d.get('node')})"
            if label not in steps.setdefault(name, []):
                steps[name].append(label)
    return totals, steps, tracked


def _rule_info() -> Dict[str, Any]:
    try:
        rs = get_redactor().ruleset
        rules = {r.name: r for r in rs.active_rules()}
        return {"rules": rules, "count": len(rules),
                "groups": sorted({r.group for r in rules.values()}),
                "default_action": rs.settings.get("default_action"),
                "tokenize": rs.settings.get("tokenize_enabled"),
                "degraded": getattr(rs, "degraded", False)}
    except Exception:  # report must still render
        return {"rules": {}, "count": None, "groups": [], "default_action": None,
                "tokenize": None, "degraded": None}


_ACTION_TEXT = {"mask": "masked", "remove": "removed", "tokenize": "tokenized"}


def _redaction_section(decisions: List[Dict]) -> str:
    totals, steps, tracked = _redaction_totals(decisions)
    info = _rule_info()
    unreported = [d for d in decisions
                  if isinstance(d.get("result_digest"), dict)
                  and d["result_digest"].get("redactions_reported") is False]

    if info["count"] is not None:
        policy = (f"{info['count']} active rules in {len(info['groups'])} categories "
                  f"({_esc(', '.join(info['groups']))}); default action: "
                  f"<strong>{_esc(info['default_action'])}</strong>; reversible "
                  f"tokenization: {'on' if info['tokenize'] else 'off'}.")
        if info["degraded"]:
            policy += (" <span class='badge fail'>rules file unusable — fallback rules "
                       "were active</span>")
    else:
        policy = "<span class='muted'>Ruleset could not be loaded on this host.</span>"

    intro = (
        "<p>Every tool result was passed through the OctaStrike redaction engine on the "
        "server <em>before</em> it was stored, logged or shown to the LLM, and again in "
        "the orchestrator. Secrets and personal data matching a rule were replaced; the "
        "original values never left the server. Only counts and rule names are recorded "
        "here.</p>"
        f"<p class='muted'>Policy (orchestrator host): {policy}</p>"
    )

    if not tracked:
        body = ("<p class='muted'>Redaction counts were not recorded for this run (it "
                "predates redaction reporting). Redaction was still applied.</p>")
    elif not totals:
        body = ("<p><span class='badge ok'>No sensitive values detected</span> "
                "No tool output in this run matched a redaction rule.</p>")
    else:
        rows = []
        for name, n in sorted(totals.items(), key=lambda kv: (-kv[1], kv[0])):
            rule = info["rules"].get(name)
            group = rule.group if rule else ("engine" if name == "error" else "—")
            if rule:
                eff = "mask" if rule.action == "tokenize" and not info["tokenize"] else rule.action
                action = _ACTION_TEXT.get(eff, eff)
            else:
                action = "withheld (redaction error)" if name == "error" else "—"
            rows.append(
                "<tr>"
                f"<td><code>{_esc(name)}</code></td><td>{_esc(group)}</td>"
                f"<td>{_esc(action)}</td><td class='num'>{n}</td>"
                f"<td>{_esc(', '.join(map(str, steps.get(name, []))))}</td>"
                "</tr>"
            )
        body = (
            f"<p><strong>{sum(totals.values())}</strong> value(s) redacted across "
            f"{len(totals)} rule(s).</p>"
            "<table><thead><tr><th>Rule</th><th>Category</th><th>Action</th>"
            "<th>Count</th><th>Steps (tool)</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )
    if unreported:
        body += (f"<p class='muted'>{len(unreported)} step(s) came from a server version "
                 "that does not report its redaction counts; their server-side "
                 "redactions are not included above.</p>")
    body += ("<p class='muted small'>Results served from the server's cache were "
             "redacted when first produced and count zero here.</p>")
    return intro + body


def _security_rows(security: List[Dict]) -> str:
    out = []
    for s in security:
        detail = s.get("detail")
        detail_str = json.dumps(detail, ensure_ascii=False) if detail is not None else "—"
        out.append(
            "<tr>"
            f"<td>{_esc(s.get('ts'))}</td>"
            f"<td><span class='badge warn'>{_esc(s.get('kind'))}</span></td>"
            f"<td class='rationale'>{_esc(detail_str)}</td>"
            "</tr>"
        )
    if not out:
        out.append("<tr><td colspan='3' class='muted'>No security events recorded "
                   "(no injection attempts or blocked tool calls detected).</td></tr>")
    return "\n".join(out)


_CSS = """
:root{--fg:#1a1d24;--muted:#6b7280;--line:#e5e7eb;--accent:#b71c1c;--bg:#fff;
      --ok:#166534;--okbg:#dcfce7;--fail:#991b1b;--failbg:#fee2e2;--warn:#92400e;--warnbg:#fef3c7;}
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
     color:var(--fg);background:#f3f4f6;margin:0;line-height:1.5;font-size:14px}
.page{max-width:900px;margin:24px auto;background:var(--bg);padding:48px 56px;
      box-shadow:0 1px 4px rgba(0,0,0,.08);border-radius:6px}
.cover{border-bottom:3px solid var(--accent);padding-bottom:18px;margin-bottom:8px}
.cover .kicker{color:var(--accent);font-weight:700;letter-spacing:.08em;text-transform:uppercase;font-size:12px}
.cover h1{margin:6px 0 4px;font-size:26px}
.cover .meta{color:var(--muted);font-size:13px}
h2{font-size:19px;margin:34px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:20px 0 6px}
.tiles{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:18px 0}
.tile{border:1px solid var(--line);border-radius:6px;padding:12px 14px;background:#fafafa}
.tile-k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
.tile-v{font-size:16px;font-weight:600;margin-top:4px;word-break:break-word}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px}
th,td{border:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
th{background:#f9fafb;font-weight:600}
td.num{text-align:center;width:40px;color:var(--muted)}
td.rationale{font-size:12.5px}
.preview{margin-top:6px;padding:6px 8px;background:#f6f8fa;border-radius:4px;
         font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;
         color:#374151;white-space:pre-wrap;word-break:break-word;max-height:140px;overflow:auto}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;
     background:#f3f4f6;padding:1px 4px;border-radius:3px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:600}
.badge.ok{color:var(--ok);background:var(--okbg)}
.badge.fail{color:var(--fail);background:var(--failbg)}
.badge.warn{color:var(--warn);background:var(--warnbg);margin:1px}
.badge.na{color:var(--muted);background:#f3f4f6}
.muted{color:var(--muted)}
.small{font-size:11px}
.toc{background:#fafafa;border:1px solid var(--line);border-radius:6px;padding:12px 18px;margin:18px 0}
.toc a{color:var(--accent);text-decoration:none;margin-right:16px;font-size:13px}
.report-body table{font-size:13px}
.annexure{page-break-before:always}
.footer{margin-top:36px;padding-top:12px;border-top:1px solid var(--line);
        color:var(--muted);font-size:11px}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0 12mm}
             .annexure{page-break-before:always}a{color:inherit;text-decoration:none}}
"""


def render_html(run_id: str) -> str:
    decisions = _load_jsonl(DECISION_LOG, run_id)
    security = _load_jsonl(SECURITY_LOG, run_id)

    # metadata from the first decision record we have
    meta = decisions[0] if decisions else {}
    target = meta.get("target", "—")
    objective = meta.get("objective", "—")

    md_path = _report_md_path(run_id)
    report_md = ""
    if md_path and os.path.exists(md_path):
        report_md = open(md_path, encoding="utf-8").read()
    report_html = (_md.markdown(report_md, extensions=["tables", "fenced_code", "sane_lists"])
                   if report_md.strip() else "<p class='muted'>No narrative report available.</p>")

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    model = os.environ.get("LLM_MODEL", "—")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OctaStrike Assessment Report — {_esc(target)}</title>
<style>{_CSS}</style></head>
<body><div class="page">

  <header class="cover">
    <div class="kicker">OctaStrike AI · Security Assessment</div>
    <h1>Penetration Testing Report</h1>
    <div class="meta">
      <strong>Target:</strong> {_esc(target)} &nbsp;·&nbsp;
      <strong>Run:</strong> {_esc(run_id)} &nbsp;·&nbsp;
      <strong>Model:</strong> {_esc(model)} &nbsp;·&nbsp;
      <strong>Generated:</strong> {_esc(generated)}
    </div>
  </header>

  <nav class="toc">
    <a href="#overview">Run Overview</a>
    <a href="#report">Assessment &amp; Findings</a>
    <a href="#redaction">Data Redaction</a>
    <a href="#annex-a">Annexure A · Decisions</a>
    <a href="#annex-b">Annexure B · Security</a>
  </nav>

  <section id="overview">
    <h2>Run Overview</h2>
    <p class="muted">Objective: {_esc(objective)}</p>
    {_overview(run_id, decisions, security, meta)}
  </section>

  <section id="report" class="report-body">
    <h2>Executive Summary &amp; Findings</h2>
    {report_html}
  </section>

  <section id="redaction">
    <h2>Data Redaction</h2>
    {_redaction_section(decisions)}
  </section>

  <section id="annex-a" class="annexure">
    <h2>Annexure A — LLM Decision Log</h2>
    <p class="muted">Every step the model took, in order, with its stated rationale and the
    (redacted) tool result. This is the full audit trail of the autonomous run.</p>
    <p class="muted small"><strong>Tool execution</strong> describes the tool run, not
    the decision: <em>completed</em> = the tool ran and exited cleanly (it may still
    report the target unreachable or find nothing — see the preview); <em>tool error</em>
    = the tool or the request to it failed; <em>blocked</em> = the orchestrator refused
    the call (out of scope or unsafe arguments) and nothing ran; <em>n/a</em> = a
    planning or reporting step with no tool. <strong>Redacted</strong> = values masked
    in that step's output.</p>
    <table>
      <thead><tr><th>#</th><th>Node</th><th>Tool</th><th>Arguments</th><th>Tool execution</th>
      <th>Redacted</th><th>Flags</th><th>Rationale &amp; result preview</th></tr></thead>
      <tbody>{_decision_rows(decisions)}</tbody>
    </table>
  </section>

  <section id="annex-b" class="annexure">
    <h2>Annexure B — Security Events</h2>
    <p class="muted">Prompt-injection detections and blocked tool calls raised by the
    orchestrator's safeguards during the run.</p>
    <table>
      <thead><tr><th>Timestamp (UTC)</th><th>Event</th><th>Detail</th></tr></thead>
      <tbody>{_security_rows(security)}</tbody>
    </table>
  </section>

  <div class="footer">
    Generated by OctaStrike AI. All tool output in this report was redacted before
    storage and treated as untrusted data. Decisions: {len(decisions)} ·
    Security events: {len(security)}.
  </div>

</div></body></html>"""


def write_report(
    run_id: str,
    want_pdf: bool = False,
    output_dir: Optional[str] = None,
) -> Dict[str, Optional[str]]:
    html_doc = render_html(run_id)
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        html_path = os.path.join(output_dir, f"orchestrator_report_{run_id}.html")
    else:
        html_path = f"orchestrator_report_{run_id}.html"
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html_doc)

    pdf_path: Optional[str] = None
    if want_pdf:
        try:
            from weasyprint import HTML  # optional
            pdf_path = (
                os.path.join(output_dir, f"orchestrator_report_{run_id}.pdf")
                if output_dir
                else f"orchestrator_report_{run_id}.pdf"
            )
            HTML(string=html_doc).write_pdf(pdf_path)
        except Exception:
            pdf_path = None  # weasyprint not installed / failed; HTML print-to-PDF still works
    return {"html": html_path, "pdf": pdf_path}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Render an HTML/PDF OctaStrike assessment report")
    p.add_argument("--run", help="run_id (default: most recent in the decision log)")
    p.add_argument("--pdf", action="store_true", help="also write a PDF (needs weasyprint)")
    args = p.parse_args(argv)

    run_id = args.run or _latest_run_id()
    if not run_id:
        print("No runs found in", DECISION_LOG)
        return 1

    paths = write_report(run_id, want_pdf=args.pdf)
    print(f"📄 HTML report: {paths['html']}")
    if args.pdf:
        if paths["pdf"]:
            print(f"📑 PDF report:  {paths['pdf']}")
        else:
            print("ℹ️  PDF not written (weasyprint unavailable). Open the HTML and use "
                  "the browser's Print → Save as PDF.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
