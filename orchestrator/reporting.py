"""Render a polished, print-ready HTML (and optional PDF) assessment report.

Assembles the three artifacts a run already produces — the LLM's Markdown report,
the decision log, and the security-event log — into one self-contained HTML file:

    cover + Run Overview  ->  Executive Summary / detailed findings
                          ->  Data Redaction (what was masked, by rule)
                          ->  Annexure A: LLM Decision Log
                          ->  Annexure B: Security Events
                          ->  Annexure C: Phase-by-Phase Activity

A multi-engine run (``--engine both``) is laid out per engine instead: overview
tiles per engine plus combined totals (with PentAGI's cost/token/tool-call
metrics when recorded), the unified executive summary, findings per engine, a
per-engine Data Redaction breakdown, a cross-engine findings comparison, and an
Engine column in Annexures A and B. Annexure C groups each engine's steps into
recon -> scan -> exploit -> report.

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
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import markdown as _md

from redaction import get_redactor

from . import config
from .artifacts import (
    COMBINED, DEFAULT_ENGINE, UNIFIED, comparison_path, demote_headings, report_md_path,
)
from .engines import display_name
from .phases import PHASES, group_by_phase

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


_WHOLE_REPORT = re.compile(r"orchestrator_report_[^.]+\.md$")


def _report_md_path(run_id: str) -> Optional[str]:
    p = report_md_path(run_id)
    if os.path.exists(p):
        return p
    # Fallback: the newest whole-run report (not a per-engine/unified part).
    hits = sorted(h for h in glob.glob("orchestrator_report_*.md")
                  if _WHOLE_REPORT.match(os.path.basename(h)))
    return hits[-1] if hits else None


def _read(path: str) -> str:
    if not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _md_html(text: str) -> str:
    return _md.markdown(text, extensions=["tables", "fenced_code", "sane_lists"])


# ---------------------------------------------------------------------------
# Engines
# ---------------------------------------------------------------------------

def _engine_of(rec: Dict[str, Any]) -> str:
    return rec.get("engine") or DEFAULT_ENGINE


def _engines(decisions: List[Dict]) -> List[str]:
    """Engines seen in the run, in first-seen order (run-wide records excluded)."""
    seen: List[str] = []
    for d in decisions:
        e = _engine_of(d)
        if e != COMBINED and e not in seen:
            seen.append(e)
    return seen


def _of_engine(rows: List[Dict], engine: str) -> List[Dict]:
    return [r for r in rows if _engine_of(r) == engine]


def _outcome(decisions: List[Dict], engine: str) -> Optional[Dict[str, Any]]:
    """The engine's recorded outcome (multi-engine runs), latest wins."""
    found = None
    for d in _of_engine(decisions, engine):
        if d.get("node") == "engine" and isinstance(d.get("engine_outcome"), dict):
            found = d["engine_outcome"]
    return found


_OUTCOME_BADGE = {"completed": "ok", "partial": "warn"}

# PentAGI (S2) reports these in EngineResult.extra["metrics"]; shown when present.
_METRICS = [
    ("tasks", "Tasks"),
    ("toolcalls", "Tool calls"),
    ("tokens_in", "LLM tokens in"),
    ("tokens_out", "LLM tokens out"),
    ("cost_usd", "LLM cost (USD)"),
    ("stop_reason", "Stopped because"),
]


def _fmt_metric(key: str, v: Any) -> str:
    if key == "cost_usd" and isinstance(v, (int, float)):
        return f"${v:,.4f}"
    if isinstance(v, int):
        return f"{v:,}"
    return str(v)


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


def _act_counts(decisions: List[Dict]):
    """(tool runs, completed, errors, blocked) over the act steps."""
    acts = [d for d in decisions if d.get("node") == "act"]
    blocked = [d for d in acts if "blocked" in _status(d)]
    ran = [d for d in acts if d not in blocked]
    ok = sum(1 for d in ran if d.get("success") is True)
    failed = sum(1 for d in ran if d.get("success") is False)
    return len(acts), ok, failed, len(blocked)


def _redacted_total(decisions: List[Dict]) -> Any:
    totals, _, tracked = _redaction_totals(decisions)
    return sum(totals.values()) if tracked else "not recorded"


def _tiles(cells) -> str:
    tiles = "".join(
        f"<div class='tile'><div class='tile-k'>{_esc(k)}</div>"
        f"<div class='tile-v'>{_esc(v)}</div></div>"
        for k, v in cells
    )
    return f"<div class='tiles'>{tiles}</div>"


def _overview(run_id: str, decisions: List[Dict], security: List[Dict],
              meta: Dict[str, Any]) -> str:
    n_acts, ok, failed, n_blocked = _act_counts(decisions)
    redacted = _redacted_total(decisions)
    cells = [
        ("Target", meta.get("target", "—")),
        ("Tool runs", n_acts),
        ("Completed / Errors / Blocked", f"{ok} / {failed} / {n_blocked}"),
        ("Values redacted", redacted),
        ("Security events", len(security)),
        ("Decisions logged", len(decisions)),
    ]
    return _tiles(cells)


def _outcome_badge(outcome: Optional[Dict[str, Any]]) -> str:
    if not outcome:
        return "<span class='badge na'>outcome not recorded</span>"
    status = str(outcome.get("status") or "unknown")
    cls = _OUTCOME_BADGE.get(status, "fail")
    note = f" <span class='muted small'>{_esc(outcome['error'])}</span>" if outcome.get("error") else ""
    return f"<span class='badge {cls}'>{_esc(status)}</span>{note}"


def _overview_multi(engines: List[str], decisions: List[Dict], security: List[Dict],
                    meta: Dict[str, Any]) -> str:
    n_acts, ok, failed, n_blocked = _act_counts(decisions)
    produced = sum(1 for e in engines
                   if (_outcome(decisions, e) or {}).get("status") in _OUTCOME_BADGE)
    combined = _tiles([
        ("Target", meta.get("target", "—")),
        ("Engines with findings", f"{produced} of {len(engines)}"),
        ("Tool runs / tasks (all engines)", n_acts),
        ("Completed / Errors / Blocked", f"{ok} / {failed} / {n_blocked}"),
        ("Values redacted (all engines)", _redacted_total(decisions)),
        ("Security events", len(security)),
    ])
    parts = ["<h3>Combined</h3>", combined]
    for e in engines:
        dec, sec = _of_engine(decisions, e), _of_engine(security, e)
        outcome = _outcome(decisions, e)
        e_acts, e_ok, e_failed, e_blocked = _act_counts(dec)
        cells = [
            ("Tool runs / tasks", e_acts),
            ("Completed / Errors / Blocked", f"{e_ok} / {e_failed} / {e_blocked}"),
            ("Values redacted", _redacted_total(dec)),
            ("Security events", len(sec)),
        ]
        metrics = (outcome or {}).get("metrics") or {}
        cells += [(label, _fmt_metric(k, metrics[k])) for k, label in _METRICS
                  if metrics.get(k) is not None]
        parts.append(f"<h3>{_esc(display_name(e))} &nbsp;{_outcome_badge(outcome)}</h3>")
        parts.append(_tiles(cells))
    return "\n".join(parts)


def _engine_cell(rec: Dict[str, Any]) -> str:
    e = _engine_of(rec)
    return f"<td>{_esc('Combined' if e == COMBINED else display_name(e))}</td>"


def _grouped(decisions: List[Dict], engines: List[str]) -> List[Dict]:
    """Records grouped by engine (run order kept within each), run-wide last."""
    order = {e: i for i, e in enumerate(engines)}
    return sorted(decisions, key=lambda d: order.get(_engine_of(d), len(order)))


def _decision_rows(decisions: List[Dict], show_engine: bool = False) -> str:
    out = []
    for d in decisions:
        preview = ""
        rd = d.get("result_digest") or {}
        if isinstance(rd, dict) and rd.get("stdout_preview"):
            preview = f"<div class='preview'>{_esc(rd['stdout_preview'][:400])}</div>"
        out.append(
            "<tr>"
            + (_engine_cell(d) if show_engine else "") +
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
        out.append(f"<tr><td colspan='{9 if show_engine else 8}' class='muted'>"
                   "No decisions recorded.</td></tr>")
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


def _rule_meta(name: str, info: Dict[str, Any]):
    """(category, action text) for a rule name."""
    rule = info["rules"].get(name)
    group = rule.group if rule else ("engine" if name == "error" else "—")
    if rule:
        eff = "mask" if rule.action == "tokenize" and not info["tokenize"] else rule.action
        action = _ACTION_TEXT.get(eff, eff)
    else:
        action = "withheld (redaction error)" if name == "error" else "—"
    return group, action


def _redaction_by_engine(decisions: List[Dict], engines: List[str],
                         info: Dict[str, Any]) -> str:
    per = {e: _redaction_totals(_of_engine(decisions, e)) for e in engines}
    totals, _, tracked = _redaction_totals(decisions)
    summary = "".join(
        f"<li><strong>{_esc(display_name(e))}</strong>: "
        + (f"{sum(t.values())} value(s) across {len(t)} rule(s)" if tr
           else "<span class='muted'>counts not recorded</span>")
        + "</li>"
        for e, (t, _, tr) in per.items())
    head = f"<ul>{summary}</ul>"
    if not tracked:
        return head + ("<p class='muted'>Redaction counts were not recorded for this run. "
                       "Redaction was still applied.</p>")
    if not totals:
        return head + ("<p><span class='badge ok'>No sensitive values detected</span> "
                       "No engine output in this run matched a redaction rule.</p>")
    cols = "".join(f"<th>{_esc(display_name(e))}</th>" for e in engines)
    rows = []
    for name, n in sorted(totals.items(), key=lambda kv: (-kv[1], kv[0])):
        group, action = _rule_meta(name, info)
        cells = "".join(f"<td class='num'>{per[e][0].get(name, 0)}</td>" for e in engines)
        rows.append(f"<tr><td><code>{_esc(name)}</code></td><td>{_esc(group)}</td>"
                    f"<td>{_esc(action)}</td>{cells}<td class='num'><strong>{n}</strong></td></tr>")
    foot = "".join(f"<td class='num'>{sum(per[e][0].values())}</td>" for e in engines)
    return (head + f"<p><strong>{sum(totals.values())}</strong> value(s) redacted in total.</p>"
            f"<table><thead><tr><th>Rule</th><th>Category</th><th>Action</th>{cols}"
            f"<th>Total</th></tr></thead><tbody>{''.join(rows)}"
            f"<tr><td colspan='3'><strong>All rules</strong></td>{foot}"
            f"<td class='num'><strong>{sum(totals.values())}</strong></td></tr>"
            "</tbody></table>")


_PENTAGI_LIMITATION = (
    "PentAGI output was redacted by this orchestrator when it was pulled back, before "
    "it was stored, logged or sent to the summarising LLM. PentAGI's own agents, "
    "however, worked on <strong>unredacted</strong> target data and sent it to "
    "PentAGI's own LLM provider; that cannot be redacted from outside PentAGI.")


def _redaction_section(decisions: List[Dict], engines: Optional[List[str]] = None) -> str:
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

    if engines and len(engines) > 1:
        body = _redaction_by_engine(decisions, engines, info)
        if "pentagi" in engines:
            body += f"<p class='muted'>{_PENTAGI_LIMITATION}</p>"
    elif not tracked:
        body = ("<p class='muted'>Redaction counts were not recorded for this run (it "
                "predates redaction reporting). Redaction was still applied.</p>")
    elif not totals:
        body = ("<p><span class='badge ok'>No sensitive values detected</span> "
                "No tool output in this run matched a redaction rule.</p>")
    else:
        rows = []
        for name, n in sorted(totals.items(), key=lambda kv: (-kv[1], kv[0])):
            group, action = _rule_meta(name, info)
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


def _security_rows(security: List[Dict], show_engine: bool = False) -> str:
    out = []
    for s in security:
        detail = s.get("detail")
        detail_str = json.dumps(detail, ensure_ascii=False) if detail is not None else "—"
        out.append(
            "<tr>"
            + (_engine_cell(s) if show_engine else "") +
            f"<td>{_esc(s.get('ts'))}</td>"
            f"<td><span class='badge warn'>{_esc(s.get('kind'))}</span></td>"
            f"<td class='rationale'>{_esc(detail_str)}</td>"
            "</tr>"
        )
    if not out:
        out.append(f"<tr><td colspan='{4 if show_engine else 3}' class='muted'>"
                   "No security events recorded "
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


_STATUS_BADGE = {"both agree": "ok", "conflicting severity": "fail"}


def _found_cell(severity: Optional[str]) -> str:
    if severity:
        return f"<td><span class='badge ok'>✓</span> {_esc(severity)}</td>"
    return "<td><span class='muted'>—</span></td>"


def _comparison_html(run_id: str) -> str:
    raw = _read(comparison_path(run_id))
    try:
        comp = json.loads(raw) if raw.strip() else None
    except ValueError:
        comp = None
    if not comp:
        return ("<p class='muted'>The comparison is not available for this run "
                "(it predates the comparison step, or its file is missing).</p>")
    if comp.get("skipped") and not comp.get("rows"):
        return f"<p class='muted'>Comparison unavailable: {_esc(comp['skipped'])}.</p>"
    engines = comp.get("engines") or []
    narrative = _md_html(comp.get("narrative") or "")
    if not comp.get("rows"):
        return narrative
    head = "".join(f"<th>{_esc(display_name(e))}</th>" for e in engines)
    rows = []
    for r in comp["rows"]:
        by = r.get("by_engine") or {}
        cells = "".join(_found_cell(by.get(e)) for e in engines)
        status = str(r.get("status") or "")
        badge = _STATUS_BADGE.get(status, "warn")
        rows.append(f"<tr><td>{_esc(r.get('title'))}<div class='muted small'>"
                    f"{_esc(r.get('vuln_type'))}</div></td><td>{_esc(r.get('host'))}</td>"
                    f"<td>{_esc(r.get('severity'))}</td>{cells}"
                    f"<td><span class='badge {badge}'>{_esc(status)}</span></td></tr>")
    return (narrative + "<table><thead><tr><th>Finding</th><th>Host</th><th>Severity</th>"
            f"{head}<th>Status</th></tr></thead><tbody>{''.join(rows)}</tbody></table>")


def _phase_step_row(d: Dict[str, Any]) -> str:
    rd = d.get("result_digest") or {}
    preview = ""
    if isinstance(rd, dict) and rd.get("stdout_preview"):
        preview = f"<div class='preview'>{_esc(rd['stdout_preview'][:300])}</div>"
    rationale = str(d.get("llm_rationale") or "")
    if len(rationale) > 400:
        rationale = rationale[:400] + "…"
    return ("<tr>"
            f"<td class='num'>{_esc(d.get('step'))}</td>"
            f"<td>{_esc(d.get('tool_selected') or d.get('node'))}</td>"
            f"<td class='rationale'>{_esc(rationale)}</td>"
            f"<td>{_status(d)}{preview}</td>"
            "</tr>")


def _phase_summary(steps: List[Dict]) -> str:
    n, ok, failed, blocked = _act_counts(steps)
    tools = list(dict.fromkeys(d.get("tool_selected") for d in steps if d.get("tool_selected")))
    bits = [f"{len(steps)} step(s)"]
    if n:
        bits.append(f"{ok} completed · {failed} error(s) · {blocked} blocked")
    if tools:
        bits.append("tools: " + ", ".join(tools))
    return " · ".join(bits)


def _phase_annex(decisions: List[Dict], engines: List[str], multi: bool) -> str:
    parts = []
    for e in engines:
        groups = group_by_phase(_of_engine(decisions, e))
        if multi:
            parts.append(f"<h3>{_esc(display_name(e))}</h3>")
        for pid, label in PHASES:
            steps = groups[pid]
            tag = "h4" if multi else "h3"
            if not steps:
                parts.append(f"<{tag}>{_esc(label)}</{tag}>"
                             "<p class='muted small'>No steps in this phase.</p>")
                continue
            parts.append(
                f"<{tag}>{_esc(label)}</{tag}><p class='muted small'>{_esc(_phase_summary(steps))}</p>"
                "<table><thead><tr><th>#</th><th>Tool / step</th><th>What it did</th>"
                "<th>Result</th></tr></thead><tbody>"
                + "".join(_phase_step_row(d) for d in steps) + "</tbody></table>")
    if not parts:
        return "<p class='muted'>No activity recorded.</p>"
    return "\n".join(parts)


def _engine_findings(run_id: str, engines: List[str], decisions: List[Dict]) -> str:
    parts = []
    for e in engines:
        md = _read(report_md_path(run_id, e))
        if md.strip():
            body = _md_html(demote_headings(md, 3))  # section h2 > engine h3 > report h4+
        else:
            outcome = _outcome(decisions, e) or {}
            why = outcome.get("error") or outcome.get("status") or "no report file found"
            body = f"<p class='muted'>No findings from this engine ({_esc(why)}).</p>"
        parts.append(f"<h3>{_esc(display_name(e))}</h3>\n{body}")
    return "\n".join(parts)


def _unified_html(run_id: str) -> str:
    md = _read(report_md_path(run_id, UNIFIED))
    if md.strip():
        return _md_html(md)
    return ("<p class='muted'>The unified summary is not available for this run (no engine "
            "produced findings, or the summarising LLM call failed). See the per-engine "
            "findings below.</p>")


def render_html(run_id: str) -> str:
    decisions = _load_jsonl(DECISION_LOG, run_id)
    security = _load_jsonl(SECURITY_LOG, run_id)
    engines = _engines(decisions)
    multi = len(engines) > 1

    # metadata from the first decision record we have
    meta = decisions[0] if decisions else {}
    target = meta.get("target", "—")
    objective = meta.get("objective", "—")

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    model = os.environ.get("LLM_MODEL", "—")

    if multi:
        names = ", ".join(display_name(e) for e in engines)
        cover_extra = f" &nbsp;·&nbsp;\n      <strong>Engines:</strong> {_esc(names)}"
        toc = """<a href="#overview">Run Overview</a>
    <a href="#unified">Unified Summary</a>
    <a href="#comparison">Engine Comparison</a>
    <a href="#report">Findings by Engine</a>
    <a href="#redaction">Data Redaction</a>
    <a href="#annex-a">Annexure A · Decisions</a>
    <a href="#annex-b">Annexure B · Security</a>
    <a href="#annex-c">Annexure C · Phases</a>"""
        overview = _overview_multi(engines, decisions, security, meta)
        middle = f"""<section id="unified" class="report-body">
    <h2>Unified Executive Summary</h2>
    <p class="muted small">Written by one LLM call over every engine's redacted findings,
    treated as untrusted data. Findings with the same host, vulnerability type and severity
    are merged into one row.</p>
    {_unified_html(run_id)}
  </section>

  <section id="comparison" class="report-body">
    <h2>Cross-Engine Findings Comparison</h2>
    <p class="muted small">Each engine's findings were extracted by one LLM call (reading
    only, over redacted data treated as untrusted) and then matched <em>in code</em> on host
    and vulnerability type: <em>both agree</em> = same severity; <em>conflicting
    severity</em> = both found it but rated it differently; <em>… only</em> = a single engine
    reported it.</p>
    {_comparison_html(run_id)}
  </section>

  <section id="report" class="report-body">
    <h2>Findings by Engine</h2>
    {_engine_findings(run_id, engines, decisions)}
  </section>"""
        annex_a_intro = ("Every step each engine took, grouped by engine, with its stated "
                         "rationale and the (redacted) result. <em>Combined</em> rows are "
                         "run-wide steps such as the unified summary.")
        engine_th = "<th>Engine</th>"
        decision_rows = _decision_rows(_grouped(decisions, engines), show_engine=True)
        security_rows = _security_rows(_grouped(security, engines), show_engine=True)
        footer_extra = (f"<br>{_PENTAGI_LIMITATION}" if "pentagi" in engines else "")
        annex_c_intro = ("Each engine's steps grouped into recon &amp; mapping → scanning → "
                         "exploitation-style checks → reporting, with what it did and the "
                         "(redacted) result of each step. OctaStrike phases come from the "
                         "tool used; PentAGI phases from the phase it recorded, else its "
                         "task wording.")
    else:
        md_path = _report_md_path(run_id)
        report_md = _read(md_path) if md_path else ""
        report_html = (_md_html(report_md) if report_md.strip()
                       else "<p class='muted'>No narrative report available.</p>")
        cover_extra = ""
        toc = """<a href="#overview">Run Overview</a>
    <a href="#report">Assessment &amp; Findings</a>
    <a href="#redaction">Data Redaction</a>
    <a href="#annex-a">Annexure A · Decisions</a>
    <a href="#annex-b">Annexure B · Security</a>
    <a href="#annex-c">Annexure C · Phases</a>"""
        overview = _overview(run_id, decisions, security, meta)
        middle = f"""<section id="report" class="report-body">
    <h2>Executive Summary &amp; Findings</h2>
    {report_html}
  </section>"""
        annex_a_intro = ("Every step the model took, in order, with its stated rationale and the\n"
                         "    (redacted) tool result. This is the full audit trail of the autonomous run.")
        engine_th = ""
        decision_rows = _decision_rows(decisions)
        security_rows = _security_rows(security)
        footer_extra = ""
        annex_c_intro = ("The run's steps grouped into recon &amp; mapping → scanning → "
                         "exploitation-style checks → reporting, with what each step did "
                         "and its (redacted) result. Phases come from the tool used.")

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
      <strong>Generated:</strong> {_esc(generated)}{cover_extra}
    </div>
  </header>

  <nav class="toc">
    {toc}
  </nav>

  <section id="overview">
    <h2>Run Overview</h2>
    <p class="muted">Objective: {_esc(objective)}</p>
    {overview}
  </section>

  {middle}

  <section id="redaction">
    <h2>Data Redaction</h2>
    {_redaction_section(decisions, engines if multi else None)}
  </section>

  <section id="annex-a" class="annexure">
    <h2>Annexure A — LLM Decision Log</h2>
    <p class="muted">{annex_a_intro}</p>
    <p class="muted small"><strong>Tool execution</strong> describes the tool run, not
    the decision: <em>completed</em> = the tool ran and exited cleanly (it may still
    report the target unreachable or find nothing — see the preview); <em>tool error</em>
    = the tool or the request to it failed; <em>blocked</em> = the orchestrator refused
    the call (out of scope or unsafe arguments) and nothing ran; <em>n/a</em> = a
    planning or reporting step with no tool. <strong>Redacted</strong> = values masked
    in that step's output.</p>
    <table>
      <thead><tr>{engine_th}<th>#</th><th>Node</th><th>Tool</th><th>Arguments</th><th>Tool execution</th>
      <th>Redacted</th><th>Flags</th><th>Rationale &amp; result preview</th></tr></thead>
      <tbody>{decision_rows}</tbody>
    </table>
  </section>

  <section id="annex-b" class="annexure">
    <h2>Annexure B — Security Events</h2>
    <p class="muted">Prompt-injection detections and blocked tool calls raised by the
    orchestrator's safeguards during the run.</p>
    <table>
      <thead><tr>{engine_th}<th>Timestamp (UTC)</th><th>Event</th><th>Detail</th></tr></thead>
      <tbody>{security_rows}</tbody>
    </table>
  </section>

  <section id="annex-c" class="annexure">
    <h2>Annexure C — Phase-by-Phase Activity</h2>
    <p class="muted">{annex_c_intro}</p>
    {_phase_annex(decisions, engines or [DEFAULT_ENGINE], multi)}
  </section>

  <div class="footer">
    Generated by OctaStrike AI. All tool output in this report was redacted before
    storage and treated as untrusted data. Decisions: {len(decisions)} ·
    Security events: {len(security)}.{footer_extra}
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
