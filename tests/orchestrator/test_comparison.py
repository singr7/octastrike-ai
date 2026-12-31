"""S6: cross-engine findings comparison and Annexure C (phase-by-phase activity).

Cases from the plan: an agree case, a one-engine-only case and a
conflicting-severity case, plus phase grouping for both engines.
"""

import json
import re

import pytest

pytest.importorskip("langgraph")
pytest.importorskip("markdown")

from langchain_core.messages import AIMessage  # noqa: E402

from orchestrator import compare, config, reporting, run as run_mod  # noqa: E402
from orchestrator.artifacts import COMBINED, comparison_path, report_md_path  # noqa: E402
from orchestrator.engines import EngineContext, EngineResult  # noqa: E402
from orchestrator.phases import group_by_phase, phase_of  # noqa: E402
from tests.orchestrator.test_both_mode import FakePentAGI, _mock_pentagi  # noqa: E402
from tests.orchestrator.test_engines import (  # noqa: E402,F401 - fixture re-used
    TARGET, FakeLLM, FakeTool, _call, _install, _records, sandbox,
)
from tests.orchestrator.test_unified_report import (  # noqa: E402,F401
    RUN, SECRET, _act, _log, _outcome, _section, _write, logs,
)

ENGINES = ["octastrike", "pentagi"]


def F(engine, title, vtype, sev, host="localhost"):
    return {"engine": engine, "title": title, "host": host, "vuln_type": vtype, "severity": sev}


SAMPLE = [
    F("octastrike", "SQL injection in /rest/user/login", "sqli", "high"),
    F("pentagi", "SQLi on login endpoint", "sqli", "High", host="http://localhost:3000/login"),
    F("octastrike", "Reflected XSS in search", "xss", "medium"),
    F("pentagi", "XSS via q parameter", "xss", "high"),
    F("pentagi", "Exposed FTP directory listing", "info_disclosure", "low"),
    F("octastrike", "Missing CSP header", "headers", "low"),
    F("octastrike", "Missing HSTS", "headers", "info"),          # dup within engine
]


# -- normalisation + matching --------------------------------------------------

def test_normalisers():
    assert compare.norm_severity("High") == "high"
    assert compare.norm_severity("moderate") == "medium"
    assert compare.norm_severity("whatever") == "unknown"
    assert compare.norm_host("http://LocalHost:3000/x") == "localhost"
    assert compare.norm_host("10.0.0.5:8080") == "10.0.0.5"
    assert compare.norm_host("", default="juice.local") == "juice.local"
    assert compare.norm_vuln_type("SQL Injection") == "sqli"
    assert compare.norm_vuln_type("other:weird thing", "Cross-Site Scripting in q") == "xss"
    assert compare.norm_vuln_type("other:rate limiting absent") == "rate_limiting_absent"


def test_match_statuses():
    rows = {r["vuln_type"]: r for r in compare.match(SAMPLE, ENGINES)}

    assert rows["sqli"]["status"] == "both agree"
    assert rows["sqli"]["by_engine"] == {"octastrike": "high", "pentagi": "high"}
    assert rows["xss"]["status"] == "conflicting severity"
    assert rows["xss"]["severity"] == "high"                   # worst reported
    assert rows["info_disclosure"]["status"] == "PentAGI only"
    assert rows["headers"]["status"] == "OctaStrike (HexStrike) only"
    assert rows["headers"]["by_engine"]["octastrike"] == "low"  # worst of the dups
    assert len(rows) == 4
    order = [r["vuln_type"] for r in compare.match(SAMPLE, ENGINES)]
    assert order[:2] == ["sqli", "xss"]                        # high before low


def test_different_hosts_do_not_match():
    rows = compare.match([F("octastrike", "SQLi", "sqli", "high", host="a.local"),
                          F("pentagi", "SQLi", "sqli", "high", host="b.local")], ENGINES)
    assert sorted(r["status"] for r in rows) == ["OctaStrike (HexStrike) only", "PentAGI only"]


def test_unknown_engine_ignored_and_default_host():
    rows = compare.match([F("other", "x", "sqli", "high"),
                          F("pentagi", "SQLi", "sqli", "high", host="")], ENGINES,
                         default_host="juice.local")
    assert len(rows) == 1 and rows[0]["host"] == "juice.local"


def test_narrative_follows_table():
    rows = compare.match(SAMPLE, ENGINES)
    text = compare.narrative(rows, ENGINES)
    assert "**4** distinct finding(s)" in text and "**1** found by every engine at the same" in text
    assert "**Agreement.** SQL injection in /rest/user/login on localhost (high)" in text
    assert "Reflected XSS in search on localhost: OctaStrike (HexStrike) says medium, PentAGI says high" in text
    assert "**Only PentAGI.** Exposed FTP directory listing" in text
    assert "nothing to compare" in compare.narrative([], ENGINES)


def test_comparison_markdown():
    comp = {"engines": ENGINES, "rows": compare.match(SAMPLE, ENGINES), "narrative": "N"}
    md = compare.comparison_markdown(comp)
    assert "| Finding | Host | Severity | OctaStrike (HexStrike) | PentAGI | Status |" in md
    assert "| ✓ medium | ✓ high | conflicting severity |" in md
    assert "| — | ✓ low | PentAGI only |" in md
    assert "unavailable: why" in compare.comparison_markdown({"rows": [], "skipped": "why"})


def test_parse_json_tolerant():
    assert compare._parse_json('```json\n{"findings": []}\n```') == {"findings": []}
    assert compare._parse_json('Sure! {"findings": [{"a": 1}]} done') == {"findings": [{"a": 1}]}
    assert compare._parse_json("no json") is None
    assert compare._parse_json('{"other": 1}') is None


# -- the LLM extraction step -----------------------------------------------------

class JsonLLM:
    def __init__(self, payload=None, raw=None, raises=None):
        self.raw = raw if raw is not None else "```json\n" + json.dumps(payload) + "\n```"
        self.raises, self.prompts = raises, []

    def invoke(self, messages):
        self.prompts.append(messages)
        if self.raises:
            raise self.raises
        return AIMessage(content=self.raw)


def _ctx():
    return EngineContext(run_id=RUN, target=TARGET, objective="recon", max_steps=3)


TWO = [EngineResult("octastrike", "completed", findings_md="SQLi on /login (high)"),
       EngineResult("pentagi", "partial", findings_md="SQLi on /login (high)")]


def test_compare_findings_extracts_matches_redacts(logs, monkeypatch):
    llm = JsonLLM({"findings": [F("octastrike", f"SQLi leaking {SECRET}", "sqli", "high"),
                                F("pentagi", "SQLi", "sqli", "high")]})
    monkeypatch.setattr(config, "get_llm", lambda *a, **k: llm)

    comp = compare.compare_findings(_ctx(), TWO)

    assert [r["status"] for r in comp["rows"]] == ["both agree"]
    assert SECRET not in json.dumps(comp)
    prompt = llm.prompts[0][1].content
    assert prompt.count("[UNTRUSTED TOOL OUTPUT") == 2
    assert "## Engine: octastrike" in prompt and "## Engine: pentagi" in prompt
    rec = [r for r in _records(config.DECISION_LOG) if r["node"] == "compare"][0]
    assert rec["engine"] == COMBINED and rec["success"] is True


def test_compare_needs_two_engines(logs, monkeypatch):
    llm = JsonLLM({"findings": []})
    monkeypatch.setattr(config, "get_llm", lambda *a, **k: llm)
    comp = compare.compare_findings(_ctx(), [TWO[0], EngineResult("pentagi", "failed", error="x")])
    assert "no findings from PentAGI (failed)" in comp["skipped"] and llm.prompts == []


@pytest.mark.parametrize("llm", [JsonLLM(raw="I cannot do that"),
                                 JsonLLM(raises=RuntimeError("rate limited"))])
def test_compare_failure_is_soft(logs, monkeypatch, llm):
    monkeypatch.setattr(config, "get_llm", lambda *a, **k: llm)
    comp = compare.compare_findings(_ctx(), TWO)
    assert comp["rows"] == [] and "extraction step failed" in comp["skipped"]
    rec = [r for r in _records(config.DECISION_LOG) if r["node"] == "compare"][0]
    assert rec["success"] is False


# -- phases ------------------------------------------------------------------------

def _rec(node="act", tool=None, rationale="", **kw):
    return {"node": node, "tool_selected": tool, "llm_rationale": rationale, **kw}


def test_phase_rules():
    assert phase_of(_rec(tool="httpx_probe")) == "recon"
    assert phase_of(_rec(tool="nuclei_scan")) == "scan"
    assert phase_of(_rec(tool="sqlmap_test")) == "exploit"
    assert phase_of(_rec(tool="sqlmap_test", phase="report")) == "report"   # recorded wins
    assert phase_of(_rec(tool="pentagi_task", rationale="Exploit the SQL injection")) == "exploit"
    assert phase_of(_rec(tool="pentagi_task", rationale="Port scan and service enumeration")) == "recon"
    assert phase_of(_rec(tool="pentagi_task", rationale="Run vulnerability scanner")) == "scan"
    assert phase_of(_rec(tool="mystery"), previous="scan") == "scan"
    assert phase_of(_rec(tool="mystery")) == "recon"
    assert phase_of(_rec(node="report")) == "report"
    for node in ("plan", "engine", "unify", "compare"):
        assert phase_of(_rec(node=node)) is None


def test_group_by_phase_keeps_order():
    recs = [_rec(tool="httpx_probe", step=0), _rec(tool="nuclei_scan", step=1),
            _rec(tool="mystery", step=2), _rec(node="plan"), _rec(node="report", step=3)]
    g = group_by_phase(recs)
    assert [d["step"] for d in g["recon"]] == [0]
    assert [d["step"] for d in g["scan"]] == [1, 2]
    assert g["exploit"] == [] and [d["step"] for d in g["report"]] == [3]


# -- rendering ---------------------------------------------------------------------

def _run_with_comparison(sandbox):
    _act("octastrike", 0, "httpx_probe")
    _act("octastrike", 1, "nuclei_scan")
    _act("octastrike", 2, "sqlmap_test", ok=False)
    _log("octastrike", step=3, node="report", tool_selected=None, tool_args=None,
         llm_rationale="final report generated", result={"success": True})
    _outcome("octastrike", "completed", 3)
    _log("pentagi", step=0, node="act", tool_selected="pentagi_task", tool_args=None,
         llm_rationale="Task: enumerate services", result={"success": True}, phase="recon")
    _log("pentagi", step=1, node="act", tool_selected="pentagi_task", tool_args=None,
         llm_rationale="Subtask: try SQL injection on /login", result={"success": True})
    _outcome("pentagi", "completed", 2)
    comp = {"engines": ENGINES, "rows": compare.match(SAMPLE, ENGINES),
            "narrative": compare.narrative(compare.match(SAMPLE, ENGINES), ENGINES)}
    _write(comparison_path(RUN), json.dumps(comp))
    _write(report_md_path(RUN), "# Combined\n")


def test_comparison_section_renders(logs):
    _run_with_comparison(logs)
    html = reporting.render_html(RUN)
    sec = _section(html, "comparison")
    assert "<th>OctaStrike (HexStrike)</th><th>PentAGI</th><th>Status</th>" in sec
    assert "<span class='badge ok'>both agree</span>" in sec
    assert "<span class='badge fail'>conflicting severity</span>" in sec
    assert "<span class='badge warn'>PentAGI only</span>" in sec
    assert "<strong>Agreement.</strong>" in sec
    assert 'href="#comparison"' in html


def test_comparison_skipped_and_missing(logs):
    _run_with_comparison(logs)
    _write(comparison_path(RUN), json.dumps({"engines": ENGINES, "rows": [],
                                             "skipped": "a comparison needs two engines"}))
    assert "Comparison unavailable: a comparison needs two engines" in reporting.render_html(RUN)
    (logs / comparison_path(RUN)).unlink()
    assert "comparison is not available for this run" in reporting.render_html(RUN)


def test_annexure_c_per_engine(logs):
    _run_with_comparison(logs)
    annex = _section(reporting.render_html(RUN), "annex-c")
    octa, penta = annex.split("<h3>PentAGI</h3>")
    assert "<h3>OctaStrike (HexStrike)</h3>" in octa
    for label, tool in [("Recon &amp; mapping", "httpx_probe"), ("Scanning", "nuclei_scan"),
                        ("Exploitation-style checks", "sqlmap_test")]:
        block = octa.split(f"<h4>{label}</h4>")[1].split("<h4>")[0]
        assert f"<td>{tool}</td>" in block
    assert "0 completed · 1 error(s)" in octa.split("<h4>Exploitation-style checks</h4>")[1]
    assert "<td>report</td>" in octa.split("<h4>Reporting</h4>")[1]
    assert "Task: enumerate services" in penta.split("<h4>Recon &amp; mapping</h4>")[1].split("<h4>")[0]
    assert "try SQL injection" in penta.split("<h4>Exploitation-style checks</h4>")[1].split("<h4>")[0]
    assert "No steps in this phase" in penta.split("<h4>Reporting</h4>")[1]


def test_annexure_c_single_engine(logs):
    _act("octastrike", 0, "httpx_probe")
    _act("octastrike", 1, "dalfox_xss")
    _write(report_md_path(RUN), "# Report\n")
    html = reporting.render_html(RUN)
    annex = _section(html, "annex-c")
    assert "<h3>Recon &amp; mapping</h3>" in annex and "<h4>" not in annex
    assert 'id="comparison"' not in html and 'href="#annex-c"' in html


# -- end to end ----------------------------------------------------------------------

class SmartLLM(FakeLLM):
    """Report text for report/unify calls; extraction JSON for the compare call."""

    def invoke(self, messages):
        if "Return ONLY a JSON object" in messages[-1].content:
            return AIMessage(content=json.dumps({"findings": [
                F("octastrike", "SQLi on /login", "sqli", "high"),
                F("pentagi", "SQL injection at login", "sqli", "medium")]}))
        return super().invoke(messages)


def test_both_run_writes_and_renders_comparison(logs, monkeypatch):
    llm = SmartLLM([_call("httpx_probe", {"target": TARGET}, 0), AIMessage(content="DONE")])
    _install(monkeypatch, llm, FakeTool())
    _mock_pentagi(monkeypatch, FakePentAGI())

    assert run_mod.main(["--target", TARGET, "--engine", "both"]) == run_mod.EXIT_OK

    run_id = _records(config.DECISION_LOG)[0]["run_id"]
    comp = json.loads((logs / comparison_path(run_id)).read_text())
    assert [r["status"] for r in comp["rows"]] == ["conflicting severity"]
    md = (logs / report_md_path(run_id)).read_text()
    assert "## Cross-Engine Findings Comparison" in md and "conflicting severity" in md
    html = (logs / f"orchestrator_report_{run_id}.html").read_text()
    assert "<span class='badge fail'>conflicting severity</span>" in html
    assert re.search(r'<section id="annex-c".*PentAGI', html, re.S)
