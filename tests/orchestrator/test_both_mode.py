"""S3: ``--engine both`` runs octastrike then pentagi under one run_id, reports
whichever engines succeeded, and keeps a human stop as a stop for the whole run.

OctaStrike runs for real (fake LLM + fake tool); PentAGI is mocked.
"""

import json

import pytest

pytest.importorskip("langgraph")

from langchain_core.messages import AIMessage  # noqa: E402

from orchestrator import config, run as run_mod  # noqa: E402
from orchestrator.artifacts import demote_headings  # noqa: E402
from orchestrator.engines import (  # noqa: E402
    STATUS_COMPLETED, Engine, EngineResult, engines_for,
)
from orchestrator.logging import DecisionLogger  # noqa: E402
from tests.orchestrator.test_engines import (  # noqa: E402,F401 - fixture re-used
    TARGET, FakeLLM, FakeTool, _call, _install, _records, sandbox,
)

OCTA_REPORT = "# Report\n\n## Findings\n\nSQLi on /login (high)."


class FakePentAGI(Engine):
    name = "pentagi"

    def __init__(self, status=STATUS_COMPLETED, raises=None):
        self.status, self.raises, self.ctx = status, raises, None

    def run(self, ctx):
        self.ctx = ctx
        if self.raises:
            raise self.raises
        DecisionLogger(ctx.run_id, ctx.target, ctx.objective, engine=self.name).log_decision(
            step=0, node="act", tool_selected="pentagi_task", tool_args={"task": "recon"},
            llm_rationale="PentAGI task 1", result={"success": True, "stdout": "port 3000"})
        return EngineResult(self.name, self.status, steps=1,
                            findings_md="# PentAGI report\n\nXSS on /search (medium).")


@pytest.fixture
def octa_ok(sandbox, monkeypatch):
    llm = FakeLLM([_call("httpx_probe", {"target": TARGET}, 0), AIMessage(content="DONE")],
                  report_text=OCTA_REPORT)
    _install(monkeypatch, llm, FakeTool())
    return sandbox


def _mock_pentagi(monkeypatch, engine):
    real = run_mod.get_engine
    monkeypatch.setattr(run_mod, "get_engine",
                        lambda name, **kw: engine if name == "pentagi" else real(name, **kw))


def _report(sandbox, run_id):
    return (sandbox / f"orchestrator_report_{run_id}.md").read_text()


def test_engines_for():
    assert engines_for("both") == ("octastrike", "pentagi")
    assert engines_for("octastrike") == ("octastrike",)


def test_both_with_pentagi_failing_still_reports_octastrike(octa_ok, capsys, monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_TOKEN", "")       # PentAGI can't start
    rc = run_mod.main(["--target", TARGET, "--engine", "both", "--objective", "recon"])

    assert rc == run_mod.EXIT_OK
    recs = _records(config.DECISION_LOG)
    assert len({r["run_id"] for r in recs}) == 1
    outcome = {r["engine"]: r for r in recs if r["node"] == "engine"}
    assert outcome["octastrike"]["success"] is True
    assert outcome["pentagi"]["success"] is False
    assert "PENTAGI_TOKEN is not set" in outcome["pentagi"]["llm_rationale"]

    md = _report(octa_ok, recs[0]["run_id"])
    assert md.startswith("# Combined Assessment Report")
    assert "| OctaStrike (HexStrike) | completed | 1 |" in md
    assert "| PentAGI | failed | 0 | PENTAGI_TOKEN is not set" in md
    assert "### Findings" in md and "SQLi on /login" in md       # headings demoted
    assert (octa_ok / f"orchestrator_report_{recs[0]['run_id']}.html").exists()
    out = capsys.readouterr()
    assert "Partial run: no findings from PentAGI" in out.out
    assert "continuing with the remaining engine" in out.err


def test_both_engines_share_run_and_report(octa_ok, monkeypatch):
    fake = FakePentAGI()
    _mock_pentagi(monkeypatch, fake)

    assert run_mod.main(["--target", TARGET, "--engine", "both"]) == run_mod.EXIT_OK

    recs = _records(config.DECISION_LOG)
    run_id = recs[0]["run_id"]
    assert {r["run_id"] for r in recs} == {run_id} and fake.ctx.run_id == run_id
    assert fake.ctx.target == TARGET
    assert [r["engine"] for r in recs if r["node"] == "act"] == ["octastrike", "pentagi"]
    # octastrike ran first: all its records precede pentagi's
    engines_in_order = [r["engine"] for r in recs]
    assert engines_in_order.index("pentagi") > max(
        i for i, e in enumerate(engines_in_order) if e == "octastrike")

    md = _report(octa_ok, run_id)
    assert "SQLi on /login" in md and "XSS on /search" in md
    assert "## PentAGI" in md and "## PentAGI report" in md


def test_octastrike_failure_still_reports_pentagi(sandbox, monkeypatch):
    monkeypatch.setattr(config, "get_llm", lambda *a, **k: (_ for _ in ()).throw(
        RuntimeError("no API key")))
    _mock_pentagi(monkeypatch, FakePentAGI())

    assert run_mod.main(["--target", TARGET, "--engine", "both"]) == run_mod.EXIT_OK
    run_id = _records(config.DECISION_LOG)[0]["run_id"]
    md = _report(sandbox, run_id)
    assert "| OctaStrike (HexStrike) | failed | 0 | no API key |" in md
    assert "XSS on /search" in md


def test_engine_that_raises_is_contained(octa_ok, monkeypatch):
    _mock_pentagi(monkeypatch, FakePentAGI(raises=ValueError("bad GraphQL")))
    assert run_mod.main(["--target", TARGET, "--engine", "both"]) == run_mod.EXIT_OK
    md = _report(octa_ok, _records(config.DECISION_LOG)[0]["run_id"])
    assert "ValueError: bad GraphQL" in md


def test_all_engines_failed(sandbox, monkeypatch):
    monkeypatch.setattr(config, "get_llm", lambda *a, **k: (_ for _ in ()).throw(
        RuntimeError("no API key")))
    assert run_mod.main(["--target", TARGET, "--engine", "both"]) == run_mod.EXIT_FAILED
    assert not list(sandbox.glob("orchestrator_report_*.md"))


def test_abort_stops_whole_run(sandbox, monkeypatch):
    _install(monkeypatch, FakeLLM([_call("httpx_probe", {"target": TARGET}, 0)]), FakeTool())
    monkeypatch.setattr("builtins.input", lambda *_: "n")
    fake = FakePentAGI()
    _mock_pentagi(monkeypatch, fake)

    rc = run_mod.main(["--target", TARGET, "--engine", "both", "--approve"])

    assert rc == run_mod.EXIT_ABORTED and fake.ctx is None       # pentagi never started


def test_single_engine_output_unchanged(octa_ok):
    """No engine-outcome records or combined wrapper when one engine runs."""
    assert run_mod.main(["--target", TARGET]) == run_mod.EXIT_OK
    recs = _records(config.DECISION_LOG)
    assert "engine" not in {r["node"] for r in recs}
    assert _report(octa_ok, recs[0]["run_id"]) == OCTA_REPORT


def test_demote_headings_skips_code_fences():
    md = "# A\n```\n# not a heading\n```\n## B\n###### six"
    assert demote_headings(md) == "## A\n```\n# not a heading\n```\n### B\n###### six"
