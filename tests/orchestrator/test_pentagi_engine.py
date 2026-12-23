"""S2: the PentAGI engine, offline. A mock GraphQL server replays the responses
recorded against a live PentAGI in S0 (orchestrator/spikes/samples/): a natural
run, budget breaches (stopFlow then finishFlow), a stall, a provider failure,
provider/profile resolution, Ctrl-C, scope refusal, and redaction of everything
that comes back.
"""

import json
from pathlib import Path

import pytest

httpx = pytest.importorskip("httpx")

from orchestrator import config, run as run_mod  # noqa: E402
from orchestrator.engines import (  # noqa: E402
    STATUS_COMPLETED, STATUS_FAILED, STATUS_INTERRUPTED, STATUS_PARTIAL, EngineContext,
)
from orchestrator.engines import pentagi as pg  # noqa: E402

SAMPLES = Path(__file__).resolve().parents[2] / "orchestrator" / "spikes" / "samples"
TARGET = "http://host.docker.internal:3000"
SECRET = "AKIAABCDEFGHIJKLMNOP"


def _load(name):
    return json.loads((SAMPLES / name).read_text())


def _light(tasks):
    return [{"id": t["id"], "status": t["status"],
             "subtasks": [{"id": s["id"], "status": s["status"]} for s in t["subtasks"]]}
            for t in tasks]


class FakePentAGI:
    """Answers the engine's GraphQL operations from S0 samples.

    ``ticks`` are stats_timeline ticks served one per Poll; the final Poll also
    carries ``final_tasks`` so the engine can see the task ended."""

    def __init__(self, ticks, final_tasks, results, providers=None, stop_raises=None,
                 interrupt_at=None, create_provider_error=None):
        self.ticks, self.final_tasks, self.results = list(ticks), final_tasks, results
        self.providers = providers or [{"name": "anthropic", "type": "anthropic"}]
        self.calls, self.now, self.polls = [], 0.0, 0
        self.stop_raises, self.interrupt_at = stop_raises, interrupt_at
        self.create_provider_error = create_provider_error
        self.created_provider = None

    def handler(self, request):
        body = json.loads(request.content)
        q, v = body["query"], body.get("variables") or {}
        assert request.headers["Authorization"] == "Bearer tkn"
        if "providers {" in q:
            return self._ok({"providers": self.providers})
        if "createProvider" in q:
            self.calls.append("createProvider")
            if self.create_provider_error:
                return httpx.Response(200, json={"errors": [{"message": self.create_provider_error}]})
            self.created_provider = v
            return self._ok({"createProvider": {"id": 9, "name": v["name"], "type": v["type"]}})
        if "createFlow" in q:
            self.calls.append(("createFlow", v["p"]))
            self.flow_input = v["i"]
            return self._ok({"createFlow": {"id": "2", "status": "created"}})
        if "query Poll" in q:
            return self._ok(self._poll())
        if "query Results" in q:
            self.calls.append("results")
            return self._ok(self.results)
        if "stopFlow" in q:
            self.calls.append("stopFlow")
            if self.stop_raises:
                return httpx.Response(200, json={"errors": [{"message": self.stop_raises}]})
            return self._ok({"stopFlow": "success"})
        if "finishFlow" in q:
            self.calls.append("finishFlow")
            return self._ok({"finishFlow": "success"})
        raise AssertionError(f"unexpected query {q[:60]}")

    def _poll(self):
        self.polls += 1
        if self.interrupt_at and self.polls >= self.interrupt_at:
            raise KeyboardInterrupt
        tick = self.ticks.pop(0) if len(self.ticks) > 1 else self.ticks[0]
        last = len(self.ticks) == 1 and tick is self.ticks[0]
        self.now = tick["elapsed_s"]
        return {"flow": {"id": "2", "status": tick["status"], "title": "t"},
                "tasks": self.final_tasks if last else [],
                "usageStatsByFlow": tick["usageStatsByFlow"],
                "toolcallsStatsByFlow": tick["toolcallsStatsByFlow"],
                "flowStatsByFlow": tick["flowStatsByFlow"]}

    @staticmethod
    def _ok(data):
        return httpx.Response(200, json={"data": data})


def _engine(fake, budget=None):
    client = pg.PentAGIClient("https://pentagi", "tkn",
                              transport=httpx.MockTransport(fake.handler))
    return pg.PentAGIEngine(client=client, sleep=lambda s: None, clock=lambda: fake.now,
                            budget=budget or pg.Budget())


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "DECISION_LOG", str(tmp_path / "decisions.jsonl"))
    monkeypatch.setattr(config, "SCOPE", {"host.docker.internal", "localhost"})
    monkeypatch.setattr(config, "PENTAGI_PROVIDER", "")
    monkeypatch.setattr(config, "PENTAGI_MODEL", "")
    monkeypatch.setattr(config, "PENTAGI_CHEAP_MODEL", "")
    monkeypatch.setattr(config, "PENTAGI_FINISH_ON_STOP", True)
    monkeypatch.setattr(config, "PENTAGI_RELEASE_ON_DONE", True)
    return tmp_path


def _records(sandbox, name="decisions.jsonl"):
    path = sandbox / name
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _ctx():
    return EngineContext(run_id="r1", target=TARGET, objective="recon only", max_steps=10)


@pytest.fixture
def natural():
    """S0's natural run (flow 2): 112 ticks, ends `waiting` with the task finished."""
    timeline = _load("stats_timeline.json")["ticks"]
    tasks = _load("tasks.json")
    calls = _load("toolCallLogs.json")
    # Plant a secret in one tool result to prove redaction on the way back.
    calls[3] = dict(calls[3], result=f"found key {SECRET} in /config")
    return timeline, tasks, {"tasks": tasks, "toolCallLogs": calls}


# -- natural completion -----------------------------------------------------

def test_natural_run_completes_from_recorded_responses(sandbox, natural):
    timeline, tasks, results = natural
    fake = FakePentAGI(timeline, _light(tasks), results)

    result = _engine(fake).run(_ctx())

    assert result.status == STATUS_COMPLETED and result.error is None
    assert fake.calls[0] == ("createFlow", "anthropic")
    assert "stopFlow" not in fake.calls
    assert fake.calls[-1] == "finishFlow"              # container released after the end
    m = result.extra["metrics"]
    assert m["toolcalls"] == 51 and m["stop_reason"] is None
    assert m["cost_usd"] == pytest.approx(2.187, abs=0.01)
    assert m["tokens_in"] == 1001588 and m["tasks"] == 1
    assert result.extra["flow_id"] == "2"

    md = result.findings_md
    assert md.startswith("# PentAGI Assessment Report")
    for s in tasks[0]["subtasks"]:
        assert f"### {s['title']}" in md
    assert "Stopped early" not in md

    recs = _records(sandbox)
    assert {r["engine"] for r in recs} == {"pentagi"}
    acts = [r for r in recs if r["node"] == "act"]
    assert len(acts) == result.steps == 40               # 51 minus bookkeeping calls
    assert not {r["tool_selected"] for r in acts} & pg.BOOKKEEPING_TOOLS
    assert all(r["phase"] in ("recon", "scan", "exploit", "report") for r in acts)
    assert recs[0]["node"] == "plan" and recs[0]["tool_selected"] == "createFlow"
    assert recs[-1]["node"] == "report"


def test_everything_returned_is_redacted(sandbox, natural):
    timeline, tasks, results = natural
    result = _engine(FakePentAGI(timeline, _light(tasks), results)).run(_ctx())

    log_text = (sandbox / "decisions.jsonl").read_text()
    assert SECRET not in log_text and SECRET not in result.findings_md
    planted = [r for r in _records(sandbox)
               if r["node"] == "act" and "found key" in (r["result_digest"] or {}).get("stdout_preview", "")]
    assert planted and planted[0]["result_digest"]["redactions"] == [
        {"rule": "aws_access_key", "count": 1}]


def test_scope_drift_is_flagged_from_real_run(sandbox, natural):
    """S0's agent ran `nmap -p-` on the target's IP: both must be flagged."""
    timeline, tasks, results = natural
    _engine(FakePentAGI(timeline, _light(tasks), results)).run(_ctx())
    sec = [json.loads(line) for line in
           (sandbox / "orchestrator_security.jsonl").read_text().splitlines()]
    drift = [e for e in sec if e["kind"] == "pentagi_scope_drift"]
    assert drift and all(e["engine"] == "pentagi" for e in drift)
    flags = {f for e in drift for f in e["detail"]["flags"]}
    assert "full_port_scan" in flags
    assert any(f.startswith("scope_drift:") for f in flags)


def test_flow_input_pins_scope(sandbox, natural):
    timeline, tasks, results = natural
    fake = FakePentAGI(timeline, _light(tasks), results)
    _engine(fake).run(_ctx())
    assert "host host.docker.internal, port 3000 only" in fake.flow_input
    assert "do not run full port-range scans" in fake.flow_input


# -- budget supervisor ------------------------------------------------------

@pytest.mark.parametrize("budget,reason", [
    (pg.Budget(max_cost=0.5), "PENTAGI_MAX_COST"),
    (pg.Budget(max_tokens=200_000), "PENTAGI_MAX_TOKENS"),
    (pg.Budget(max_toolcalls=10), "PENTAGI_MAX_TOOLCALLS"),
    (pg.Budget(wall_clock=300), "PENTAGI_WALL_CLOCK"),
])
def test_breach_stops_then_finishes_and_reports_partial(sandbox, natural, budget, reason):
    timeline, tasks, results = natural
    fake = FakePentAGI(timeline, _light(tasks), results)

    result = _engine(fake, budget).run(_ctx())

    assert result.status == STATUS_PARTIAL
    assert fake.calls[-3:] == ["stopFlow", "results", "finishFlow"]   # data fetched in between
    assert result.extra["metrics"]["stop_reason"].startswith(reason)
    assert "Stopped early" in result.findings_md
    sup = [r for r in _records(sandbox) if r["node"] == "supervisor"]
    assert sup and reason in sup[0]["llm_rationale"] and sup[0]["success"] is True


def test_finish_on_stop_can_be_disabled(sandbox, natural, monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_FINISH_ON_STOP", False)
    timeline, tasks, results = natural
    fake = FakePentAGI(timeline, _light(tasks), results)
    _engine(fake, pg.Budget(max_cost=0.5)).run(_ctx())
    assert "stopFlow" in fake.calls and "finishFlow" not in fake.calls


def test_stop_failure_still_finishes(sandbox, natural):
    timeline, tasks, results = natural
    fake = FakePentAGI(timeline, _light(tasks), results, stop_raises="flow is busy")
    result = _engine(fake, pg.Budget(max_cost=0.5)).run(_ctx())
    assert fake.calls[-1] == "finishFlow" and result.status == STATUS_PARTIAL
    sup = [r for r in _records(sandbox) if r["node"] == "supervisor"][0]
    assert sup["success"] is False


def test_stall_is_detected(sandbox, natural):
    timeline, tasks, results = natural
    frozen = [dict(timeline[20], elapsed_s=t) for t in range(200, 900, 10)]
    fake = FakePentAGI(timeline[:21] + frozen, _light(tasks), results)
    result = _engine(fake, pg.Budget(stall_seconds=300)).run(_ctx())
    assert result.extra["metrics"]["stop_reason"].startswith("stalled")
    assert "stopFlow" in fake.calls


# -- failures ---------------------------------------------------------------

def test_provider_failure_is_an_engine_error(sandbox):
    """S0's stop-test flow: provider out of credit, task failed at once."""
    timeline = _load("stopped/stats_timeline.json")["ticks"][:3]
    tasks = _load("stopped/tasks.json")
    fake = FakePentAGI(timeline, _light(tasks), {"tasks": tasks, "toolCallLogs": []})

    result = _engine(fake).run(_ctx())

    assert result.status == STATUS_FAILED and result.findings_md is None
    assert "credit balance is too low" in result.error
    assert "stopFlow" not in fake.calls                  # nothing running to stop


def test_out_of_scope_target_never_starts_a_flow(sandbox):
    fake = FakePentAGI([], [], {})
    result = _engine(fake).run(EngineContext("r1", "http://evil.example.com", "o", 5))
    assert result.status == STATUS_FAILED and "not in scope" in result.error
    assert fake.calls == []


def test_missing_token(sandbox, monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_TOKEN", "")
    result = pg.PentAGIEngine(budget=pg.Budget()).run(_ctx())
    assert result.status == STATUS_FAILED and "PENTAGI_TOKEN" in result.error


def test_bad_token_is_reported(sandbox):
    client = pg.PentAGIClient("https://pentagi", "tkn", transport=httpx.MockTransport(
        lambda r: httpx.Response(403, json={"status": "error"})))
    result = pg.PentAGIEngine(client=client, budget=pg.Budget()).run(_ctx())
    assert result.status == STATUS_FAILED and "refused the API token" in result.error


def test_ctrl_c_stops_and_finishes_the_flow(sandbox, natural):
    timeline, tasks, results = natural
    fake = FakePentAGI(timeline, _light(tasks), results, interrupt_at=3)
    result = _engine(fake).run(_ctx())
    assert result.status == STATUS_INTERRUPTED
    assert fake.calls[-2:] == ["stopFlow", "finishFlow"]


# -- provider resolution ----------------------------------------------------

PROVIDERS = [{"name": "openai", "type": "openai"}, {"name": "anthropic", "type": "anthropic"},
             {"name": "cheap-claude", "type": "anthropic"}]


def _resolve(**kw):
    fake = FakePentAGI([], [], {}, providers=PROVIDERS, **kw)
    client = pg.PentAGIClient("https://pentagi", "tkn", transport=httpx.MockTransport(fake.handler))
    return pg.PentAGIEngine(client=client).resolve_provider(client), fake


def test_provider_defaults_to_first_enabled(sandbox):
    (name, note), _ = _resolve()
    assert name == "openai" and "same model on every role" in note


def test_named_profile_is_used(sandbox, monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_PROVIDER", "cheap-claude")
    (name, note), _ = _resolve()
    assert name == "cheap-claude" and "profile" in note


def test_unknown_provider_falls_back(sandbox, monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_PROVIDER", "nope")
    (name, _), _ = _resolve()
    assert name == "openai"


def test_cheap_profile_created_when_both_models_set(sandbox, monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "PENTAGI_MODEL", "big")
    monkeypatch.setattr(config, "PENTAGI_CHEAP_MODEL", "small")
    (name, note), fake = _resolve()
    agents = fake.created_provider["agents"]
    assert name == fake.created_provider["name"] and fake.created_provider["type"] == "anthropic"
    assert len(agents) == 13
    assert agents["searcher"] == {"model": "small"} and agents["pentester"] == {"model": "big"}
    assert agents["primaryAgent"] == {"model": "big"}


def test_cheap_profile_failure_falls_back_to_same_model(sandbox, monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "PENTAGI_MODEL", "big")
    monkeypatch.setattr(config, "PENTAGI_CHEAP_MODEL", "small")
    (name, note), _ = _resolve(create_provider_error="model not found")
    assert name == "anthropic" and "not created" in note


# -- CLI --------------------------------------------------------------------

def test_cli_engine_pentagi_writes_report(sandbox, natural, monkeypatch):
    timeline, tasks, results = natural
    fake = FakePentAGI(timeline, _light(tasks), results)
    real = run_mod.get_engine
    monkeypatch.setattr(run_mod, "get_engine",
                        lambda name, **kw: _engine(fake) if name == "pentagi" else real(name, **kw))

    assert run_mod.main(["--target", TARGET, "--engine", "pentagi"]) == run_mod.EXIT_OK
    run_id = _records(sandbox)[0]["run_id"]
    md = (sandbox / f"orchestrator_report_{run_id}.md").read_text()
    assert md.startswith("# PentAGI Assessment Report")
    assert (sandbox / f"orchestrator_report_{run_id}.html").exists()
