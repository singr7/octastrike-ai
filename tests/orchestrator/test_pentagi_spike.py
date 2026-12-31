"""S0 spike tooling, offline: query building from introspection, the run loop
(createFlow -> poll + stats -> stopFlow -> fetch), and redaction of saved samples.
A mock GraphQL server stands in for PentAGI."""

import json
import re

import pytest

httpx = pytest.importorskip("httpx")

from orchestrator.spikes import pentagi_spike as spike  # noqa: E402


def _t(kind, name=None, of=None):
    return {"kind": kind, "name": name, "ofType": of}


def S(name):  # scalar
    return _t("SCALAR", name)


def NN(t):
    return _t("NON_NULL", of=t)


def L(t):
    return _t("LIST", of=t)


def O(name):
    return _t("OBJECT", name)


def _f(name, type_, args=()):
    return {"name": name, "type": type_,
            "args": [{"name": a, "type": t, "defaultValue": None} for a, t in args]}


def _obj(name, *fields):
    return {"kind": "OBJECT", "name": name, "fields": list(fields),
            "inputFields": None, "enumValues": None}


FLOW_ID = [("flowId", NN(S("ID")))]
SCHEMA = {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
    "subscriptionType": None,
    "types": [
        _obj("Query",
             _f("flow", NN(O("Flow")), FLOW_ID),
             _f("tasks", L(NN(O("Task"))), FLOW_ID),
             _f("messageLogs", L(NN(O("MessageLog"))), FLOW_ID),
             _f("usageStatsByFlow", NN(O("Usage")), FLOW_ID),
             _f("providers", L(NN(O("Provider"))))),
        _obj("Mutation",
             _f("createFlow", NN(O("Flow")),
                [("modelProvider", NN(S("String"))), ("input", NN(S("String")))]),
             _f("stopFlow", NN(S("String")), FLOW_ID)),
        _obj("Flow", _f("id", NN(S("ID"))), _f("status", NN(_t("ENUM", "StatusType"))),
             _f("title", S("String")), _f("tasks", L(O("Task")))),
        _obj("Task", _f("id", NN(S("ID"))), _f("title", S("String")),
             _f("result", S("String")), _f("subtasks", L(O("Subtask"))),
             _f("flow", O("Flow")), _f("needsArg", S("String"), [("x", NN(S("Int")))])),
        _obj("Subtask", _f("id", NN(S("ID"))), _f("result", S("String"))),
        _obj("MessageLog", _f("id", NN(S("ID"))), _f("type", S("String")),
             _f("result", S("String"))),
        _obj("Usage", _f("totalUsageIn", S("Int")), _f("totalUsageCostIn", S("Float"))),
        _obj("Provider", _f("name", S("String"))),
        {"kind": "ENUM", "name": "StatusType", "fields": None, "inputFields": None,
         "enumValues": [{"name": v} for v in ("created", "running", "finished")]},
    ]}}

SECRET = "AKIAIOSFODNN7EXAMPLE"


class FakePentAGI:
    def __init__(self, finish_after=2):
        self.polls = 0
        self.finish_after = finish_after
        self.ops = []

    def __call__(self, request):
        body = json.loads(request.content)
        q, v = body["query"], body.get("variables") or {}
        op = re.search(r"(query|mutation) (\w+)", q).group(2) if "__schema" not in q else "intro"
        self.ops.append((op, v))
        assert request.headers["Authorization"] == "Bearer tok"
        if op == "intro":
            data = SCHEMA
        elif op == "S0CreateFlow":
            assert v == {"modelProvider": "openai", "input": "recon"}
            data = {"createFlow": {"id": "7", "status": "created"}}
        elif op == "S0Flow":
            self.polls += 1
            st = "finished" if self.polls > self.finish_after else "running"
            data = {"flow": {"id": "7", "status": st}}
        elif op == "S0UsageStatsByFlow":
            data = {"usageStatsByFlow": {"totalUsageIn": 100 * self.polls}}
        elif op == "S0StopFlow":
            data = {"stopFlow": "ok"}
        elif op == "S0Tasks":
            data = {"tasks": [{"id": "1", "title": "recon", "result": f"found key {SECRET}"}]}
        elif op == "S0MessageLogs":
            data = {"messageLogs": [{"id": "1", "type": "report", "result": f"# R\n{SECRET}"}]}
        else:
            return httpx.Response(200, json={"errors": [{"message": f"unknown {op}"}]})
        return httpx.Response(200, json={"data": data})


def _client(fake):
    c = spike.Client("https://pentagi:8443", "/api/v1/graphql", "tok", verify=False)
    c.http = httpx.Client(transport=httpx.MockTransport(fake),
                          headers=dict(c.http.headers))
    return c


def test_query_building_follows_schema():
    s = spike.Schema(SCHEMA)
    doc, variables = s.build("Query", "tasks", {"flowId": "7"}, depth=2)
    assert doc.startswith("query S0Tasks($flowId: ID!) { tasks(flowId: $flowId)")
    assert "subtasks { id result }" in doc
    assert "needsArg" not in doc          # field with a required arg is skipped
    assert variables == {"flowId": "7"}
    with pytest.raises(spike.GraphQLError, match="needs argument flowId"):
        s.build("Query", "tasks", {})
    with pytest.raises(spike.GraphQLError, match="not in the schema"):
        s.build("Query", "nope", {})


def test_drift_reports_missing_plan_fields():
    drift = spike.Schema(SCHEMA).drift()
    assert "toolCallLogs" in drift["Query"]["missing_vs_plan"]
    assert "flow" not in drift["Query"]["missing_vs_plan"]
    assert "putUserInput" in drift["Mutation"]["missing_vs_plan"]


def test_run_polls_stops_fetches_and_redacts(tmp_path):
    fake = FakePentAGI(finish_after=99)
    client = _client(fake)
    samples = spike.Samples(tmp_path)
    args = type("A", (), dict(provider="openai", input="recon", poll=0, stop_after=0.0001,
                              observe_after_stop=0, max_wait=60))()

    assert spike.cmd_run(client, samples, args) == 0

    ops = [o for o, _ in fake.ops]
    assert "S0CreateFlow" in ops and "S0StopFlow" in ops
    timeline = json.loads((tmp_path / "stats_timeline.json").read_text())
    assert timeline["flow_id"] == "7" and timeline["stopFlow_response"] == "ok"
    assert timeline["ticks"][0]["usageStatsByFlow"] == {"totalUsageIn": 100}
    assert "error" in timeline["ticks"][0]["flowStatsByFlow"]   # absent from schema

    saved = "".join(p.read_text() for p in tmp_path.iterdir())
    assert SECRET not in saved
    assert (tmp_path / "report_from_messageLog.md").exists()
    assert samples.hits                                           # counted, not stored
    assert "tok" not in (tmp_path / "createFlow.json").read_text()


def test_run_ends_on_terminal_status(tmp_path):
    fake = FakePentAGI(finish_after=2)
    args = type("A", (), dict(provider="openai", input="recon", poll=0, stop_after=0,
                              observe_after_stop=0, max_wait=60))()
    assert spike.cmd_run(_client(fake), spike.Samples(tmp_path), args) == 0
    ticks = json.loads((tmp_path / "stats_timeline.json").read_text())["ticks"]
    assert [t["status"] for t in ticks] == ["running", "running", "finished"]
    assert "S0StopFlow" not in [o for o, _ in fake.ops]


def test_missing_token_refuses(monkeypatch, tmp_path):
    monkeypatch.delenv("PENTAGI_TOKEN", raising=False)
    assert spike.main(["--out", str(tmp_path), "introspect"]) == 1
