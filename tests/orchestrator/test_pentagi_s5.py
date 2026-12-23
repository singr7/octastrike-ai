"""S5: preflight check (no LLM spend) and target mapping for containerized agents."""

import json

import pytest

httpx = pytest.importorskip("httpx")

from orchestrator import config, pentagi_check  # noqa: E402
from orchestrator.engines import EngineContext  # noqa: E402
from orchestrator.engines import pentagi as pg  # noqa: E402

FAIL, OK, WARN = pentagi_check.FAIL, pentagi_check.OK, pentagi_check.WARN


def _client(handler):
    return pg.PentAGIClient("https://pentagi", "tkn", transport=httpx.MockTransport(handler))


def _providers(*names):
    return lambda r: httpx.Response(200, json={"data": {"providers": [
        {"name": n, "type": n} for n in names]}})


@pytest.fixture(autouse=True)
def cfg(monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_PROVIDER", "")
    monkeypatch.setattr(config, "SCOPE", {"localhost"})
    monkeypatch.setattr(config, "PENTAGI_TARGET_MAP",
                        {"localhost": "host.docker.internal", "127.0.0.1": "host.docker.internal"})


def _marks(rows):
    return {check: mark for mark, check, _ in rows}


def test_preflight_all_good():
    rows = pentagi_check.run_checks(_client(_providers("anthropic")), "http://localhost:3000")
    assert _marks(rows) == {"PentAGI reachable": OK, "API token": OK,
                            "LLM provider": OK, "Target in scope": OK}


def test_preflight_bad_token():
    rows = pentagi_check.run_checks(_client(lambda r: httpx.Response(403, json={})))
    assert rows == [(FAIL, "API token", rows[0][2])] and "PENTAGI_TOKEN" in rows[0][2]


def test_preflight_unreachable():
    def down(_):
        raise httpx.ConnectError("refused")
    rows = pentagi_check.run_checks(_client(down))
    assert rows[0][:2] == (FAIL, "PentAGI reachable")


def test_preflight_no_provider_and_out_of_scope():
    rows = pentagi_check.run_checks(_client(_providers()), "http://evil.example.com")
    assert _marks(rows)["LLM provider"] == FAIL and _marks(rows)["Target in scope"] == FAIL


def test_preflight_unknown_provider_warns(monkeypatch):
    monkeypatch.setattr(config, "PENTAGI_PROVIDER", "nope")
    rows = pentagi_check.run_checks(_client(_providers("openai")))
    assert _marks(rows)["LLM provider"] == WARN


def test_preflight_cli_without_token(monkeypatch, capsys):
    monkeypatch.setattr(config, "PENTAGI_TOKEN", "")
    assert pentagi_check.main([]) == 1
    assert "PENTAGI_TOKEN is not set" in capsys.readouterr().out


@pytest.mark.parametrize("target,expected", [
    ("http://localhost:3000/a?b=1", "http://host.docker.internal:3000/a?b=1"),
    ("http://127.0.0.1:3000", "http://host.docker.internal:3000"),
    ("localhost:3000", "host.docker.internal:3000"),
    ("http://juice-shop:3000", "http://juice-shop:3000"),
])
def test_target_map(target, expected):
    assert pg.pentagi_target(target) == expected


def test_flow_gets_mapped_target_but_scope_uses_original(monkeypatch, tmp_path):
    """--target http://localhost:3000 serves both engines: OctaStrike as-is,
    PentAGI's containers as the mapped name; the scope check uses the original."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "DECISION_LOG", str(tmp_path / "d.jsonl"))
    monkeypatch.setattr(config, "PENTAGI_TARGET_MAP", {"localhost": "juice-shop"})
    seen = {}

    def handler(request):
        q = json.loads(request.content)
        if "providers {" in q["query"]:
            return httpx.Response(200, json={"data": {"providers": [{"name": "a", "type": "a"}]}})
        if "createFlow" in q["query"]:
            seen["input"] = q["variables"]["i"]
            return httpx.Response(500, json={"errors": [{"message": "stop here"}]})
        return httpx.Response(200, json={"data": {"stopFlow": "success", "finishFlow": "success"}})

    engine = pg.PentAGIEngine(client=_client(handler), budget=pg.Budget())
    result = engine.run(EngineContext("r", "http://localhost:3000", "recon", 3))
    assert "assessment of http://juice-shop:3000" in seen["input"]
    assert "host juice-shop, port 3000 only" in seen["input"]
    assert result.status == "failed" and "stop here" in result.error
