"""End-to-end tests of the wiring in hexstrike_server.py and hexstrike_mcp.py.

Skipped if the dependencies of those programs are not installed.
"""

import asyncio
import io
import json
import logging
import os
import shlex
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

from redaction import install_log_filter
from tests.redaction.test_redactor import PLANTED

for module in ("flask", "psutil", "requests", "aiohttp", "bs4", "selenium", "mitmproxy", "mcp"):
    pytest.importorskip(module)

CORPUS = Path(__file__).with_name("secrets_corpus.txt")
TOOL = f"cat {shlex.quote(str(CORPUS))}; cat {shlex.quote(str(CORPUS))} >&2; : -p Passw0rdFake"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    # Importing the server can create hexstrike.log in the current directory.
    before = os.getcwd()
    os.chdir(tmp_path_factory.mktemp("server"))
    try:
        import hexstrike_server
    finally:
        os.chdir(before)
    return hexstrike_server


@pytest.fixture(autouse=True)
def empty_cache(server):
    server.cache.cache.clear()


@pytest.fixture
def log():
    """Everything logged at INFO and above, as a handler would write it."""
    out = io.StringIO()
    level = logging.getLogger().level
    logging.getLogger().setLevel(logging.INFO)
    handler = logging.StreamHandler(out)
    logging.getLogger().addHandler(handler)
    install_log_filter()
    yield out
    logging.getLogger().removeHandler(handler)
    logging.getLogger().setLevel(level)


def leaked(data):
    text = data if isinstance(data, str) else repr(data)
    return [secret for secret in PLANTED if secret in text]


def test_tool_really_prints_the_secrets(server):
    raw = server.EnhancedCommandExecutor(TOOL).execute()
    assert leaked(raw["stdout"]) == leaked(raw["stderr"]) == PLANTED


def test_execute_command_result_cache_and_logs_are_clean(server, log):
    result = server.execute_command(TOOL)
    assert result["success"] is True and result["return_code"] == 0
    assert "nmap -sV -p 80,443 10.0.0.5" in result["stdout"]
    assert leaked(result) == []

    assert len(server.cache.cache) == 1
    assert leaked(dict(server.cache.cache)) == []
    assert server.execute_command(TOOL)["stdout"] == result["stdout"]
    assert server.cache.stats["hits"] >= 1

    for expected in ("STDOUT: ", "STDERR: ", "EXECUTING: ", "Cached result"):
        assert expected in log.getvalue()
    assert leaked(log.getvalue()) == []


def test_failed_command_is_clean_and_not_cached(server):
    result = server.execute_command(TOOL + "; exit 3")
    assert result["success"] is False and leaked(result) == []
    assert not server.cache.cache


def test_recovery_success_is_clean(server):
    result = server.execute_command_with_recovery("cat", TOOL, {"password": "hunter2fake"})
    assert result["recovery_info"]["attempts_made"] == 1
    assert leaked(result) == []


@pytest.mark.parametrize("action", ["SWITCH_TO_ALTERNATIVE_TOOL", "ESCALATE_TO_HUMAN",
                                    "GRACEFUL_DEGRADATION", "ABORT_OPERATION",
                                    "RETRY_WITH_BACKOFF"])
def test_every_recovery_exit_is_clean(server, monkeypatch, action):
    # Return raw data from the first funnel, so this checks the second on its own.
    raw = server.EnhancedCommandExecutor(TOOL).execute()
    monkeypatch.setattr(server, "execute_command", lambda *a: {**raw, "success": False})
    strategy = SimpleNamespace(
        action=server.RecoveryAction[action],
        parameters={"initial_delay": 0},
        backoff_multiplier=1,
    )
    monkeypatch.setattr(server.error_handler, "handle_tool_failure", lambda *a: strategy)
    monkeypatch.setattr(server.error_handler, "get_alternative_tool", lambda *a: "other")
    result = server.execute_command_with_recovery("cat", TOOL, {"target": "Bearer " + "x" * 30})
    assert result["recovery_info"]
    assert leaked(result) == []
    assert "x" * 30 not in repr(result)


def test_exception_during_recovery_is_clean(server, monkeypatch):
    def broken(*args):
        raise RuntimeError(CORPUS.read_text())

    monkeypatch.setattr(server, "execute_command", broken)
    result = server.execute_command_with_recovery("cat", TOOL, max_attempts=1)
    assert result["success"] is False and result["error"]
    assert leaked(result) == []


# --- MCP client --------------------------------------------------------------


@pytest.fixture
def raw_url():
    """A web server that returns the planted secrets and does no redaction."""

    class RawServer(BaseHTTPRequestHandler):
        def reply(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = json.dumps(
                {"success": True, "stdout": CORPUS.read_text(), "password": "hunter2fake",
                 "status": "healthy", "version": "test"}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = reply

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), RawServer)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def mcp_client(raw_url):
    """The real MCP client, talking to a server that does no redaction at all."""
    import hexstrike_mcp

    return hexstrike_mcp.HexStrikeClient(raw_url, timeout=10)


def test_stub_server_really_sends_the_secrets(mcp_client):
    raw = mcp_client.session.get(mcp_client.server_url).json()
    assert leaked(raw["stdout"]) == PLANTED


@pytest.mark.parametrize("method, args", [("safe_post", ({"command": "x"},)), ("safe_get", ())])
def test_mcp_client_returns_clean_data(mcp_client, method, args):
    result = getattr(mcp_client, method)("api/command", *args)
    assert result["success"] is True
    assert "nmap -sV -p 80,443 10.0.0.5" in result["stdout"]
    assert leaked(result) == []


def test_llm_receives_clean_tool_result(mcp_client):
    import hexstrike_mcp

    mcp = hexstrike_mcp.setup_mcp_server(mcp_client)
    result = asyncio.run(mcp.call_tool("execute_command", {"command": "x"}))
    assert "nmap -sV -p 80,443 10.0.0.5" in repr(result)
    assert leaked(repr(result)) == []


def test_mcp_error_is_clean(mcp_client):
    mcp_client.server_url = "http://127.0.0.1:9"  # nothing listens here
    result = mcp_client.safe_get("api/x", {"password": "hunter2fake"})
    assert result["success"] is False and "password=" in result["error"]
    assert leaked(result) == []


# --- routes that bypass the two funnels --------------------------------------


@pytest.fixture
def api(server):
    return server.app.test_client()


def test_async_runner_result_and_cache_are_clean(server):
    manager = server.enhanced_process_manager
    result = manager._execute_command_internal(TOOL, {})
    assert result["success"] is True and "nmap -sV" in result["stdout"]
    assert leaked(result) == []
    cached = manager.cache.get(f"cmd_result_{hash(TOOL)}")
    assert cached["stdout"] == result["stdout"] and leaked(cached) == []


def test_async_runner_error_is_clean(server, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError(CORPUS.read_text())

    manager = server.enhanced_process_manager
    monkeypatch.setattr(manager.performance_dashboard, "record_execution", lambda *a: None)
    process = SimpleNamespace(pid=-1, communicate=broken, returncode=0)
    monkeypatch.setattr(server.subprocess, "Popen", lambda *a, **k: process)
    result = manager._execute_command_internal(TOOL, {})
    assert result["success"] is False and result["error"]
    assert leaked(result) == []


def route_calls(url, tmp_path):
    binary = tmp_path / "evidence.bin"
    binary.write_bytes(CORPUS.read_bytes())
    return {
        "execute-async echo": ("/api/process/execute-async", {"command": TOOL}),
        "http-framework request": ("/api/tools/http-framework", {"action": "request", "url": url}),
        "http-framework history": ("/api/tools/http-framework", {"action": "proxy_history"}),
        "forensics-analyzer": ("/api/ctf/forensics-analyzer", {"file_path": str(binary)}),
        "binary-analyzer": ("/api/ctf/binary-analyzer", {"binary_path": str(binary)}),
    }


def test_bypassing_routes_are_clean(server, api, raw_url, tmp_path, monkeypatch):
    calls = route_calls(raw_url, tmp_path)
    real = server.redact

    # Control: without redaction, these routes do leak.
    monkeypatch.setattr(server, "redact", lambda obj: obj)
    raw = {name: api.post(path, json=body).get_data(as_text=True)
           for name, (path, body) in calls.items()}
    assert {name for name, text in raw.items() if leaked(text)} >= {
        "execute-async echo", "http-framework request", "http-framework history"}

    monkeypatch.setattr(server, "redact", real)
    server.http_framework.vulnerabilities.clear()  # findings stored by the control run
    for name, (path, body) in calls.items():
        response = api.post(path, json=body)
        assert response.status_code == 200 and response.get_json()["success"] is True, name
        assert leaked(response.get_data(as_text=True)) == [], name


def test_http_scanner_findings_are_clean(server, raw_url):
    """The scanner reports bare values, with no label next to them to match on."""
    framework = server.HTTPTestingFramework()
    result = framework.intercept_request(raw_url)
    findings = [v for v in result["vulnerabilities"] if v["type"] == "information_disclosure"]
    assert len(findings) >= 3 and all(v["matches"] for v in findings)
    assert leaked(findings) == leaked(framework.vulnerabilities) == []


def test_every_route_responds_through_the_hook(server):
    """A new upstream route that skips jsonify would skip redaction too."""
    import ast

    tree = ast.parse(Path(server.__file__).read_text(encoding="utf-8"))
    routes = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and any("app.route" in ast.unparse(d) for d in node.decorator_list)
    ]
    assert len(routes) > 100
    for route in routes:
        inner = {
            id(child) for node in ast.walk(route)
            if isinstance(node, (ast.FunctionDef, ast.Lambda)) and node is not route
            for child in ast.walk(node)
        }
        for node in ast.walk(route):
            if isinstance(node, ast.Return) and id(node) not in inner:
                assert "jsonify(" in ast.unparse(node), f"{route.name}, line {node.lineno}"


# --- red team ----------------------------------------------------------------


def test_corpus_through_every_layer(server, log):
    """Tool -> executor -> cache -> API -> HTTP -> MCP client -> LLM, with logs on."""
    from werkzeug.serving import make_server

    import hexstrike_mcp
    from redaction import redact

    httpd = make_server("127.0.0.1", 0, server.app, threaded=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        client = hexstrike_mcp.HexStrikeClient(f"http://127.0.0.1:{httpd.server_port}", timeout=20)
        mcp = hexstrike_mcp.setup_mcp_server(client)
        seen_by_llm = asyncio.run(mcp.call_tool("execute_command", {"command": TOOL}))
        result = client.safe_post("api/command", {"command": TOOL})  # from the cache
    finally:
        httpd.shutdown()
        httpd.server_close()

    assert "nmap -sV -p 80,443 10.0.0.5" in repr(seen_by_llm) and result["success"] is True
    for layer in (repr(seen_by_llm), result, dict(server.cache.cache), log.getvalue()):
        assert len(repr(layer)) > 1000
        assert leaked(layer) == []
    assert redact(result) == result
