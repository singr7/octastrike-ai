"""End-to-end tests of the wiring in hexstrike_server.py.

Skipped if the server's own dependencies are not installed.
"""

import io
import logging
import os
import shlex
from pathlib import Path
from types import SimpleNamespace

import pytest

from redaction import install_log_filter
from tests.redaction.test_redactor import PLANTED

for module in ("flask", "psutil", "requests", "aiohttp", "bs4", "selenium", "mitmproxy"):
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
