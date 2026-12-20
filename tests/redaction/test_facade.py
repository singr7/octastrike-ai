"""Tests for the redaction package facade."""

import io
import logging
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import redaction
from redaction.ruleset import ENV_RULES_PATH

AWS = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    """Start without a singleton and leave global logging as it was."""
    monkeypatch.delenv(ENV_RULES_PATH, raising=False)
    monkeypatch.setattr(redaction, "_redactor", None)
    root = logging.getLogger()
    before = root.handlers[:], root.level
    yield
    root.handlers[:], root.level = before
    for target in (root, logging.lastResort, logging.getLogger("facade"), *root.handlers):
        target.removeFilter(redaction._log_filter)


@pytest.fixture
def stream():
    out = io.StringIO()
    logging.getLogger().addHandler(logging.StreamHandler(out))
    return out


def test_singleton_identity_across_threads():
    seen = []
    threads = [
        threading.Thread(target=lambda: seen.append(redaction.get_redactor())) for _ in range(8)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(seen) == 8 and len({id(r) for r in seen}) == 1


def test_redact_end_to_end():
    out = redaction.redact({"stdout": AWS, "return_code": 0})
    assert out == {"stdout": "AK" + "*" * 18, "return_code": 0}
    assert redaction.redact(out) == out


def test_redact_withholds_data_if_setup_fails(monkeypatch):
    def broken():
        raise RuntimeError(AWS)

    monkeypatch.setattr(redaction, "get_redactor", broken)
    assert redaction.redact({"stdout": AWS}) == {"error": "[REDACTED:ERROR]"}
    assert redaction.redact(AWS) == "[REDACTED:ERROR]"


def test_install_attaches_once(stream):
    for _ in range(3):
        redaction.install_log_filter("facade")
    root = logging.getLogger()
    for target in (root, logging.getLogger("facade"), *root.handlers):
        assert target.filters.count(redaction._log_filter) == 1


def test_records_from_unnamed_loggers_are_redacted(stream):
    # hexstrike_server.py logs as "__main__" or "hexstrike_server", not "hexstrike".
    redaction.install_log_filter("hexstrike")
    logging.getLogger("__main__").warning("STDOUT: %s", AWS)
    logging.getLogger("some.library").warning(AWS)
    assert AWS not in stream.getvalue()
    assert stream.getvalue().count("AK****") == 2


def test_unusable_rules_file_is_reported_loudly(tmp_path, monkeypatch, stream):
    path = tmp_path / "rules.yaml"
    path.write_text("AcmeSecret: [")
    monkeypatch.setenv(ENV_RULES_PATH, str(path))
    redaction.install_log_filter()
    text = stream.getvalue()
    assert text.count("custom rules are NOT active") == 1
    assert "AcmeSecret" not in text
    assert AWS not in str(redaction.redact({"stdout": AWS}))


def test_filter_can_trigger_setup_without_deadlock(tmp_path, monkeypatch, stream):
    # The first record builds the singleton, which logs through the same filter.
    monkeypatch.setenv(ENV_RULES_PATH, str(tmp_path / "missing.yaml"))
    for handler in logging.getLogger().handlers:
        handler.addFilter(redaction._log_filter)
    thread = threading.Thread(
        target=logging.getLogger("x").warning, args=(AWS,), daemon=True
    )
    thread.start()
    thread.join(10)
    assert not thread.is_alive()
    assert "NOT active" in stream.getvalue() and AWS not in stream.getvalue()


def test_works_without_optional_dependencies():
    code = (
        "import sys; sys.modules['yaml'] = sys.modules['cryptography'] = None\n"
        f"import redaction; print(redaction.redact({{'stdout': '{AWS}'}}))"
    )
    root = Path(__file__).parents[2]
    done = subprocess.run([sys.executable, "-c", code], cwd=root, capture_output=True, text=True)
    assert done.returncode == 0 and AWS not in done.stdout + done.stderr
    assert "NOT active" in done.stderr
