"""Tests for per-thread redaction hit counting (count_hits / start_tally)."""

import logging
import threading

import pytest

import redaction
from redaction import count_hits, redact, stop_tally
from redaction.ruleset import ENV_RULES_PATH

AWS = "AKIAIOSFODNN7EXAMPLE"


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.delenv(ENV_RULES_PATH, raising=False)
    monkeypatch.setattr(redaction, "_redactor", None)


def test_counts_by_rule():
    with count_hits() as hits:
        redact({"out": f"key {AWS} mail a@corp.example and b@corp.example"})
    assert hits["aws_access_key"] == 1
    assert hits["email"] == 2


def test_secret_field_value_counted():
    with count_hits() as hits:
        out = redact({"password": "hunter22"})
    assert out["password"] != "hunter22"
    assert sum(hits.values()) >= 1


def test_already_redacted_counts_zero():
    once = redact(f"key {AWS}")
    with count_hits() as hits:
        redact(once)
    assert hits == {}


def test_nested_tally_rolls_up():
    with count_hits() as outer:
        with count_hits() as inner:
            redact(f"key {AWS}")
    assert inner == {"aws_access_key": 1}
    assert outer == {"aws_access_key": 1}


def test_no_tally_no_effect():
    assert stop_tally() == {}
    redact(f"key {AWS}")  # must not fail without an open tally


def test_log_lines_not_counted():
    log = logging.getLogger("hit-count-test")
    redaction.install_log_filter("hit-count-test")
    with count_hits() as hits:
        log.warning("leaked %s", AWS)
    assert hits == {}


def test_tallies_are_per_thread():
    seen = {}

    def other():
        with count_hits() as h:
            redact("x@corp.example")
        seen.update(h)

    with count_hits() as mine:
        t = threading.Thread(target=other)
        t.start()
        t.join()
    assert mine == {}
    assert seen == {"email": 1}
