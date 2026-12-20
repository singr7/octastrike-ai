"""Tests for redaction.logfilter."""

import io
import logging
import threading

import pytest

from redaction.logfilter import _MAX_KEY_LINES, ERROR_TEXT, RedactingLogFilter
from redaction.redactor import Redactor
from redaction.ruleset import ENV_RULES_PATH, RuleSet
from redaction.vault import TokenVault

AWS = "AKIAIOSFODNN7EXAMPLE"
BEARER = "Bearer abcdefghij0123456789"
EMAIL = "alice.fake@example.com"
KEY_LINES = [
    "-----BEGIN RSA PRIVATE KEY-----",
    "RkFLRUZBS0VGQUtF",
    "Tk9UQVJFQUxLRVk=",
    "-----END RSA PRIVATE KEY-----",
]


@pytest.fixture
def log(monkeypatch):
    """A logger whose two handlers share one filter, plus what each wrote."""
    monkeypatch.delenv(ENV_RULES_PATH, raising=False)
    log_filter = RedactingLogFilter(Redactor(RuleSet.load(), TokenVault()))
    logger = logging.getLogger("test-redaction")
    logger.propagate = False
    logger.setLevel(logging.DEBUG)
    logger.streams = [io.StringIO(), io.StringIO()]
    logger.handlers = [logging.StreamHandler(s) for s in logger.streams]
    for handler in logger.handlers:
        handler.addFilter(log_filter)
    yield logger
    logger.handlers = []


def output(logger):
    first, second = (s.getvalue() for s in logger.streams)
    assert first == second
    return first


@pytest.mark.parametrize("secret", [AWS, BEARER, EMAIL])
def test_message_is_redacted(log, secret):
    log.info(f"📤 STDOUT: {secret} done")
    assert secret not in output(log)
    assert output(log).startswith("📤 STDOUT: ") and output(log).endswith(" done\n")


def test_args_are_redacted(log):
    log.info("key %s count %d", AWS, 3)
    log.info("mail %(m)s", {"m": EMAIL})
    log.info("hydra -p %s host", "Passw0rd")  # only a secret once formatted
    log.info("object: %s", {"password": "hunter22"})
    log.info("100% done")
    text = output(log)
    for secret in (AWS, EMAIL, "Passw0rd", "hunter22"):
        assert secret not in text
    assert "count 3" in text and "100% done" in text


def test_non_string_message(log):
    log.info({"password": "hunter22"})
    log.info(None)
    assert output(log) == "{'password': 'hu******'}\nNone\n"


def test_traceback_stack_and_extra_are_redacted(log):
    log.handlers[0].setFormatter(logging.Formatter("%(message)s %(password)s"))
    log.handlers[1].setFormatter(logging.Formatter("%(message)s %(password)s"))
    try:
        raise ValueError(f"bad key {AWS}")
    except ValueError:
        log.exception("failed", stack_info=True, extra={"password": "hunter22"})
    text = output(log)
    assert AWS not in text and "hunter22" not in text
    assert "Traceback" in text and "ValueError: bad key AK" in text


def test_private_key_logged_line_by_line(log):
    for line in ["before", *KEY_LINES, "after"]:
        log.info("📤 STDOUT: %s", line)
    text = output(log)
    assert not any(line in text for line in KEY_LINES)
    assert "STDOUT: before" in text and "STDOUT: after" in text


@pytest.mark.parametrize(
    "lines",
    [
        ["- name: DB_PASSWORD", "  value: hunter22"],
        ['"name": "csrf_token",', '"value": "hunter22"'],
    ],
)
def test_name_and_value_on_separate_lines(log, lines):
    for line in [*lines, "name: region", "value: us-east-1"]:
        log.info("📤 STDOUT: %s", line)
    text = output(log)
    assert "hunter22" not in text and "hu****" in text
    assert text.count("STDOUT: ") == 4 and "LINE_BREAK" not in text
    assert "value: us-east-1" in text


def test_private_key_in_one_thread_does_not_hide_others(log):
    log.info(KEY_LINES[0])
    other = threading.Thread(target=log.info, args=("other thread",))
    other.start()
    other.join()
    log.info(KEY_LINES[1])
    assert "other thread" in output(log) and KEY_LINES[1] not in output(log)


def test_unfinished_private_key_stops_hiding_eventually(log):
    log.info(KEY_LINES[0])
    for _ in range(_MAX_KEY_LINES):
        log.info("hidden")
    log.info("visible")
    assert "hidden" not in output(log) and "visible" in output(log)


class Unprintable:
    def __str__(self):
        raise RuntimeError(AWS)

    __repr__ = __str__


@pytest.mark.parametrize(
    "msg, args",
    [
        (f"{AWS} %d", ("not a number",)),
        (f"{AWS} %s %s", ("too few",)),
        (f"{AWS} %(missing)s", ({"a": 1},)),
        (Unprintable(), ()),
        (f"{AWS} %s", (Unprintable(),)),
    ],
)
def test_malformed_records_are_withheld(log, msg, args):
    log.info(msg, *args)
    assert output(log) == ERROR_TEXT + "\n"


def test_broken_redactor_withholds_everything():
    class Broken:
        def redact_text(self, text):
            raise RuntimeError

    record = logging.makeLogRecord({"msg": AWS, "exc_text": AWS, "stack_info": AWS, "extra": AWS})
    assert RedactingLogFilter(Broken()).filter(record) is True
    assert AWS not in repr(record.__dict__)
    assert record.getMessage() == ERROR_TEXT
