# Copyright (c) 2026 radpretation.ai. All rights reserved.

"""Logging filter that redacts every record it sees."""

from __future__ import annotations

import logging
import re
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .redactor import Redactor

ERROR_TEXT = "[redaction-error]"


def _begin_tally() -> None:
    from .redactor import start_tally
    start_tally()


def _discard_tally() -> None:
    from .redactor import _stack
    stack = _stack()
    if stack:
        stack.pop()  # dropped, not merged into an outer tally
_KEY_MARKER = "[REDACTED:PRIVATE_KEY_BLOCK]"
_KEY_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_KEY_END = re.compile(r"-----END[^-]+-----")
_MAX_KEY_LINES = 400  # stop hiding lines if a key block never ends

# A line like `name: DB_PASSWORD` makes the next one, `value: ...`, secret.
_PAIR_NAME = re.compile(r"name|key", re.IGNORECASE)
_MAX_CONTEXT = 500
_LINE_BREAK = "[REDACTED:LINE_BREAK]"  # this form always survives redaction

_STANDARD_ATTRS = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}
_formatter = logging.Formatter()


class RedactingLogFilter(logging.Filter):
    """Redacts a record's message, arguments, traceback and extra fields in place.

    Attach it to handlers: a logger's filters do not see records that reach it
    from other loggers.
    """

    def __init__(self, redactor: Redactor | None = None) -> None:
        super().__init__()
        self._redactor = redactor
        # Tool output is logged one line at a time, each stream from its own
        # thread, so secrets that span lines are tracked per thread.
        self._state = threading.local()

    def filter(self, record: logging.LogRecord) -> bool:
        # With several handlers the same record arrives more than once.
        if getattr(record, "_redacted", False) is True:
            return True
        # Log lines are not tool output: keep them out of any hit tally.
        _begin_tally()
        try:
            self._redact(record)
        except Exception:
            _withhold(record)
        finally:
            _discard_tally()
        record._redacted = True
        return True

    def _redact(self, record: logging.LogRecord) -> None:
        redactor = self._redactor
        if redactor is None:
            from . import get_redactor

            redactor = get_redactor()

        # Format first: a secret may only be recognizable once args are filled in.
        message = self._redact_message(record.getMessage(), redactor)
        traceback_text = record.exc_text
        if record.exc_info and not traceback_text:
            traceback_text = _formatter.formatException(record.exc_info)
        if traceback_text:
            traceback_text = redactor.redact_text(traceback_text).text
        stack = redactor.redact_text(record.stack_info).text if record.stack_info else None
        extras = {k: v for k, v in record.__dict__.items() if k not in _STANDARD_ATTRS}
        extras = redactor.redact_obj(extras, _keys_too=False)

        record.msg, record.args = message, ()
        # Formatters print exc_text; dropping exc_info stops them rebuilding it raw.
        record.exc_info, record.exc_text = None, traceback_text
        record.stack_info = stack
        record.__dict__.update(extras)

    def _redact_message(self, text: str, redactor: Redactor) -> str:
        previous = getattr(self._state, "previous", None)
        self._state.previous = None
        text = self._hide_key_lines(text)
        if len(text) <= _MAX_CONTEXT and _PAIR_NAME.search(text):
            self._state.previous = text
        if previous is None:
            return redactor.redact_text(text).text
        both = redactor.redact_text(f"{previous}\n{_LINE_BREAK}{text}").text
        # Without the marker, redaction failed and text must be withheld.
        return both.split(_LINE_BREAK, 1)[1] if _LINE_BREAK in both else ERROR_TEXT

    def _hide_key_lines(self, text: str) -> str:
        """Hide private keys that are spread over several records."""
        remaining = getattr(self._state, "remaining", 0)
        if remaining:
            end = _KEY_END.search(text)
            if not end:
                self._state.remaining = remaining - 1
                return _KEY_MARKER
            self._state.remaining = 0
            text = _KEY_MARKER + text[end.end():]
        begin = None
        for begin in _KEY_BEGIN.finditer(text):
            pass
        if begin and not _KEY_END.search(text, begin.end()):
            self._state.remaining = _MAX_KEY_LINES
            text = text[: begin.start()] + _KEY_MARKER
        return text


def _withhold(record: logging.LogRecord) -> None:
    """Strip a record that could not be redacted."""
    record.msg, record.args = ERROR_TEXT, ()
    record.exc_info = record.exc_text = record.stack_info = None
    for name in set(record.__dict__) - _STANDARD_ATTRS:
        setattr(record, name, ERROR_TEXT)
