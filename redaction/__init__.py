# Copyright (c) 2026 radpretation.ai. All rights reserved.

"""Standalone redaction package shared by hexstrike_server.py and hexstrike_mcp.py.

    from redaction import install_log_filter, redact
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from .logfilter import RedactingLogFilter
from .redactor import ERROR_MARKER, Redactor, start_tally, stop_tally
from .ruleset import RuleSet
from .vault import TokenVault

__all__ = [
    "get_redactor", "redact", "install_log_filter",
    "count_hits", "start_tally", "stop_tally", "HITS_HEADER",
]

# Response header the server uses to report per-request hit counts (JSON object).
HITS_HEADER = "X-Redaction-Hits"

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_redactor: Redactor | None = None
_log_filter = RedactingLogFilter()  # looks up get_redactor() when first used


def get_redactor() -> Redactor:
    """Return the process-wide Redactor, building it on first use."""
    global _redactor
    if _redactor is not None:
        return _redactor
    with _lock:
        if _redactor is not None:
            return _redactor
        _redactor = Redactor(RuleSet.load(), TokenVault())
    # Outside the lock: the log filter calls back into this function.
    _report(_redactor.ruleset)
    return _redactor


def redact(obj: Any) -> Any:
    """Return a redacted copy of obj. On failure the data is withheld."""
    try:
        return get_redactor().redact_obj(obj)
    except Exception:
        return {"error": ERROR_MARKER} if isinstance(obj, dict) else ERROR_MARKER


@contextmanager
def count_hits() -> Iterator[dict[str, int]]:
    """Count, by rule name, the values redacted in this thread inside the block.

        with count_hits() as hits:
            clean = redact(data)
        # hits == {"email": 2, "password_flag": 1}

    Only counts are kept, never the values. Text that an earlier layer already
    redacted counts zero, since redacting it again changes nothing.
    """
    counts = start_tally()
    try:
        yield counts
    finally:
        stop_tally()


def install_log_filter(*logger_names: str) -> None:
    """Redact everything logged through the named loggers and the root logger.

    The filter also goes on those loggers' handlers, because a logger's own
    filters do not see records passed up from other loggers. Safe to call again,
    which is needed if handlers are added later.
    """
    for target in (logging.getLogger(), *map(logging.getLogger, logger_names)):
        target.addFilter(_log_filter)  # does nothing if already attached
        for handler in target.handlers:
            handler.addFilter(_log_filter)
    if logging.lastResort:  # used when no handler is configured
        logging.lastResort.addFilter(_log_filter)
    get_redactor()  # report configuration problems now, not at the first command


def _report(ruleset: RuleSet) -> None:
    problems = "; ".join(ruleset.validate())
    if ruleset.degraded:
        logger.error(
            "REDACTION RULES FILE NOT USABLE. Running on fallback rules; "
            "your custom rules are NOT active. Problems: %s",
            problems,
        )
    elif problems:
        logger.warning("Redaction rules loaded with problems: %s", problems)
    else:
        logger.info("Redaction active with %d rules", len(ruleset.active_rules()))
