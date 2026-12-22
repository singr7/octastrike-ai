"""Structured, redaction-safe decision logging for the orchestrator.

One JSONL record is written per agent step, capturing what the LLM decided, why,
and what happened. Every field is built from data that has already passed through
``redact()`` (the tool wrappers redact before returning), and the stdlib logger is
run through the redaction log filter as well, so secrets never land on disk here.
"""

from __future__ import annotations

import json
import logging as _stdlib_logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from redaction import install_log_filter, redact

from . import config

# Scrub the orchestrator's own stdlib logs too (matches hexstrike_mcp.py).
install_log_filter("octastrike-orchestrator")
log = _stdlib_logging.getLogger("octastrike-orchestrator")


def _digest(result: Any, limit: int = 1200) -> Dict[str, Any]:
    """Compact, already-redacted summary of a tool result for the log/LLM."""
    if not isinstance(result, dict):
        text = str(result)
        return {"text": text[:limit], "truncated": len(text) > limit}
    stdout = str(result.get("stdout", result.get("output", "")))
    return {
        "success": result.get("success"),
        "return_code": result.get("return_code", result.get("exit_code")),
        "out_of_scope": result.get("out_of_scope", False),
        "error": result.get("error"),
        "stdout_preview": stdout[:limit],
        "stdout_truncated": len(stdout) > limit,
        "redactions": result.get("redactions"),
        "redactions_reported": result.get("redactions_reported"),
    }


class DecisionLogger:
    """Appends one JSONL record per decision to config.DECISION_LOG."""

    def __init__(self, run_id: str, target: str, objective: str,
                 path: Optional[str] = None):
        self.run_id = run_id
        self.target = target
        self.objective = objective
        self.path = path or config.DECISION_LOG

    def log_decision(self, step: int, node: str, tool_selected: Optional[str],
                     tool_args: Optional[Dict[str, Any]], llm_rationale: str,
                     result: Any = None, pre_state_digest: Optional[str] = None,
                     security_flags: Optional[list] = None) -> None:
        record = {
            "run_id": self.run_id,
            "step": step,
            "ts": datetime.now(timezone.utc).isoformat(),
            "node": node,
            "target": self.target,
            "objective": self.objective,
            "tool_selected": tool_selected,
            "tool_args": tool_args,
            "llm_rationale": llm_rationale,
            "pre_state_digest": pre_state_digest,
            "result_digest": _digest(result) if result is not None else None,
            "success": (result.get("success") if isinstance(result, dict) else None),
            "security_flags": security_flags,
        }
        # Belt-and-braces: redact the whole record once more before writing.
        record = redact(record)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        log.info("decision step=%s node=%s tool=%s success=%s",
                 step, node, tool_selected, record["success"])
