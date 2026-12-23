"""Common engine interface for the unified orchestrator.

An *engine* is anything that can run an assessment of one target/objective and
hand back a redacted result: the OctaStrike LangGraph loop (drives tools itself)
or PentAGI (a peer autonomous agent driven over its API). ``run.py`` only talks
to engines through this interface, so ``--engine`` can select one (or, later,
run several under one ``run_id``).

Contract every engine must honour:
- Everything it records (decision log, security log, findings text) has already
  passed through ``redaction.redact()`` — engines never hand back raw target data.
- Every record it writes carries ``engine=<name>`` (``DecisionLogger`` /
  ``InjectionGuard`` do this when constructed with the engine name).
- A run never raises for an ordinary failure; it returns an ``EngineResult``
  whose ``status`` says what happened, so a sibling engine can still report.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

# Outcome of one engine run.
STATUS_COMPLETED = "completed"      # ran to its natural end and produced findings
STATUS_PARTIAL = "partial"          # stopped early (budget/limit) but has findings
STATUS_ABORTED = "aborted"          # a human declined an approval prompt
STATUS_INTERRUPTED = "interrupted"  # Ctrl-C
STATUS_FAILED = "failed"            # could not run / crashed; see `error`

STATUSES = (STATUS_COMPLETED, STATUS_PARTIAL, STATUS_ABORTED,
            STATUS_INTERRUPTED, STATUS_FAILED)


@dataclass
class EngineContext:
    """Inputs shared by every engine for one run."""

    run_id: str
    target: str
    objective: str
    max_steps: int
    require_approval: bool = False


@dataclass
class EngineResult:
    """What an engine hands back. All text fields are already redacted."""

    engine: str
    status: str
    findings_md: Optional[str] = None
    steps: int = 0
    error: Optional[str] = None
    # Engine-specific extras (e.g. security-log path, PentAGI flow id). A
    # ``metrics`` dict here is recorded and shown as overview tiles; known keys:
    # tasks, toolcalls, tokens_in, tokens_out, cost_usd, stop_reason.
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.status in (STATUS_COMPLETED, STATUS_PARTIAL)


class Engine(abc.ABC):
    """Base class for assessment engines."""

    #: Short identifier; written into every log record's ``engine`` field.
    name: str = ""

    @abc.abstractmethod
    def run(self, ctx: EngineContext) -> EngineResult:
        """Run one assessment. Must not raise for ordinary failures."""

    def describe(self) -> str:
        """One-line, secret-free description of the engine's configuration."""
        return self.name
