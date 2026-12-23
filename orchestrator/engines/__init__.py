"""Assessment engines behind one interface (see ``engines/base.py``).

    octastrike  the LangGraph loop driving the OctaStrike tool server (default)
    pentagi     PentAGI autonomous agent over its GraphQL API
    both        octastrike then pentagi under one run_id

Engines are imported lazily so selecting one never pulls in another's deps.
"""

from __future__ import annotations

from .base import (  # noqa: F401 - re-exported
    STATUS_ABORTED, STATUS_COMPLETED, STATUS_FAILED, STATUS_INTERRUPTED,
    STATUS_PARTIAL, STATUSES, Engine, EngineContext, EngineResult,
)

DEFAULT_ENGINE = "octastrike"

#: Every value ``--engine`` accepts, implemented or not.
ENGINE_CHOICES = ("octastrike", "pentagi", "both")

#: The subset that can actually run today.
IMPLEMENTED = ("octastrike", "pentagi")

#: Run modes that run several engines, in order, under one run_id.
RUN_MODES = {"both": ("octastrike", "pentagi")}

#: Human-readable engine names for reports and console output.
DISPLAY_NAMES = {"octastrike": "OctaStrike (HexStrike)", "pentagi": "PentAGI"}


def engines_for(choice: str) -> tuple:
    """Engine names an ``--engine`` choice runs, in order."""
    return RUN_MODES.get(choice, (choice,))


def display_name(name: str) -> str:
    return DISPLAY_NAMES.get(name, name)


class EngineNotImplemented(NotImplementedError):
    """Raised for an engine name that is planned but not built yet."""


def get_engine(name: str, **kwargs) -> Engine:
    """Return an engine instance by name."""
    if name == "octastrike":
        from .octastrike import OctaStrikeEngine
        return OctaStrikeEngine(**kwargs)
    if name == "pentagi":
        from .pentagi import PentAGIEngine
        return PentAGIEngine(**kwargs)
    if name in RUN_MODES:
        raise ValueError(f"{name!r} is a run mode, not an engine; see engines_for()")
    if name in ENGINE_CHOICES:
        raise EngineNotImplemented(
            f"engine {name!r} is not implemented yet "
            f"(available: {', '.join(IMPLEMENTED)}; see orchestrator/PENTAGI_INTEGRATION_PLAN.md)"
        )
    raise ValueError(f"unknown engine {name!r} (choices: {', '.join(ENGINE_CHOICES)})")
