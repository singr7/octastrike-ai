"""Back-compat shim: the LangGraph loop now lives in ``orchestrator.engines.octastrike``."""

from .engines.octastrike import (  # noqa: F401 - re-exported
    SYSTEM_PROMPT, AgentState, build_graph, initial_state, _text, _transcript,
)
