"""Configuration + provider-agnostic LLM factory for the orchestrator.

Everything is driven by environment variables so the model can be swapped
(Claude / OpenAI / local) without code changes.

    LLM_PROVIDER   anthropic | openai | ...  (default: anthropic)
    LLM_MODEL      model id for that provider (default: a sensible per-provider one)
    ANTHROPIC_API_KEY / OPENAI_API_KEY  as required by the chosen provider

    OCTASTRIKE_SERVER   base URL of the running server (default http://127.0.0.1:8888)
    OCTASTRIKE_SCOPE    comma-separated allowlist of hostnames tools may target
                        (default: localhost,127.0.0.1)
    OCTASTRIKE_MAX_STEPS        default agent step budget (default 12)
    OCTASTRIKE_REQUIRE_APPROVAL 1/true to pause before every tool call (default 0)
    OCTASTRIKE_DECISION_LOG     path to the JSONL decision log
                                (default orchestrator_decisions.jsonl)
"""

from __future__ import annotations

import os
from typing import Optional

SERVER_URL: str = os.environ.get("OCTASTRIKE_SERVER", "http://127.0.0.1:8888").rstrip("/")

# Hosts the LLM is allowed to point tools at. Everything else is hard-refused.
SCOPE: set[str] = {
    h.strip().lower()
    for h in os.environ.get("OCTASTRIKE_SCOPE", "localhost,127.0.0.1").split(",")
    if h.strip()
}

MAX_STEPS: int = int(os.environ.get("OCTASTRIKE_MAX_STEPS", "12"))

REQUIRE_APPROVAL: bool = os.environ.get("OCTASTRIKE_REQUIRE_APPROVAL", "0").lower() in (
    "1",
    "true",
    "yes",
)

DECISION_LOG: str = os.environ.get("OCTASTRIKE_DECISION_LOG", "orchestrator_decisions.jsonl")

# HTTP timeout (seconds) for a single tool call. Scans can be slow.
TOOL_TIMEOUT: int = int(os.environ.get("OCTASTRIKE_TOOL_TIMEOUT", "900"))

# Approximate requests/second each scanner may send to the target. Scanners run at
# full speed by default (nuclei 150 req/s, ffuf 40 threads, dalfox 100 workers),
# which can exhaust a small target such as Juice Shop. 0 disables throttling.
RATE_LIMIT: int = int(os.environ.get("OCTASTRIKE_RATE_LIMIT", "50"))

# Output token budget. The langchain-anthropic default is only 1024, which — with
# a model's thinking on — gets consumed by the reasoning and starves the answer.
# We don't micromanage thinking (its API differs across model generations, and
# modern Claude models think *adaptively* by default — effort scales to the task).
# Instead we just raise this ceiling so thinking + answer comfortably fit.
MAX_TOKENS: int = int(os.environ.get("OCTASTRIKE_MAX_TOKENS", "16000"))

_DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-5-5",
    "openai": "gpt-4o",
}


def get_llm(
    temperature: Optional[float] = None,
    provider: Optional[str] = None,
    model: Optional[str] = None,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
):
    """Return a LangChain chat model for the configured (or per-job) provider.

    Uses langchain's init_chat_model so any supported provider works; the model
    must support tool calling (bind_tools), which all the defaults do.

    When api_key is provided, it is passed directly to the client constructor
    without mutating os.environ (safe for concurrent BYOK jobs).

    When base_url is provided (or LLM_BASE_URL is set), LLM requests are sent
    to that custom endpoint (for example, Server A's private AI relay).

    We set a generous max_tokens and otherwise leave thinking to the model's
    default (adaptive on modern Claude). temperature is only passed when
    explicitly set — newer Claude models reject it.
    """
    provider = (provider or os.environ.get("LLM_PROVIDER", "anthropic")).lower()
    model = model or os.environ.get("LLM_MODEL") or _DEFAULT_MODELS.get(provider)
    base_url = (base_url or os.environ.get("LLM_BASE_URL") or "").strip() or None
    if not model:
        raise RuntimeError(
            f"No LLM_MODEL set and no default for provider '{provider}'. "
            f"Set LLM_MODEL (and the provider's API key)."
        )

    from langchain.chat_models import init_chat_model

    kwargs = {"model_provider": provider, "max_tokens": MAX_TOKENS}
    if api_key:
        kwargs["api_key"] = api_key
    if base_url:
        kwargs["base_url"] = base_url
    if temperature is not None:
        kwargs["temperature"] = temperature

    return init_chat_model(model, **kwargs)


def describe() -> str:
    """Human-readable summary of the active config (no secrets)."""
    return (
        f"provider={os.environ.get('LLM_PROVIDER', 'anthropic')} "
        f"model={os.environ.get('LLM_MODEL') or _DEFAULT_MODELS.get(os.environ.get('LLM_PROVIDER', 'anthropic'), '?')} "
        f"server={SERVER_URL} scope={sorted(SCOPE)} "
        f"max_steps={MAX_STEPS} require_approval={REQUIRE_APPROVAL} "
        f"max_tokens={MAX_TOKENS} thinking=model-default(adaptive)"
    )
