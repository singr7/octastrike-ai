"""Lightweight PentAGI GraphQL client with budget supervisor.

Talks to PentAGI over localhost (default https://127.0.0.1:8443/api/v1/graphql)
using a Bearer API token created in PentAGI UI -> Settings -> PentAGI API.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests


def _get_verify() -> bool | str:
    ca_cert = os.environ.get("PENTAGI_CA_CERT", "").strip()
    if ca_cert:
        return ca_cert
    return os.environ.get("PENTAGI_VERIFY_SSL", "0").lower() in ("1", "true", "yes")


@dataclass
class PentAGIBudget:
    max_cost: float
    max_tokens: int
    wall_clock_seconds: int
    max_tasks: int
    max_toolcalls: int

    @classmethod
    def from_env(cls) -> "PentAGIBudget":
        return cls(
            max_cost=float(os.environ.get("PENTAGI_MAX_COST", "5.0")),
            max_tokens=int(os.environ.get("PENTAGI_MAX_TOKENS", "1500000")),
            wall_clock_seconds=int(os.environ.get("PENTAGI_WALL_CLOCK", "1800")),
            max_tasks=int(os.environ.get("PENTAGI_MAX_TASKS", "3")),
            max_toolcalls=int(os.environ.get("PENTAGI_MAX_TOOLCALLS", "80")),
        )

    def describe(self) -> Dict[str, Any]:
        return {
            "max_cost_usd": self.max_cost,
            "max_tokens": self.max_tokens,
            "wall_clock_seconds": self.wall_clock_seconds,
            "max_tasks": self.max_tasks,
            "max_toolcalls": self.max_toolcalls,
        }


class PentAGIClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        verify: Optional[bool | str] = None,
        timeout: int = 30,
    ) -> None:
        self.base_url = (base_url or os.environ.get("PENTAGI_URL", "https://127.0.0.1:8443")).rstrip("/")
        self.token = (token or os.environ.get("PENTAGI_TOKEN", "")).strip()
        self.verify = _get_verify() if verify is None else verify
        self.timeout = timeout

    def _graphql(self, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if not self.token:
            raise RuntimeError("PENTAGI_TOKEN is not configured on the OctaStrike gateway.")
        url = f"{self.base_url}/api/v1/graphql"
        resp = requests.post(
            url,
            json={"query": query, "variables": variables or {}},
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            },
            verify=self.verify,
            timeout=self.timeout,
        )
        if resp.status_code == 401:
            raise RuntimeError("PentAGI rejected PENTAGI_TOKEN (401 Unauthorized).")
        resp.raise_for_status()
        body = resp.json()
        if body.get("errors"):
            msgs = "; ".join(e.get("message", str(e)) for e in body["errors"])
            raise RuntimeError(f"PentAGI GraphQL error: {msgs}")
        return body.get("data") or {}

    def list_providers(self) -> List[Dict[str, str]]:
        data = self._graphql("query { providers { name type } }")
        return data.get("providers") or []

    def create_flow(self, model_provider: str, prompt: str) -> Dict[str, Any]:
        query = """
        mutation CreateFlow($modelProvider: String!, $input: String!) {
          createFlow(modelProvider: $modelProvider, input: $input) {
            id
            title
            status
          }
        }
        """
        data = self._graphql(query, {"modelProvider": model_provider, "input": prompt})
        return data["createFlow"]

    def get_flow(self, flow_id: str) -> Dict[str, Any]:
        query = """
        query GetFlow($flowId: ID!) {
          flow(flowId: $flowId) {
            id
            title
            status
          }
        }
        """
        return self._graphql(query, {"flowId": flow_id})["flow"]

    def get_tasks(self, flow_id: str) -> List[Dict[str, Any]]:
        query = """
        query GetTasks($flowId: ID!) {
          tasks(flowId: $flowId) {
            id
            title
            status
            result
            subtasks {
              id
              title
              status
              result
            }
          }
        }
        """
        return self._graphql(query, {"flowId": flow_id}).get("tasks") or []

    def get_usage(self, flow_id: str) -> Dict[str, Any]:
        query = """
        query GetUsage($flowId: ID!) {
          usageStatsByFlow(flowId: $flowId) {
            totalUsageIn
            totalUsageOut
            totalUsageCacheIn
            totalUsageCacheOut
            totalUsageCostIn
            totalUsageCostOut
          }
        }
        """
        return self._graphql(query, {"flowId": flow_id}).get("usageStatsByFlow") or {}

    def get_toolcalls(self, flow_id: str) -> Dict[str, Any]:
        query = """
        query GetToolcalls($flowId: ID!) {
          toolcallsStatsByFlow(flowId: $flowId) {
            totalCount
            totalDurationSeconds
          }
        }
        """
        return self._graphql(query, {"flowId": flow_id}).get("toolcallsStatsByFlow") or {}

    def stop_flow(self, flow_id: str) -> None:
        query = """
        mutation StopFlow($flowId: ID!) {
          stopFlow(flowId: $flowId)
        }
        """
        self._graphql(query, {"flowId": flow_id})

    def finish_flow(self, flow_id: str) -> None:
        query = """
        mutation FinishFlow($flowId: ID!) {
          finishFlow(flowId: $flowId)
        }
        """
        self._graphql(query, {"flowId": flow_id})

    def preflight(self) -> Dict[str, Any]:
        """Zero-cost check: confirms PentAGI is reachable, token valid, and providers exist."""
        budget = PentAGIBudget.from_env()
        try:
            providers = self.list_providers()
            return {
                "ok": len(providers) > 0,
                "url": self.base_url,
                "token_configured": bool(self.token),
                "providers": providers,
                "budget": budget.describe(),
                "error": None if providers else "No enabled LLM providers in PentAGI.",
            }
        except Exception as exc:  # noqa: BLE001
            return {
                "ok": False,
                "url": self.base_url,
                "token_configured": bool(self.token),
                "providers": [],
                "budget": budget.describe(),
                "error": str(exc),
            }


def _select_provider_name(
    providers: List[Dict[str, str]],
    preferred_type: Optional[str],
) -> str:
    configured = os.environ.get("PENTAGI_PROVIDER_NAME", "").strip()
    if configured:
        for p in providers:
            if p.get("name") == configured:
                return configured
    if preferred_type:
        for p in providers:
            if (p.get("type") or "").lower() == preferred_type.lower():
                return p["name"]
    if not providers:
        raise RuntimeError("No enabled LLM providers found in PentAGI.")
    return providers[0]["name"]


def _format_pentagi_markdown(
    flow_id: str,
    target: str,
    objective: str,
    tasks: List[Dict[str, Any]],
    stop_reason: Optional[str],
    cost_usd: float,
    total_tokens: int,
    tool_calls: int,
) -> str:
    lines = [
        "# PentAGI Assessment Report",
        "",
        f"- **Flow ID:** `{flow_id}`",
        f"- **Target:** {target}",
        f"- **Objective:** {objective}",
        f"- **Usage:** {total_tokens:,} tokens · {tool_calls} tool calls · ${cost_usd:.4f}",
    ]
    if stop_reason:
        lines.append(f"- **Stopped early:** {stop_reason}")
    lines.append("")

    if not tasks:
        lines.append("_No completed tasks returned by PentAGI._")
        return "\n".join(lines)

    for idx, t in enumerate(tasks, start=1):
        lines.append(f"## Task {idx}: {t.get('title') or 'Untitled'} (`{t.get('status')}`)")
        result = (t.get("result") or "").strip()
        if result:
            lines.append("")
            lines.append(result)
        subtasks = t.get("subtasks") or []
        if subtasks:
            lines.append("")
            lines.append("### Subtasks")
            for st in subtasks:
                lines.append(f"- **{st.get('title') or 'Subtask'}** (`{st.get('status')}`)")
        lines.append("")
    return "\n".join(lines)


def run_pentagi_with_budget(
    target: str,
    objective: str,
    preferred_provider: Optional[str],
    emit: Callable[[str, Dict[str, Any]], None],
    is_cancelled: Callable[[], bool],
    poll_seconds: float = 8.0,
) -> Tuple[str, str, Dict[str, Any]]:
    """Launch a PentAGI flow, enforce budget caps, and return (flow_id, markdown, stats)."""
    client = PentAGIClient()
    budget = PentAGIBudget.from_env()
    providers = client.list_providers()
    provider_name = _select_provider_name(providers, preferred_provider)

    prompt = (
        f"Authorized web security assessment target: {target}\n"
        f"Objective: {objective}\n"
        "Constraints: Stay strictly within this target. Perform non-destructive testing only. "
        "Provide concrete findings with severity and remediation steps."
    )

    flow = client.create_flow(provider_name, prompt)
    flow_id = str(flow["id"])
    emit(
        "plan",
        {
            "engine": "pentagi",
            "rationale": f"Started PentAGI flow #{flow_id} using provider '{provider_name}' (budget: ${budget.max_cost}, {budget.max_tokens:,} tokens, {budget.wall_clock_seconds}s).",
            "tool_calls": [{"name": "pentagi.createFlow", "args": {"flowId": flow_id, "provider": provider_name}}],
        },
    )

    start_ts = time.monotonic()
    seen_subtasks: Dict[str, str] = {}
    stop_reason: Optional[str] = None
    cost_usd = 0.0
    total_tokens = 0
    tool_calls = 0
    tasks: List[Dict[str, Any]] = []

    while True:
        if is_cancelled():
            stop_reason = "Cancelled by user."
            try:
                client.stop_flow(flow_id)
            except Exception:
                pass
            break

        flow_state = client.get_flow(flow_id)
        status = (flow_state.get("status") or "").lower()
        tasks = client.get_tasks(flow_id)
        usage = client.get_usage(flow_id)
        tc_stats = client.get_toolcalls(flow_id)

        total_tokens = int(usage.get("totalUsageIn") or 0) + int(usage.get("totalUsageOut") or 0)
        cost_usd = float(usage.get("totalUsageCostIn") or 0.0) + float(usage.get("totalUsageCostOut") or 0.0)
        tool_calls = int(tc_stats.get("totalCount") or 0)
        elapsed = int(time.monotonic() - start_ts)

        # Emit newly updated subtask statuses to SSE timeline.
        for t in tasks:
            for st in t.get("subtasks") or []:
                st_id = str(st.get("id"))
                st_status = str(st.get("status"))
                if seen_subtasks.get(st_id) != st_status:
                    seen_subtasks[st_id] = st_status
                    emit(
                        "tool_result",
                        {
                            "engine": "pentagi",
                            "tool": f"pentagi.subtask ({st_status})",
                            "preview": f"{st.get('title') or 'Subtask'} — {cost_usd:.4f} USD · {total_tokens:,} tokens · {tool_calls} tool calls",
                        },
                    )

        if status in ("finished", "failed"):
            break

        # Enforce all budget supervisor caps.
        if cost_usd >= budget.max_cost:
            stop_reason = f"Cost cap reached (${cost_usd:.4f} >= ${budget.max_cost:.2f})."
        elif total_tokens >= budget.max_tokens:
            stop_reason = f"Token cap reached ({total_tokens:,} >= {budget.max_tokens:,})."
        elif elapsed >= budget.wall_clock_seconds:
            stop_reason = f"Wall-clock cap reached ({elapsed}s >= {budget.wall_clock_seconds}s)."
        elif len(tasks) > budget.max_tasks:
            stop_reason = f"Task cap reached ({len(tasks)} > {budget.max_tasks})."
        elif tool_calls >= budget.max_toolcalls:
            stop_reason = f"Tool-call cap reached ({tool_calls} >= {budget.max_toolcalls})."

        if stop_reason:
            emit(
                "status",
                {
                    "engine": "pentagi",
                    "status": "running",
                    "rationale": f"Stopping PentAGI flow #{flow_id}: {stop_reason}",
                },
            )
            try:
                client.stop_flow(flow_id)
                client.finish_flow(flow_id)
            except Exception:
                pass
            break

        time.sleep(poll_seconds)

    markdown = _format_pentagi_markdown(
        flow_id=flow_id,
        target=target,
        objective=objective,
        tasks=tasks,
        stop_reason=stop_reason,
        cost_usd=cost_usd,
        total_tokens=total_tokens,
        tool_calls=tool_calls,
    )
    stats = {
        "flow_id": flow_id,
        "provider": provider_name,
        "tokens": total_tokens,
        "cost_usd": cost_usd,
        "tool_calls": tool_calls,
        "tasks": len(tasks),
        "stop_reason": stop_reason,
    }
    return flow_id, markdown, stats
