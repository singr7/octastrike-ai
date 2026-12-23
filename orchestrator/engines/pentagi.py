"""PentAGI engine: drive a PentAGI flow over its GraphQL API (Session S2).

    createFlow -> poll (status + live usage, under our budget supervisor)
               -> fetch tasks / tool-call logs -> redact -> log -> report

Shapes and behaviour come from the S0 spike (orchestrator/spikes/PENTAGI_S0_NOTES.md):

- A flow whose task is done settles on status ``waiting`` (ready for more user
  input), not ``finished``; completion is read from ``tasks[].status``.
- ``usageStatsByFlow`` (tokens, USD), ``toolcallsStatsByFlow`` and
  ``flowStatsByFlow`` update live, so the supervisor enforces real cost.
- A provider failure (e.g. out of credit) fails the task at once and leaves the
  flow ``waiting`` with $0 spent; the reason is only in ``Task.result``.
- The report is markdown in ``Task.result`` (summary) and each subtask's
  ``result`` (one section per step of the plan).

Stopping (budget breach, stall, Ctrl-C): ``stopFlow`` cancels the running agent
chain and kills its terminal commands; then ``finishFlow`` (PENTAGI_FINISH_ON_STOP,
default on) marks the flow finished and releases its Kali container, as a
safeguard in case anything survived the stop. Data is fetched between the two.

Redaction: everything read back from PentAGI passes through ``redaction.redact()``
inside ``count_hits()`` before it is logged, printed or returned. PentAGI's own
agents still see raw target data and send it to PentAGI's LLM provider; this
engine can't change that (stated in the report footer).

Scope: the target host must be in OCTASTRIKE_SCOPE, and the flow's input pins the
agent to that host and port. PentAGI does not enforce that (S0 saw it scan the
whole host), so tool calls that name another host are flagged as security events.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from redaction import count_hits, redact

from .. import config
from ..guard import InjectionGuard
from ..logging import DecisionLogger, log
from ..phases import infer_phase
from .base import (
    STATUS_COMPLETED, STATUS_FAILED, STATUS_INTERRUPTED, STATUS_PARTIAL,
    Engine, EngineContext, EngineResult,
)

ENGINE_NAME = "pentagi"

#: Task/subtask states that mean "no more work will happen".
DONE_STATES = ("finished", "failed")

#: PentAGI's own bookkeeping tool calls: planning and result hand-offs. Their
#: content is already in the subtask results, so they are not logged as steps.
BOOKKEEPING_TOOLS = frozenset({"subtask_list", "subtask_patch", "done"})

#: Characters kept per tool-call result / argument value in the decision log.
RESULT_CHARS = 4000
ARG_CHARS = 500

_POLL_QUERY = """
query Poll($id: ID!) {
  flow(flowId: $id) { id status title }
  tasks(flowId: $id) { id status subtasks { id status } }
  usageStatsByFlow(flowId: $id) {
    totalUsageIn totalUsageOut totalUsageCostIn totalUsageCostOut
  }
  toolcallsStatsByFlow(flowId: $id) { totalCount }
  flowStatsByFlow(flowId: $id) { totalTasksCount totalSubtasksCount }
}"""

_RESULTS_QUERY = """
query Results($id: ID!) {
  tasks(flowId: $id) {
    id title status input result
    subtasks { id title description status result }
  }
  toolCallLogs(flowId: $id) {
    id name status args result durationSeconds taskId subtaskId
  }
}"""


class PentAGIError(Exception):
    """PentAGI could not be reached, refused the request, or returned errors."""


# ---------------------------------------------------------------------------
# GraphQL client
# ---------------------------------------------------------------------------

class PentAGIClient:
    """Minimal typed GraphQL client (httpx, bearer auth)."""

    def __init__(self, url: str, token: str, graphql_path: str = "/api/v1/graphql",
                 verify_tls: bool = False, timeout: float = 60.0, transport=None):
        import httpx  # lazy: only this engine needs it

        self._httpx = httpx
        self.endpoint = url.rstrip("/") + "/" + graphql_path.lstrip("/")
        self._http = httpx.Client(
            headers={"Authorization": f"Bearer {token}"}, verify=verify_tls,
            timeout=timeout, transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def gql(self, query: str, variables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            resp = self._http.post(self.endpoint, json={"query": query,
                                                        "variables": variables or {}})
        except self._httpx.HTTPError as exc:
            raise PentAGIError(f"cannot reach PentAGI at {self.endpoint}: "
                               f"{type(exc).__name__}: {exc}") from None
        if resp.status_code in (401, 403):
            raise PentAGIError(f"PentAGI refused the API token (HTTP {resp.status_code}); "
                               "check PENTAGI_TOKEN")
        try:
            body = resp.json()
        except ValueError:
            raise PentAGIError(f"PentAGI returned HTTP {resp.status_code} "
                               "with a non-JSON body") from None
        errors = body.get("errors") if isinstance(body, dict) else None
        if errors:
            msgs = "; ".join(str(e.get("message", e)) for e in errors)
            raise PentAGIError(f"PentAGI GraphQL error: {msgs}")
        if resp.status_code >= 400:
            raise PentAGIError(f"PentAGI returned HTTP {resp.status_code}")
        return (body or {}).get("data") or {}

    # -- operations ------------------------------------------------------
    def providers(self) -> List[Dict[str, str]]:
        return self.gql("query { providers { name type } }").get("providers") or []

    def create_provider(self, name: str, ptype: str, agents: Dict[str, Any]) -> Dict[str, Any]:
        q = """mutation P($name: String!, $type: ProviderType!, $agents: AgentsConfigInput!) {
                 createProvider(name: $name, type: $type, agents: $agents) { id name type } }"""
        return self.gql(q, {"name": name, "type": ptype, "agents": agents})["createProvider"]

    def create_flow(self, provider: str, text: str) -> Dict[str, Any]:
        q = """mutation C($p: String!, $i: String!) {
                 createFlow(modelProvider: $p, input: $i) { id status } }"""
        return self.gql(q, {"p": provider, "i": text})["createFlow"]

    def poll(self, flow_id: str) -> Dict[str, Any]:
        return self.gql(_POLL_QUERY, {"id": flow_id})

    def results(self, flow_id: str) -> Dict[str, Any]:
        return self.gql(_RESULTS_QUERY, {"id": flow_id})

    def stop_flow(self, flow_id: str) -> str:
        return self.gql("mutation S($id: ID!) { stopFlow(flowId: $id) }",
                        {"id": flow_id}).get("stopFlow")

    def finish_flow(self, flow_id: str) -> str:
        return self.gql("mutation F($id: ID!) { finishFlow(flowId: $id) }",
                        {"id": flow_id}).get("finishFlow")


# ---------------------------------------------------------------------------
# Budget supervisor
# ---------------------------------------------------------------------------

@dataclass
class Snapshot:
    """One poll of a flow's state and live counters."""

    status: str = "created"
    tasks: List[Dict[str, Any]] = field(default_factory=list)
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    toolcalls: int = 0
    tasks_count: int = 0
    subtasks_count: int = 0

    @classmethod
    def from_poll(cls, data: Dict[str, Any]) -> "Snapshot":
        usage = data.get("usageStatsByFlow") or {}
        flow_stats = data.get("flowStatsByFlow") or {}
        return cls(
            status=str((data.get("flow") or {}).get("status") or "unknown"),
            tasks=list(data.get("tasks") or []),
            tokens_in=int(usage.get("totalUsageIn") or 0),
            tokens_out=int(usage.get("totalUsageOut") or 0),
            cost_usd=float(usage.get("totalUsageCostIn") or 0)
            + float(usage.get("totalUsageCostOut") or 0),
            toolcalls=int((data.get("toolcallsStatsByFlow") or {}).get("totalCount") or 0),
            tasks_count=int(flow_stats.get("totalTasksCount") or 0),
            subtasks_count=int(flow_stats.get("totalSubtasksCount") or 0),
        )

    @property
    def tokens(self) -> int:
        return self.tokens_in + self.tokens_out

    @property
    def progress(self) -> Tuple:
        """Changes whenever the flow does any work."""
        done = sum(1 for t in self.tasks for s in (t.get("subtasks") or [])
                   if s.get("status") in DONE_STATES)
        return (self.tokens, self.toolcalls, self.subtasks_count, done)

    @property
    def done(self) -> bool:
        """The flow has stopped working: terminal status, or its tasks all ended
        (PentAGI then parks the flow in ``waiting``)."""
        if self.status in DONE_STATES:
            return True
        return (self.status == "waiting" and bool(self.tasks)
                and all(t.get("status") in DONE_STATES for t in self.tasks))

    def line(self, elapsed: float) -> str:
        return (f"  ⏱ {elapsed:6.0f}s  status={self.status:<8} tasks={self.tasks_count} "
                f"subtasks={self.subtasks_count} toolcalls={self.toolcalls} "
                f"tokens={self.tokens_in}/{self.tokens_out} cost=${self.cost_usd:.3f}")


@dataclass
class Budget:
    """Our caps. 0 disables a cap."""

    max_cost: float = 0
    max_tokens: float = 0
    wall_clock: float = 0
    max_tasks: float = 0
    max_toolcalls: float = 0
    stall_seconds: float = 0

    @classmethod
    def from_config(cls) -> "Budget":
        return cls(config.PENTAGI_MAX_COST, config.PENTAGI_MAX_TOKENS,
                   config.PENTAGI_WALL_CLOCK, config.PENTAGI_MAX_TASKS,
                   config.PENTAGI_MAX_TOOLCALLS, config.PENTAGI_STALL_SECONDS)

    def breach(self, snap: Snapshot, elapsed: float, idle: float) -> Optional[str]:
        """Why the flow must stop now, or None."""
        if self.max_cost and snap.cost_usd >= self.max_cost:
            return f"PENTAGI_MAX_COST reached (${snap.cost_usd:.2f} ≥ ${self.max_cost:g})"
        if self.max_tokens and snap.tokens >= self.max_tokens:
            return f"PENTAGI_MAX_TOKENS reached ({snap.tokens} ≥ {self.max_tokens:g})"
        if self.max_toolcalls and snap.toolcalls >= self.max_toolcalls:
            return f"PENTAGI_MAX_TOOLCALLS reached ({snap.toolcalls} ≥ {self.max_toolcalls:g})"
        if self.max_tasks and snap.tasks_count > self.max_tasks:
            return f"PENTAGI_MAX_TASKS exceeded ({snap.tasks_count} > {self.max_tasks:g})"
        if self.wall_clock and elapsed >= self.wall_clock:
            return f"PENTAGI_WALL_CLOCK reached ({elapsed:.0f}s ≥ {self.wall_clock:g}s)"
        if self.stall_seconds and idle >= self.stall_seconds:
            return (f"stalled: no progress for {idle:.0f}s "
                    f"(PENTAGI_STALL_SECONDS={self.stall_seconds:g})")
        return None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def host_port(target: str) -> Tuple[str, Optional[int]]:
    t = target.strip()
    parsed = urllib.parse.urlparse(t if "://" in t else "//" + t)
    try:
        port = parsed.port
    except ValueError:
        port = None
    return (parsed.hostname or "").lower(), port


def pentagi_target(target: str) -> str:
    """The target as PentAGI's containers must address it (PENTAGI_TARGET_MAP)."""
    host, _ = host_port(target)
    alias = config.PENTAGI_TARGET_MAP.get(host)
    if not alias:
        return target
    t = target.strip()
    parsed = urllib.parse.urlparse(t if "://" in t else "//" + t)
    netloc = parsed.netloc.replace(parsed.hostname or host, alias, 1) if parsed.hostname \
        else parsed.netloc
    out = parsed._replace(netloc=netloc).geturl()
    return out if "://" in t else out.lstrip("/")


def flow_input(ctx: EngineContext) -> str:
    """The flow's instruction: objective plus a hard scope statement."""
    target = pentagi_target(ctx.target)
    host, port = host_port(target)
    where = f"host {host}" + (f", port {port} only" if port else "")
    return (
        f"Authorized security assessment of {target}.\n"
        f"Objective: {ctx.objective}\n\n"
        f"SCOPE (strict): {where}. Do not scan, probe or connect to any other host"
        + (" or port" if port else "")
        + ", and do not run full port-range scans. "
        "Do not attack the PentAGI platform or its containers.\n"
        "Finish with a report of concrete findings with severity and evidence."
    )


def _json_or_text(raw: Any) -> Any:
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + f"… [{len(text) - limit} chars truncated]"


def _clip_args(args: Any) -> Dict[str, Any]:
    if not isinstance(args, dict):
        return {"input": _clip(str(args), ARG_CHARS)}
    return {k: (_clip(v, ARG_CHARS) if isinstance(v, str) else v) for k, v in args.items()}


_URL_HOST_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://\[?([^/:\s\"'\]@]+@)?([^/:\s\"'\]]+)", re.I)
_IPV4_RE = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])")
_SCANALL_RE = re.compile(r"(?:^|\s)-p-(?=\s|$)|-p\s*0?1?-65535\b")


def target_addresses(host: str) -> set:
    """IPs the target resolves to, here and as the agent saw it (best effort):
    the agent often scans the resolved address rather than the name."""
    import socket

    addrs = set()
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except OSError:
        pass
    if host == "host.docker.internal":
        addrs.add("192.168.65.254")  # Docker Desktop's host-gateway address (seen in S0)
    return addrs


def scope_drift(args: Any, target_host: str, scope: set) -> List[str]:
    """Flags for a tool call that reaches beyond the target: hosts in URLs or bare
    IPv4 addresses that aren't the target / in scope, and full port-range scans.
    Heuristic, for the security log only; it never blocks (PentAGI runs the
    commands itself)."""
    text = args if isinstance(args, str) else json.dumps(args)
    hosts = {m[1].lower() for m in _URL_HOST_RE.findall(text)} | set(_IPV4_RE.findall(text))
    others = sorted(hosts - {target_host, *scope})
    flags = ["scope_drift:" + ",".join(others[:5])] if others else []
    if _SCANALL_RE.search(text):
        flags.append("full_port_scan")
    return flags


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

class PentAGIEngine(Engine):
    """Runs one PentAGI flow under our budget supervisor."""

    name = ENGINE_NAME

    def __init__(self, client: Optional[PentAGIClient] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic,
                 budget: Optional[Budget] = None):
        # Injected so tests can replay S0's recorded responses without a server.
        self._client = client
        self._sleep, self._clock = sleep, clock
        self.budget = budget or Budget.from_config()

    def describe(self) -> str:
        return f"engine={self.name} {config.describe_pentagi()}"

    # -- setup -----------------------------------------------------------
    def _make_client(self) -> PentAGIClient:
        if self._client is not None:
            return self._client
        if not config.PENTAGI_TOKEN:
            raise PentAGIError("PENTAGI_TOKEN is not set (PentAGI → Settings → API Tokens)")
        return PentAGIClient(config.PENTAGI_URL, config.PENTAGI_TOKEN,
                             config.PENTAGI_GRAPHQL_PATH, config.PENTAGI_VERIFY_TLS,
                             config.PENTAGI_HTTP_TIMEOUT)

    def resolve_provider(self, client: PentAGIClient) -> Tuple[str, str]:
        """(provider name for createFlow, note for the log)."""
        available = client.providers()
        names = [p["name"] for p in available]
        if not available:
            raise PentAGIError("PentAGI has no LLM provider enabled; add a key to its .env")
        wanted = config.PENTAGI_PROVIDER
        if wanted and wanted in names:
            base = next(p for p in available if p["name"] == wanted)
        else:
            base = available[0]
            if wanted:
                log.warning("PentAGI provider %r not found (have %s); using %r",
                            wanted, names, base["name"])
        note = f"provider {base['name']} (same model on every role)"
        if config.PENTAGI_MODEL and config.PENTAGI_CHEAP_MODEL:
            profile, note2 = self._cheap_profile(client, base, names)
            if profile:
                return profile, note2
            note += f"; {note2}"
        elif wanted and wanted in names and base["name"] != base["type"]:
            note = f"provider profile {base['name']} ({base['type']})"
        return base["name"], note

    def _cheap_profile(self, client: PentAGIClient, base: Dict[str, str],
                       names: List[str]) -> Tuple[Optional[str], str]:
        """Create (once) a profile: cheap model on PENTAGI_CHEAP_ROLES, main model
        elsewhere. Any failure falls back to the base provider."""
        roles = ("simple", "simpleJson", "primaryAgent", "assistant", "generator", "refiner",
                 "adviser", "reflector", "searcher", "enricher", "coder", "installer",
                 "pentester")
        cheap = set(config.PENTAGI_CHEAP_ROLES) & set(roles)
        name = f"octastrike-{base['type']}-{config.PENTAGI_CHEAP_MODEL}"[:60]
        if name in names:
            return name, f"provider profile {name} (cheap: {', '.join(sorted(cheap))})"
        agents = {r: {"model": config.PENTAGI_CHEAP_MODEL if r in cheap else config.PENTAGI_MODEL}
                  for r in roles}
        try:
            client.create_provider(name, base["type"], agents)
        except PentAGIError as exc:
            return None, f"cheap profile not created ({exc}); using {base['name']}"
        return name, f"created provider profile {name} (cheap: {', '.join(sorted(cheap))})"

    # -- run -------------------------------------------------------------
    def run(self, ctx: EngineContext) -> EngineResult:
        logger = DecisionLogger(ctx.run_id, ctx.target, ctx.objective, engine=self.name)
        guard = InjectionGuard(ctx.run_id, engine=self.name)
        extra: Dict[str, Any] = {"security_log": guard.security_log}

        host, _ = host_port(ctx.target)
        if host not in config.SCOPE:
            err = (f"Target host {host!r} is not in scope {sorted(config.SCOPE)}. "
                   "Refusing to start a PentAGI flow. (Set OCTASTRIKE_SCOPE.)")
            guard.log_event("out_of_scope_target", {"host": host})
            return EngineResult(self.name, STATUS_FAILED, error=err, extra=extra)

        try:
            client = self._make_client()
        except PentAGIError as exc:
            return EngineResult(self.name, STATUS_FAILED, error=redact(str(exc)), extra=extra)

        flow_id: Optional[str] = None
        try:
            provider, provider_note = self.resolve_provider(client)
            text = flow_input(ctx)
            flow = client.create_flow(provider, text)
            flow_id = str(flow["id"])
            extra["flow_id"] = flow_id
            print(f"▶ PentAGI flow {flow_id} started ({provider_note})")
            print(f"  {self.describe()}")
            logger.log_decision(step=0, node="plan", tool_selected="createFlow",
                                tool_args={"modelProvider": provider, "flow_id": flow_id},
                                llm_rationale=f"Started PentAGI flow {flow_id}: {provider_note}. "
                                              f"Input: {text}")
            snap, stop_reason = self._supervise(client, flow_id)
        except KeyboardInterrupt:
            print("\n✋ Interrupted — stopping the PentAGI flow.")
            if flow_id:
                self._halt(client, flow_id, "interrupted by user", logger)
                self._release(client, flow_id, stopped=True)
            return EngineResult(self.name, STATUS_INTERRUPTED, extra=extra)
        except PentAGIError as exc:
            err = redact(str(exc))
            if flow_id:  # don't leave a flow spending money behind us
                self._halt(client, flow_id, f"driver error: {err}", logger)
                self._release(client, flow_id, stopped=True)
            return EngineResult(self.name, STATUS_FAILED, error=err, extra=extra)

        if stop_reason:
            self._halt(client, flow_id, stop_reason, logger)
        try:
            data = client.results(flow_id)
        except PentAGIError as exc:
            data = {}
            log.warning("could not fetch PentAGI results: %s", redact(str(exc)))
        self._release(client, flow_id, stopped=bool(stop_reason))

        steps = self._log_steps(data, ctx, logger, guard)
        tasks = data.get("tasks") or []
        metrics = {"tasks": snap.tasks_count, "toolcalls": snap.toolcalls,
                   "tokens_in": snap.tokens_in, "tokens_out": snap.tokens_out,
                   "cost_usd": round(snap.cost_usd, 4), "stop_reason": stop_reason}
        extra["metrics"] = metrics
        findings = self._report(ctx, flow_id, tasks, provider_note, stop_reason, metrics)
        status, error = self._outcome(tasks, stop_reason)
        logger.log_decision(step=steps, node="report", tool_selected=None, tool_args=None,
                            llm_rationale=f"PentAGI flow {flow_id} report collected ({status})",
                            result={"success": status != STATUS_FAILED, "error": error},
                            phase="report")
        return EngineResult(self.name, status, findings_md=findings if status != STATUS_FAILED
                            else None, steps=steps, error=error, extra=extra)

    def _supervise(self, client: PentAGIClient, flow_id: str) -> Tuple[Snapshot, Optional[str]]:
        """Poll until the flow is done or a cap is hit. Returns (last snapshot, reason)."""
        t0 = self._clock()
        last_progress, last_change = None, t0
        while True:
            snap = Snapshot.from_poll(client.poll(flow_id))
            now = self._clock()
            elapsed = now - t0
            if snap.progress != last_progress:
                last_progress, last_change = snap.progress, now
            print(snap.line(elapsed))
            if snap.done:
                return snap, None
            reason = self.budget.breach(snap, elapsed, now - last_change)
            if reason:
                print(f"  ■ budget supervisor: {reason}")
                return snap, reason
            self._sleep(config.PENTAGI_POLL_SECONDS)

    def _halt(self, client: PentAGIClient, flow_id: str, reason: str,
              logger: DecisionLogger) -> None:
        """stopFlow and log why. Never raises."""
        try:
            res: Any = client.stop_flow(flow_id)
        except Exception as exc:  # noqa: BLE001 - best effort; finishFlow follows
            res = f"error: {redact(str(exc))}"
        print(f"  ■ stopFlow({flow_id}) -> {res}  [{reason}]")
        logger.log_decision(step=0, node="supervisor", tool_selected="stopFlow",
                            tool_args={"flow_id": flow_id},
                            llm_rationale=f"Stopped PentAGI flow: {reason}",
                            result={"success": res == "success", "stdout": str(res)})

    def _release(self, client: PentAGIClient, flow_id: str, stopped: bool) -> None:
        """finishFlow: final stop + releases the flow's container. Never raises."""
        if not (config.PENTAGI_FINISH_ON_STOP if stopped else config.PENTAGI_RELEASE_ON_DONE):
            return
        try:
            res = client.finish_flow(flow_id)
        except Exception as exc:  # noqa: BLE001 - e.g. already finished
            res = f"error: {redact(str(exc))}"
        print(f"  ■ finishFlow({flow_id}) -> {res}")

    # -- results -----------------------------------------------------------
    def _log_steps(self, data: Dict[str, Any], ctx: EngineContext,
                   logger: DecisionLogger, guard: InjectionGuard) -> int:
        """One redacted decision record per meaningful tool call."""
        subtasks = {str(s["id"]): s for t in data.get("tasks") or []
                    for s in (t.get("subtasks") or [])}
        host, _ = host_port(pentagi_target(ctx.target))
        allowed = set(config.SCOPE) | target_addresses(host) | {host}
        reported: set = set()  # one security event per out-of-scope host per flow
        step, previous = 0, None
        for call in data.get("toolCallLogs") or []:
            name = str(call.get("name") or "tool")
            if name in BOOKKEEPING_TOOLS:
                continue
            sub = subtasks.get(str(call.get("subtaskId")), {})
            with count_hits() as hits:
                args = redact(_clip_args(_json_or_text(call.get("args"))))
                output = redact(_clip(str(_json_or_text(call.get("result")) or ""), RESULT_CHARS))
                title = redact(str(sub.get("title") or ""))
            flags = guard.guard_output(output)[1]  # injection scan + security log
            drift = scope_drift(args, host, allowed)
            new = [f for f in drift if f not in reported]
            if new:
                reported.update(new)
                guard.log_event("pentagi_scope_drift", {"tool": name, "flags": new})
            phase = infer_phase(f"{name} {title}") or previous or "recon"
            if name == "report_result":
                phase = "report"
            previous = phase if phase != "report" else previous
            result = {
                "success": call.get("status") == "finished",
                "stdout": output,
                "error": None if call.get("status") == "finished" else call.get("status"),
                "redactions": [{"rule": k, "count": v} for k, v in sorted(hits.items())],
                "redactions_reported": True,
            }
            logger.log_decision(step=step, node="act", tool_selected=name, tool_args=args,
                                llm_rationale=f"Subtask: {title}" if title else "PentAGI step",
                                result=result, security_flags=(flags + drift) or None,
                                phase=phase)
            step += 1
        return step

    @staticmethod
    def _outcome(tasks: List[Dict[str, Any]], stop_reason: Optional[str]) -> Tuple[str, Optional[str]]:
        subs = [s for t in tasks for s in (t.get("subtasks") or [])]
        has_findings = any((s.get("result") or "").strip() for s in subs) or any(
            t.get("status") == "finished" and (t.get("result") or "").strip() for t in tasks)
        failed = [t for t in tasks if t.get("status") == "failed"]
        if not has_findings:
            why = (failed[0].get("result") if failed else None) or stop_reason or "no results"
            return STATUS_FAILED, redact(_clip(str(why).strip(), 600))
        if stop_reason or failed or not tasks or any(
                t.get("status") not in DONE_STATES for t in tasks):
            return STATUS_PARTIAL, None
        return STATUS_COMPLETED, None

    @staticmethod
    def _report(ctx: EngineContext, flow_id: str, tasks: List[Dict[str, Any]],
                provider_note: str, stop_reason: Optional[str],
                metrics: Dict[str, Any]) -> str:
        """Markdown report from Task.result + subtask results (redacted)."""
        lines = ["# PentAGI Assessment Report", "",
                 f"- **Target:** {ctx.target}"
                 + (f" (PentAGI addressed it as {pentagi_target(ctx.target)})"
                    if pentagi_target(ctx.target) != ctx.target else ""),
                 f"- **Objective:** {ctx.objective}",
                 f"- **PentAGI flow:** {flow_id} — {provider_note}",
                 f"- **Usage:** {metrics['tokens_in']} in / {metrics['tokens_out']} out tokens, "
                 f"${metrics['cost_usd']:.2f}, {metrics['toolcalls']} tool calls"]
        if stop_reason:
            lines.append(f"- **Stopped early:** {stop_reason}. Results below are partial.")
        for task in tasks:
            lines += ["", f"## {task.get('title') or 'Task'} ({task.get('status')})"]
            if (task.get("result") or "").strip():
                lines += ["", "### Summary", "", task["result"].strip()]
            for sub in task.get("subtasks") or []:
                lines += ["", f"### {sub.get('title') or 'Step'} — {sub.get('status')}"]
                body = (sub.get("result") or "").strip()
                lines += ["", body or "_No result recorded._"]
        return redact("\n".join(lines) + "\n")
