# PentAGI Integration Plan — Unified Orchestrator

Goal: let the OctaStrike LangGraph orchestrator and **PentAGI** run "similarly" from
one CLI, and produce **one combined, redacted report** covering both.

## What PentAGI is (and why this shape)

PentAGI (github.com/vxcontrol/pentagi) is **not** a tool server like the OctaStrike
HexStrike server. It is a complete autonomous multi-agent pentest platform:

- Its own multi-agent LLM loop; it brings and uses **its own LLM provider keys**.
- Deployed via **docker compose**; web UI **and** API share **`https://localhost:8443`**
  (self-signed TLS). Datastore: PostgreSQL + pgvector. Mounts the Docker socket.
- Driven via **GraphQL** (REST also exists but is less documented; no CLI found).

So OctaStrike's orchestrator *drives tools*; PentAGI *is* a peer autonomous agent.
Integration = wrap PentAGI behind a common **engine** interface, drive it over its API,
pull its results **back through this repo's redaction + logging pipeline**, and unify
the reports.

### GraphQL surface (from schema.graphqls; some bits unverified — Session 0 confirms)

- Start: `createFlow(modelProvider: String!, input: String!, resourceIds: [ID!]): Flow!`
- More input to a running flow: `putUserInput(flowId, input, ...)`
- Lifecycle: `stopFlow`, `finishFlow`, `deleteFlow`, `renameFlow`
- Status: `flow(flowId)` → `StatusType` = `created|running|waiting|finished|failed`
- Data: `tasks(flowId)` (Task → title/status/input/result/subtasks; Subtask →
  title/description/status/result), `messageLogs(flowId)` (report likely a MessageLog
  with `type = report`), `toolCallLogs`, `terminalLogs`, `screenshots`, `flowFiles`,
  `flowStatsByFlow`, `usageStatsByFlow`.
- Auth: **Bearer token** (`Authorization: Bearer <token>`). Tokens made in the web UI
  (Settings → API Tokens) or via `createAPIToken(input{name, ttl})`. Bootstrap login
  `admin@pentagi.com` / `admin`.
- Report formats: web / Markdown / PDF via UI. **No documented JSON report export** —
  we synthesize our structured view from `tasks`/`toolCallLogs`/report MessageLog.
- Events: GraphQL `Subscription` type exists (flow/task/log/screenshot added/updated);
  transport unverified. **Polling works** and is the default until Session 0 proves subs.
- Providers (`ProviderType`): openai, anthropic, gemini, bedrock, ollama, custom,
  deepseek, glm, kimi, qwen, minimax, mistral, xai.

## Non-negotiable constraint: redaction

Everything pulled back from PentAGI (task results, tool-call logs, report text, file
names) **must** pass through `redaction.redact()` wrapped in `redaction.count_hits()`
**before** it is stored, logged, or sent to the unify LLM call — exactly like the
OctaStrike tool wrappers do. The per-request hit counts feed the report's Data
Redaction section (built in the "report redaction counts" change).

**Known limitation to document, not fix:** PentAGI's *internal* agents receive
**un-redacted** target data and send it to PentAGI's own LLM provider. We cannot redact
inside PentAGI. This repo's redaction covers only what crosses **back** into our logs
and report. State this plainly in the README and the report footer.

## Cost, budget & loop control (critical for demo runs)

PentAGI has **runaway protection but no dollar/token budget and no per-flow wall-clock**.

**Native controls (set as env on the PentAGI container for demos):**
- `MAX_GENERAL_AGENT_TOOL_CALLS` (default 100 → demo 15–25): hard cap, main agents.
- `MAX_LIMITED_AGENT_TOOL_CALLS` (default 20 → demo 5–10): hard cap, helper agents.
- `EXECUTION_MONITOR_ENABLED` (true), `EXECUTION_MONITOR_SAME_TOOL_LIMIT` (20 → 5),
  `EXECUTION_MONITOR_TOTAL_TOOL_LIMIT` (40 → 20): loop/progress detector.
- `HTTP_CLIENT_TIMEOUT` (600s → 120s), `TERMINAL_TOOL_TIMEOUT` (1200s → 300s).
- `AGENT_PLANNING_STEP_ENABLED` (false; leave off — adviser/planner add 2–3× tokens).
- Built-in **Reflector** (graceful termination near limits / after 3 failed tool calls).

**Biggest cost lever — cheap models per role:** `createProvider`/`updateProvider`
(`AgentConfigInput`: `model`, `maxTokens`, `temperature`) assigns a model per agent role
(`simple`, `simple_json`, `searcher`, `enricher`, `reflector`, `pentester`,
`primary_agent`, …). Put a small model on the chatty low-stakes roles; keep a capable
model only on `pentester`/`primary_agent`. Also scope `createFlow(input=...)` tightly —
a narrow objective is the main cure for wandering.

**Observability:** `usageStatsByFlow` → `totalUsageIn/Out` (tokens), cache tokens,
`totalUsageCostIn/Out` (float $). `flowStatsByFlow` → `totalTasksCount` etc.
`toolcallsStatsByFlow` → `totalCount`, `totalDurationSeconds`. These are plain queries
(callable mid-run); whether the numbers update live is unverified (S0 checks).

**What we fit in — a budget supervisor in the PentAGI driver (S2).** The status-poll loop
also reads the stats above each tick and enforces OUR caps that PentAGI lacks. A breach is
NOT a failure: call `stopFlow`, record *why it stopped* in the decision log, and still
report from what was gathered.

| Our cap | Checked via | On breach |
|---|---|---|
| `PENTAGI_MAX_COST` ($) | `usageStatsByFlow.totalUsageCostIn/Out` | stopFlow → partial report |
| `PENTAGI_MAX_TOKENS` | `totalUsageIn + totalUsageOut` | stopFlow → partial report |
| `PENTAGI_WALL_CLOCK` (s) | our own timer | stopFlow → partial report |
| `PENTAGI_MAX_TASKS` | `flowStatsByFlow.totalTasksCount` | stopFlow → partial report |
| `PENTAGI_MAX_TOOLCALLS` | `toolcallsStatsByFlow.totalCount` | stopFlow → partial report |

A **"demo" preset** ships tight defaults for all of the above. The live cost/token/tool-call
numbers are printed each poll and surfaced in the report overview. If S0 finds
`usageStatsByFlow` only updates at flow end, the kill-switch falls back to wall-clock +
tasks + tool-call counts (which do update live).

## Report structure (engine-aware + cross-engine reconciliation)

The unified report (built across S4 + S6) has:
1. **Combined overview** — per-engine tiles (tool runs/tasks, completed/errors/blocked,
   values redacted, and for PentAGI the live cost/token/tool-call totals) + combined total.
2. **Unified executive summary** — one LLM call over both engines' redacted findings.
3. **Cross-engine findings comparison (S6)** — a readable reconciliation of what each engine
   found: a table `finding | severity | OctaStrike (HexStrike) | PentAGI | status`, where
   status ∈ {both agree, OctaStrike only, PentAGI only, conflicting severity}. Matched by
   host + vuln type + severity; a short narrative calls out agreements, disagreements, and
   each engine's unique additions. LLM correlation over both engines' already-redacted
   findings, wrapped UNTRUSTED.
4. **Per-engine findings** sections.
5. **Data Redaction** — per-engine breakdown + combined.
6. **Annexure A — decision log** with an Engine column.
7. **Annexure B — security events.**
8. **Annexure C — phase-by-phase activity (S6)** — per engine, its steps grouped into phases
   (recon/mapping → scanning → exploitation-style checks → reporting) with what it did and
   found in each. OctaStrike phase inferred from tool category/order; PentAGI phase from
   Task/Subtask. This is the "what it did in each phase" appendix.

## Target architecture

```
orchestrator/
  engines/
    base.py        # Engine ABC + EngineResult (name, findings_md, redacted steps/findings)
    octastrike.py  # existing LangGraph loop, moved here unchanged in behavior
    pentagi.py     # GraphQL driver: createFlow -> poll -> fetch -> map -> redact -> log
  run.py           # --engine octastrike|pentagi|both  (default octastrike, back-compat)
  config.py        # PENTAGI_URL/TOKEN/PROVIDER, verify-TLS, poll, timeout,
                   # + budget: PENTAGI_MAX_COST/MAX_TOKENS/WALL_CLOCK/MAX_TASKS/MAX_TOOLCALLS
  logging.py       # add `engine` field to every record (default "octastrike")
  reporting.py     # engine-aware: per-engine overview + Annexure grouping + unified summary
```

- **Common log schema:** add an `engine` field to every decision/security record so one
  log file holds both engines and the report groups by engine.
- **Scope:** PentAGI targets are scope-checked (`OCTASTRIKE_SCOPE`) **before** `createFlow`.
- **Guard:** PentAGI textual output is wrapped as UNTRUSTED (existing `guard`) before it
  enters the unify LLM prompt.
- **`both` mode:** run OctaStrike then PentAGI on the same target/objective under one
  `run_id`; if one engine fails, still report the other.
- **Unified report:** per-engine overview tiles; engine column/grouping in Annexure A;
  per-engine Data Redaction breakdown; per-engine findings; plus one LLM-written unified
  executive summary + merged/de-duplicated findings list (by host + vuln type + severity).

## Status (2026-12-23)

All sessions built. S0 ran against PentAGI 2.3.0-ce ([spikes/PENTAGI_S0_NOTES.md](spikes/PENTAGI_S0_NOTES.md)).
S1, S3, S4, S6 in PR #8; S2 (driver + budget supervisor) in PR #8 too; S5 adds
`scripts/stack.sh` (incl. network-level scope lock for PentAGI workers),
`orchestrator.pentagi_check` (preflight), `PENTAGI_TARGET_MAP` (one `--target` for both
engines) and the docs. Deviations from the plan: polling stays (subscriptions not needed);
`finishFlow` follows `stopFlow`; scope is enforced at the network level because PentAGI
ignores prompt scope. Remaining: the live end-to-end on EC2 (runbook in
[README.md](README.md#end-to-end-on-ec2)).

## Sessions (each independently mergeable; dependencies noted)

- **S0 — Spike / confirm the API (do first).** Stand up PentAGI (compose) on dev/EC2,
  make an API token, and with a throwaway script confirm end to end: auth, `createFlow`,
  poll `flow()`, read `tasks`/`toolCallLogs`/report MessageLog, Markdown export. Save real
  sample JSON responses + a short note of the exact shapes/fields. De-risks S2/S4.
  Verifies the unverified bits (REST routes, which field holds the report, subscription
  transport). **Also for budget control:** confirm whether `stopFlow` halts agent work and
  stops spend; whether `usageStatsByFlow` cost/token numbers update mid-run or only at end;
  and set up a cheap per-role provider profile via `createProvider` (small model on
  low-stakes roles). Save `usageStatsByFlow`/`flowStatsByFlow`/`toolcallsStatsByFlow`
  samples too. Deps: none.
- **S1 — Engine abstraction + move OctaStrike into it.** Add `engines/base.py`; move the
  LangGraph loop from `graph.py`/`run.py` into `engines/octastrike.py` with identical
  behavior; add `engine` field to `DecisionLogger` + records (default octastrike);
  wire `--engine` (only octastrike implemented). Tests: behavior unchanged; records carry
  engine. Deps: none (can run alongside S0).
- **S2 — PentAGI driver.** `engines/pentagi.py`: typed GraphQL client (httpx, bearer auth,
  TLS-verify flag), `createFlow` → poll → fetch tasks/toolCallLogs/report → map to common
  steps → `redact()`+`count_hits()` → write to DecisionLogger/security log with
  `engine="pentagi"`. Config vars. Scope-check before launch. **Includes the budget
  supervisor:** the poll loop also reads usage/flow/toolcall stats and enforces
  `PENTAGI_MAX_COST/MAX_TOKENS/WALL_CLOCK/MAX_TASKS/MAX_TOOLCALLS`; on breach it calls
  `stopFlow`, logs the stop reason, and returns a partial result (never a hard failure).
  Record a `phase` (recon/scan/exploit/report) on each step for Annexure C; print live
  cost/token/tool-call totals each poll. Unit tests use S0's recorded responses (no live
  PentAGI in CI); assert a simulated breach triggers stopFlow + partial report. Deps: S0, S1.
- **S3 — `both` mode + run loop.** `run.py` runs octastrike then pentagi under one run_id
  (engine-tagged); partial-failure handling; shared artifacts. Integration test: octastrike
  real + pentagi mocked. Deps: S1, S2.
- **S4 — Unified report.** Make `reporting.py` engine-aware: per-engine overview, engine
  column/grouping in Annexure A, per-engine Data Redaction breakdown, per-engine findings,
  and a unified exec summary + merged/deduped findings (one LLM call over both engines'
  redacted findings, wrapped UNTRUSTED). Add the per-engine live cost/token/tool-call
  totals to the overview. Render from a `both` run. Tests render from synthetic two-engine
  logs. Deps: S2 (S3 for the real render).
- **S6 — Cross-engine reconciliation + phase appendix.** Build the two readability pieces on
  top of S4's structure: (a) a **cross-engine findings comparison** section — a table
  `finding | severity | OctaStrike (HexStrike) | PentAGI | status` with status ∈ {both agree,
  OctaStrike only, PentAGI only, conflicting severity}, matched by host + vuln type + severity,
  plus a short narrative of agreements / disagreements / unique additions (one LLM call over
  both engines' already-redacted findings, wrapped UNTRUSTED; deterministic pre-match in code,
  LLM only for wording); (b) **Annexure C — phase-by-phase activity** per engine, steps grouped
  into recon/scan/exploit/report with what each did and found (OctaStrike phase from tool
  category/order via a tool→phase map; PentAGI phase from the `phase` field S2 recorded, else
  Task/Subtask). Tests render from synthetic two-engine logs incl. an agree case, a
  one-engine-only case, and a conflicting-severity case. Deps: S4.
- **S5 — Docs, deploy, hardening.** README + orchestrator/README: PentAGI prereqs, env
  vars, the raw-data-to-PentAGI's-LLM limitation, `--engine`. Update the start script to
  bring up the PentAGI stack and pass the token. Optional: switch polling → subscriptions
  if S0 proved the transport. Also document the budget/supervisor env + `PENTAGI_MAX_*`
  vars, the demo preset, and the per-role cheap-model provider profile. Final end-to-end on
  EC2. Deps: S3, S4, S6.

## Prerequisites the user must provide
- A reachable PentAGI deployment (compose up) + an API token.
- PentAGI's own LLM provider + key configured (separate cost from OctaStrike).
- Accept the redaction limitation above.
