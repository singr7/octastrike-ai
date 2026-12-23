# S0 — PentAGI API spike: findings

Status: **run 2026-12-23 against PentAGI 2.3.0-ce (local docker compose, Anthropic
provider), OWASP Juice Shop as target.** All 14 closed: 12 from the live run; Q10
from PentAGI's source (the live stop test hit "Anthropic credit balance too low"
before doing any work, see `samples/stopped/`), and Q14 by decision (optional,
not exercised). **S0 done.** Samples are redacted; the local home path that leaked
via a probed dev server was scrubbed by hand (see Findings).

## How to run

1. Bring up PentAGI (docker compose, per its README) on dev/EC2 with its own LLM
   provider key, merging [`pentagi-demo.env.example`](pentagi-demo.env.example)
   into its `.env` to keep spend low.
2. Log in (`admin@pentagi.com` / `admin`, then change it), create an API token in
   Settings → API Tokens.
3. Run, from the repo root, with the orchestrator venv:

```bash
export PENTAGI_URL=https://<host>:8443 PENTAGI_TOKEN=<token>   # PENTAGI_VERIFY_TLS=0 by default
python -m orchestrator.spikes.pentagi_spike introspect
python -m orchestrator.spikes.pentagi_spike probe
python -m orchestrator.spikes.pentagi_spike run --provider <provider> \
    --input "Recon only: identify open ports and web tech on http://<in-scope-host>:3000. No exploitation." \
    --poll 10                                   # natural finish
python -m orchestrator.spikes.pentagi_spike --out orchestrator/spikes/samples/stopped \
    run --provider <provider> --input "<same>" \
    --stop-after 120 --observe-after-stop 90       # --out is global: before `run`
python -m orchestrator.spikes.pentagi_spike subs --flow-id <id-of-a-running-flow>
```

Only point flows at hosts you are authorized to test. Samples are redacted with
`redaction.redact()` before they are written; `--raw` disables that (never commit raw).

## Questions to answer

| # | Question | Evidence file | Answer |
|---|---|---|---|
| 1 | GraphQL endpoint path; bearer auth works; unauthenticated call is refused | `probe.json` | `POST /api/v1/graphql`. `Authorization: Bearer <token>` works; no token → **403** ("auth required"). `GET` on the endpoint → 422. |
| 2 | Plan-assumed fields missing / renamed | `schema_drift.json`, `schema_summary.md` | **None missing.** Every Query/Mutation/Subscription the plan assumes exists. |
| 3 | `createFlow` exact args and return shape | `createFlow.json` | `createFlow(modelProvider: String!, input: String!, resourceIds: [ID!])` → `Flow {id userId title status terminals provider{name type} createdAt updatedAt}`. Returns at once with `status=created`, `title="untitled"` (renamed later by the model). `modelProvider` = provider **name** (`anthropic`, `openai`, or a user-defined profile name). |
| 4 | `StatusType` values seen while polling `flow()` | `stats_timeline.json` | Enum: `created, running, waiting, finished, failed`. Seen: `created` (0s) → `running` (10s) → **`waiting`** (1118s). **A flow whose task completed goes to `waiting` (ready for the next user input), not `finished`.** A flow whose task *failed* (e.g. LLM 400) also goes straight to `waiting`. Completion must be read from `tasks[].status` (`finished`/`failed`), not the flow status. |
| 5 | Where the final report lives | `messageLogs.json`, `tasks.json`, `report_from_messageLog.md` | Two places: **`Task.result`** (markdown, ~5.5 KB, the task-level assessment) — also mirrored as the last MessageLog `type=report` with `taskId=null` (`message`=title, `result`=report). The fuller **recon report is the last subtask's `result`** ("Compile the reconnaissance report"). Per-subtask reports: MessageLog `type=report` with `subtaskId` set (`message`=subtask description, `result`=findings, `resultFormat=markdown`). |
| 6 | `tasks` → subtasks shape | `tasks.json` | `Task {id title status input result flowId subtasks createdAt updatedAt}`; `Subtask {id status title description result taskId createdAt updatedAt}`. 1 task → 5 subtasks (planner initially proposed 6, then patched via `subtask_patch`). Subtask IDs are not contiguous. |
| 7 | `toolCallLogs` shape | `toolCallLogs.json` | `ToolCallLog {id callId status name args result durationSeconds flowId taskId subtaskId createdAt updatedAt}`; `args`/`result` are JSON-encoded **strings**. 51 calls: terminal 25, done 5, subtask_patch 5, pentester 4, hack_result 4, advice 2, file 2, enricher_result 2, subtask_list 1, report_result 1. Raw terminal I/O also in `terminalLogs` `{id flowId taskId subtaskId type text terminal createdAt}`. |
| 8 | Does `usageStatsByFlow` update mid-run? | `stats_timeline.json` | **Yes, live.** Changed on 58 of 112 ticks (10 s poll). Fields: `totalUsageIn/Out`, `totalUsageCacheIn/Out`, `totalUsageCostIn/Out` (USD). Lags only by the LLM call in flight; first non-zero at ~40 s. Full run: 1.0M in / 81K out tokens, **$2.19**, 18.6 min. |
| 9 | Do `flowStatsByFlow` / `toolcallsStatsByFlow` update mid-run? | `stats_timeline.json` | **Yes.** `toolcallsStatsByFlow {totalCount totalDurationSeconds}` 0→51 live. `flowStatsByFlow {totalTasksCount totalSubtasksCount totalAssistantsCount}` live (subtasks 6→5 after replanning). |
| 10 | Does `stopFlow` halt agent work and stop spend? | PentAGI source `backend/pkg/controller/flow.go` | **Yes, per the source** (live test inconclusive: flow had already failed). `flowWorker.Stop`: cancels the running task contexts (in-flight LLM calls / agent chain), stops report generation, kills the flow's terminal commands, waits ≤ 60 s for idle; flow stays resumable (`waiting`). `finishFlow` → `flowWorker.Finish`: cancels the worker, marks unfinished tasks/subtasks **finished**, sets flow `finished`, **releases the Kali container**; final. Decision: on a breach call `stopFlow`, fetch data, then `finishFlow` as a safeguard (configurable). |
| 11 | REST routes that exist | `probe.json` → `rest_probe` | `GET /api/v1/info` 200 (JSON). `/flows`, `/providers`, `/tokens`, `/user` → 301 to trailing slash; `/api/v1/flows/` → 400 with the token. GraphQL is the primary API; we don't need REST. |
| 12 | Subscription transport, auth | `subscriptions_probe.json` | Endpoint `wss://<host>/api/v1/graphql`. **Both `graphql-transport-ws` and `graphql-ws` accepted**; `connection_init` with `{"Authorization": "Bearer …"}` payload → `connection_ack`. `flowUpdated`/`flowCreated` take **no args** (user-wide); per-flow: `taskUpdated`, `messageLogAdded`, `toolCallLogAdded`, `terminalLogAdded`, … `(flowId: ID!)`. No event captured yet (probe used a bad query; fixed to `messageLogAdded(flowId)` — re-run). |
| 13 | Markdown export: API or UI only? | `flowFiles.json`, schema | **No export endpoint in the API**; `flowFiles` returned `[]` (no files saved, despite 2 `file` tool calls). The report is already markdown in `Task.result` / subtask `result` → we render our own unified report from those. UI export button not checked. |
| 14 | Cheap per-role provider profile via `createProvider` | schema | Shape confirmed: `createProvider(name, type: ProviderType, agents: AgentsConfigInput)`; 13 roles: `simple simpleJson primaryAgent assistant generator refiner adviser reflector searcher enricher coder installer pentester`, each `AgentConfigInput {model maxTokens temperature … reasoning price extraBody}`. All 13 roles are **required** (`AgentsConfigInput!` fields non-null, `model: String!`). **Not exercised; decision:** optional. `PENTAGI_PROVIDER` may name a profile made in the UI; or set `PENTAGI_MODEL` + `PENTAGI_CHEAP_MODEL` and the driver creates one; otherwise (or if that fails) every role uses the provider's own model. |

## Decisions for S2

- **Poll vs subscribe: poll** (10 s) `flow`, `tasks`, `usageStatsByFlow`, `toolcallsStatsByFlow`. Polling gave everything we need and stats update live; subscriptions are a later optimisation (S5) once an event is actually captured.
- **Budget supervisor data source: live `usageStatsByFlow` cost** (`totalUsageCostIn + totalUsageCostOut`, USD) + tokens, plus `toolcallsStatsByFlow.totalCount` and wall-clock as secondary caps. Breach → `stopFlow`, fetch results, then `finishFlow` (Q10). Also a stall cap: no progress for N s → stop (finding 3).
- **Done detection:** loop until `tasks[-1].status in {finished, failed}`, **not** `flow.status` (which settles on `waiting`).
- **Report source field:** `Task.result` (markdown) as the executive summary + each subtask `result` (title/description) as the per-phase sections; `toolCallLogs` (+ `terminalLogs`) as evidence. All of it through `redaction.redact()`.

## Findings that change the plan

1. **Prompt scope is not enforced.** Asked for "http://host.docker.internal:3000", the agent ran `nmap -p-` on the whole host and fingerprinted 18 services (Postgres, MongoDB, Ollama, a local dev server…). S2/S5 must enforce scope outside the prompt: run PentAGI's worker network with an egress allowlist to the target only, and validate the target before `createFlow`.
2. **Redaction gap:** a probed local dev server leaked an absolute home path (`/Users/<name>/…`) into terminal output, tool results and the report; `redaction.redact()` did not catch it. Add a home-path / username pattern (S2).
3. **Provider failures are silent at the flow level:** out-of-credit (OpenAI 429, Anthropic 400) leaves the flow `waiting`/stuck with $0 usage; the error is only in `Task.result` / a `report` MessageLog (and container logs). S2 must surface a failed task as an engine error, and treat "running with zero usage for N minutes" as stuck.
4. Cost reference: one recon-only flow on Juice Shop with the demo caps = **~$2.2 / 18.6 min** on Anthropic's default models. Demo default `PENTAGI_MAX_COST=3.0`.

## S0 outcome

Closed. S2 is built on these answers: `orchestrator/engines/pentagi.py`, tests in
`tests/orchestrator/test_pentagi_engine.py` replay `samples/`. Finding 2 is fixed by the
`home_dir_user` redaction rule; findings 1 and 3 are handled as described in
`orchestrator/README.md` → PentAGI engine. Subscriptions (Q12 events) are left to S5.
