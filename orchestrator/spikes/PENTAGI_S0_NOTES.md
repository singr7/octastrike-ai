# S0 — PentAGI API spike: findings

Status: **tooling ready, not yet run against a live PentAGI.** Fill in each
`TODO` from the files `pentagi_spike.py` writes to `samples/`, then commit the
(redacted) samples — S2's unit tests replay them.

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
python -m orchestrator.spikes.pentagi_spike run --provider <provider> --input "<same>" \
    --stop-after 120 --observe-after-stop 90 --out orchestrator/spikes/samples/stopped
python -m orchestrator.spikes.pentagi_spike subs --flow-id <id-of-a-running-flow>
```

Only point flows at hosts you are authorized to test. Samples are redacted with
`redaction.redact()` before they are written; `--raw` disables that (never commit raw).

## Questions to answer

| # | Question | Evidence file | Answer |
|---|---|---|---|
| 1 | GraphQL endpoint path; bearer auth works; unauthenticated call is refused | `probe.json` | TODO |
| 2 | Plan-assumed fields missing / renamed | `schema_drift.json`, `schema_summary.md` | TODO |
| 3 | `createFlow` exact args (`modelProvider`? `input`?) and return shape | `createFlow.json` | TODO |
| 4 | `StatusType` values seen while polling `flow()` | `stats_timeline.json` | TODO |
| 5 | Where the final report lives (MessageLog `type=report`? field `result`/`message`?) | `messageLog_types.json`, `report_from_messageLog.md` | TODO |
| 6 | `tasks` → subtasks shape (title/description/status/result) | `tasks.json` | TODO |
| 7 | `toolCallLogs` shape (name, args, result, timing) | `toolCallLogs.json` | TODO |
| 8 | Does `usageStatsByFlow` (tokens/$) update **mid-run** or only at the end? | `stats_timeline.json` ticks | TODO |
| 9 | Do `flowStatsByFlow` / `toolcallsStatsByFlow` update mid-run? | `stats_timeline.json` ticks | TODO |
| 10 | Does `stopFlow` halt agent work and stop spend? (totals flat after `stopped_at_s`) | `stopped/stats_timeline.json` | TODO |
| 11 | REST routes that exist | `probe.json` → `rest_probe` | TODO |
| 12 | Subscription transport (`graphql-transport-ws` vs `graphql-ws`), auth via `connection_init`? | `subscriptions_probe.json` | TODO |
| 13 | Markdown export: available via API, or UI only? | UI + `flowFiles.json` | TODO |
| 14 | Cheap per-role provider profile via `createProvider` (`AgentConfigInput`) — works? which roles? | manual, note here | TODO |

## Decisions for S2 (fill in after the run)

- Poll vs subscribe: TODO
- Budget supervisor data source (usage $/tokens live, or wall-clock + tasks + tool calls only): TODO
- Report source field: TODO
