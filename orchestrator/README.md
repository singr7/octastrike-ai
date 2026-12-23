# OctaStrike LangGraph Orchestrator

Lets a **third-party LLM** drive OctaStrike's security tools in an adaptive loop: run a tool → feed
its **redacted** output back to the LLM → the LLM picks the next tool → repeat, logging every
decision. This replaces the server's built-in *static* decision engine with a real feedback loop.

It is **purely additive**: it talks to the existing `hexstrike_server.py` over HTTP and does not
modify the server, the MCP shim, or the `redaction/` package.

```
 plan ──► act ──┐        plan:   LLM picks ONE tool (or says DONE)
  ▲             │        act:    runs the tool and records the result
  └──── loop ───┘        report: LLM writes a Markdown findings summary
          │ (budget hit / DONE)
          ▼
        report
```

## Prerequisites

- The OctaStrike server running: `./octastrike-env/bin/python hexstrike_server.py` (listens on
  `:8888`).
- The underlying CLI scanners installed and on `PATH` (`httpx`, `nmap`, `nuclei`, `gobuster`,
  `ffuf`, `sqlmap`, `dalfox`, `nikto`, `katana`). Without them the loop still runs and logs, but each
  tool returns a "command not found" error from the server.
- A target in scope — e.g. OWASP Juice Shop: `docker run -d -p 3000:3000 bkimminich/juice-shop`.

## Install

```bash
./octastrike-env/bin/python -m pip install -r orchestrator/requirements.txt
```

## Configure (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `LLM_PROVIDER` | `anthropic` | `anthropic`, `openai`, … (provider-agnostic) |
| `LLM_MODEL` | per-provider | Model id; must support tool calling |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | — | Key for the chosen provider |
| `OCTASTRIKE_SERVER` | `http://127.0.0.1:8888` | Running server base URL |
| `OCTASTRIKE_SCOPE` | `localhost,127.0.0.1` | Comma-separated host allowlist |
| `OCTASTRIKE_MAX_STEPS` | `12` | Agent step budget |
| `OCTASTRIKE_REQUIRE_APPROVAL` | `0` | `1` = pause before each tool call |
| `OCTASTRIKE_DECISION_LOG` | `orchestrator_decisions.jsonl` | Decision log path |
| `OCTASTRIKE_RATE_LIMIT` | `50` | Approx. requests/s per scanner (httpx, katana, nuclei, ffuf, gobuster, dalfox); `0` = no throttling. Flags the LLM sets itself take precedence |

## Run

```bash
export LLM_PROVIDER=anthropic ANTHROPIC_API_KEY=sk-...
./octastrike-env/bin/python -m orchestrator.run \
    --target http://localhost:3000 \
    --objective "find injection and auth flaws" \
    --max-steps 10
# add --approve to confirm each tool call interactively
```

`--engine octastrike` (the default) selects this LangGraph loop. `--engine both` runs
OctaStrike then PentAGI on the same target and objective under one `run_id` and writes one
combined Markdown report with an engine-outcome table and a section per engine; if one engine
fails, the other is still reported (exit 0 if any engine produced findings, 1 if none did).
Declining an approval or pressing Ctrl-C stops the whole run. `--engine pentagi` runs PentAGI
alone (see [PentAGI engine](#pentagi-engine) below). Every decision and security record
carries an `engine` field.

Outputs:
- live trace of each decision on stdout,
- `orchestrator_report_<run_id>.md` — the final Markdown report,
- `orchestrator_decisions.jsonl` — one record per step,
- `orchestrator_security.jsonl` — security events, if any.

With `--engine both`, also:
- `orchestrator_report_<run_id>.<engine>.md` — each engine's own findings,
- `orchestrator_report_<run_id>.unified.md` — the unified executive summary and merged
  findings table, from one LLM call over every engine's already-redacted findings (treated as
  untrusted data),
- `orchestrator_report_<run_id>.comparison.json` — the cross-engine findings comparison. One
  LLM call only *extracts* each engine's findings (title, host, vulnerability type, severity);
  matching on host + vulnerability type is done in code, giving *both agree*, *conflicting
  severity* or *&lt;engine&gt; only*, and the narrative is written from the matched rows,
- the HTML report switches to a per-engine layout: overview tiles per engine plus combined
  totals (PentAGI's cost, token and tool-call totals when recorded), the unified summary, the
  cross-engine comparison table, findings by engine, a per-engine Data Redaction table, and an
  Engine column in Annexures A and B. `python -m orchestrator.report --run <run_id>`
  re-renders it without calling an LLM.

Every HTML report (single- or multi-engine) ends with **Annexure C — Phase-by-Phase
Activity**: each engine's steps grouped into recon & mapping → scanning → exploitation-style
checks → reporting, with what each step did and its redacted result. OctaStrike phases come
from the tool used (see `orchestrator/phases.py`); PentAGI phases from the `phase` its steps
record, else the task wording.

## PentAGI engine

`--engine pentagi` (or `both`) drives a [PentAGI](https://github.com/vxcontrol/pentagi) flow
over its GraphQL API: `createFlow` → poll status and live usage under a budget supervisor →
fetch tasks and tool-call logs → redact → decision log + report. API shapes were confirmed
against PentAGI 2.3.0 in S0 ([spikes/PENTAGI_S0_NOTES.md](spikes/PENTAGI_S0_NOTES.md)).

**Set up PentAGI** (docker compose, per its README): give it its own LLM provider key, merge
[spikes/pentagi-demo.env.example](spikes/pentagi-demo.env.example) into its `.env` to keep
its native tool-call limits low, log in (`admin@pentagi.com` / `admin`, then change it) and
create an API token in Settings → API Tokens. PentAGI's agents run in containers, so a target
on your own machine is `http://host.docker.internal:<port>`, and that host must be in
`OCTASTRIKE_SCOPE`.

```bash
export PENTAGI_TOKEN=<token> OCTASTRIKE_SCOPE=host.docker.internal
python -m orchestrator.run --engine pentagi --target http://host.docker.internal:3000 \
    --objective "Recon only: identify web tech. No exploitation."
```

| Variable | Default | Meaning |
|---|---|---|
| `PENTAGI_URL` | `https://localhost:8443` | PentAGI base URL |
| `PENTAGI_TOKEN` | — (required) | API token |
| `PENTAGI_VERIFY_TLS` | `0` | PentAGI ships a self-signed certificate |
| `PENTAGI_PROVIDER` | first enabled | Base provider (`anthropic`, `openai`, …) or a provider profile name. Unknown names fall back to the default, with a warning |
| `PENTAGI_MODEL`, `PENTAGI_CHEAP_MODEL` | unset | Set **both** to have the driver create a profile with the cheap model on `PENTAGI_CHEAP_ROLES` (default `simple,simpleJson,searcher,enricher,reflector,installer`) and the main model on the rest. Unset (or if creating it fails): every role uses the provider's own model |
| `PENTAGI_POLL` | `10` | Seconds between polls |

**Budget supervisor.** PentAGI has no dollar, token or wall-clock limit of its own; these are
ours, checked on every poll against PentAGI's live usage counters. Defaults are a demo preset
(one recon flow on Juice Shop cost about $2.20 and 19 minutes in S0); `0` disables a cap.

| Variable | Default | Stops the flow when |
|---|---|---|
| `PENTAGI_MAX_COST` | `3.0` | LLM cost (USD) reaches it |
| `PENTAGI_MAX_TOKENS` | `1500000` | input + output tokens reach it |
| `PENTAGI_WALL_CLOCK` | `1800` | seconds since the flow started |
| `PENTAGI_MAX_TASKS` | `3` | the flow has more tasks than this |
| `PENTAGI_MAX_TOOLCALLS` | `80` | tool calls reach it |
| `PENTAGI_STALL_SECONDS` | `300` | no new tokens, tool calls or subtasks for this long (e.g. provider out of credit) |
| `PENTAGI_FINISH_ON_STOP` | `1` | after `stopFlow`, also call `finishFlow` |
| `PENTAGI_RELEASE_ON_DONE` | `1` | call `finishFlow` after a natural end too |

A breach is not a failure: the driver calls `stopFlow` (cancels the agents and kills their
terminal commands), fetches what was gathered, then calls `finishFlow` (marks the flow
finished and removes its Kali container, a safeguard in case anything survived the stop),
logs the reason as a `supervisor` record and returns a **partial** report. Ctrl-C does the
same. `finishFlow` is final: the flow can't be resumed in PentAGI's UI, and its unfinished
subtasks show as "finished" there, so read *why* it stopped from our report.

**Outcome.** A done flow sits in PentAGI's `waiting` state; the driver reads completion from
the tasks. A task that failed with no results (bad provider key, out of credit) makes the
engine **failed**, with PentAGI's error as the reason.

**Limitations.**
- *Raw data inside PentAGI:* PentAGI's agents see unredacted target data and send it to
  PentAGI's own LLM provider. Our redaction covers only what comes back into our logs and
  reports. The report footer says so.
- *Scope is not enforced by PentAGI.* The flow's input pins the agent to the target host and
  port, but in S0 it still scanned every port on the host. The driver refuses an
  out-of-scope target before starting, and flags tool calls that reach other hosts or scan the
  full port range (`pentagi_scope_drift` in the security log), but it can't block them. For
  real engagements, restrict PentAGI's worker containers at the network level (egress only to
  the target).

## Reading the decision log

Each line is one step. Pretty-print a run:

```bash
jq -c '{step, node, tool_selected, success}' orchestrator_decisions.jsonl
```

## Safety

Output is redacted before it reaches the model or the logs; an engagement scope is enforced; runs
are bounded by `--max-steps` (PentAGI: by the budget supervisor above); and `--approve` / `OCTASTRIKE_REQUIRE_APPROVAL=1` pauses for human
confirmation before each tool call.

Only run this against systems you are authorized to test.
