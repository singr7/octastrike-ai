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
- For `--engine pentagi` / `both`: a PentAGI deployment and API token (see
  [PentAGI engine](#pentagi-engine)).

`scripts/stack.sh up --all --lock-scope` does all of the above in one go (see
[Start the stack](#start-the-stack)).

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
create an API token in Settings → API Tokens. Then check everything without spending
anything:

```bash
export PENTAGI_TOKEN=<token>
python -m orchestrator.pentagi_check --target http://localhost:3000   # no flow, no LLM spend
python -m orchestrator.run --engine both --target http://localhost:3000 \
    --objective "Recon only: identify web tech. No exploitation."
```

**One `--target` for both engines.** PentAGI's agents run in containers, where `localhost`
is the container itself. `PENTAGI_TARGET_MAP` (default
`localhost=host.docker.internal,127.0.0.1=host.docker.internal`) rewrites the target's host
for PentAGI only, so `http://localhost:3000` reaches the same app from both engines. The scope
check uses the target as given.

| Variable | Default | Meaning |
|---|---|---|
| `PENTAGI_URL` | `https://localhost:8443` | PentAGI base URL |
| `PENTAGI_TOKEN` | — (required) | API token |
| `PENTAGI_VERIFY_TLS` | `0` | PentAGI ships a self-signed certificate |
| `PENTAGI_PROVIDER` | first enabled | Base provider (`anthropic`, `openai`, …) or a provider profile name. Unknown names fall back to the default, with a warning |
| `PENTAGI_MODEL`, `PENTAGI_CHEAP_MODEL` | unset | Set **both** to have the driver create a profile with the cheap model on `PENTAGI_CHEAP_ROLES` (default `simple,simpleJson,searcher,enricher,reflector,installer`) and the main model on the rest. Unset (or if creating it fails): every role uses the provider's own model |
| `PENTAGI_POLL` | `10` | Seconds between polls |
| `PENTAGI_TARGET_MAP` | `localhost=host.docker.internal,127.0.0.1=host.docker.internal` | Target host → name PentAGI's containers use for it (empty disables) |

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
  full port range (`pentagi_scope_drift` in the security log), but it can't block them. Lock
  the workers at the network level: [Locking PentAGI to the target](#locking-pentagi-to-the-target).
- *Polling, not subscriptions.* PentAGI's GraphQL subscriptions authenticate (S0), but polling
  every 10 s already gives live cost and progress, so the driver stays on polling.

### Start the stack

[`scripts/stack.sh`](../scripts/stack.sh) starts what a run needs and checks each piece:

```bash
export PENTAGI_DIR=~/pentagi            # PentAGI checkout (default: ../pentagi)
export PENTAGI_TOKEN=<token>            # optional: enables the preflight at the end
scripts/stack.sh up --all --lock-scope  # OctaStrike server + Juice Shop + PentAGI, locked
scripts/stack.sh status
scripts/stack.sh down --all             # stops everything; PentAGI's data volumes are kept
```

`up` takes any of `--pentagi`, `--juice-shop`, `--lock-scope` (or `--all` for the first two);
the OctaStrike server always starts (log in `.run/octastrike-server.out`).

### Locking PentAGI to the target

`--lock-scope` creates an internal Docker network (`pentagi-scope`), connects the target
container to it, and sets `DOCKER_NETWORK=pentagi-scope` in PentAGI's `.env`, so every
worker container PentAGI starts for a flow joins that network only. Verified: from a worker
on it, Juice Shop answers and the host, PentAGI itself and the internet are unreachable.
Then point PentAGI at the container name:

```bash
export PENTAGI_TARGET_MAP=localhost=juice-shop,127.0.0.1=juice-shop OCTASTRIKE_SCOPE=localhost
python -m orchestrator.run --engine both --target http://localhost:3000
```

Trade-offs: the workers can't install tools or search the internet from their shell
(PentAGI's search tools run in its own container and still work); PentAGI's browser tool
fetches pages through its `scraper` container, which is not locked, so it remains a
(read-only, HTTP) way out. If the `pentagi-scope` network is deleted, PentAGI recreates it
as an ordinary network on the next flow, without the lock: keep it, or rerun
`--lock-scope` (which refuses a non-internal network of that name). Undo with
`scripts/stack.sh unlock-scope`.

For a **target that isn't a container** (e.g. a remote host, from EC2), lock egress on the
Docker host instead: create the network with a fixed subnet and, in the `DOCKER-USER`
iptables chain, allow traffic from that subnet to the target's address and port and drop the
rest (set this up by hand; `stack.sh --lock-scope` is for container targets):

```bash
docker network create --subnet 172.30.0.0/24 pentagi-scope
sudo iptables -I DOCKER-USER -s 172.30.0.0/24 -j DROP
sudo iptables -I DOCKER-USER -s 172.30.0.0/24 -d <target-ip> -p tcp --dport <port> -j ACCEPT
sudo iptables -I DOCKER-USER -s 172.30.0.0/24 -m state --state ESTABLISHED,RELATED -j ACCEPT
# then DOCKER_NETWORK=pentagi-scope in PentAGI's .env and `docker compose up -d`
```

### End-to-end on EC2

1. Instance: Ubuntu 22.04+, ≥ 2 vCPU / 8 GB, Docker + compose plugin; security group with
   no public 8443/8888 (reach the UI over an SSH tunnel: `ssh -L 8443:localhost:8443 …`).
2. Clone this repo and PentAGI side by side; `python3 -m venv octastrike-env` and install
   `requirements.txt` + `orchestrator/requirements.txt`.
3. PentAGI `.env`: copy `.env.example`, add one LLM key, merge
   `orchestrator/spikes/pentagi-demo.env.example`, change the default secrets
   (`COOKIE_SIGNING_SALT`, `PENTAGI_POSTGRES_PASSWORD`, `LOCAL_SCRAPER_PASSWORD`, …).
4. `scripts/stack.sh up --all --lock-scope`, log in through the tunnel, change the admin
   password, create an API token.
5. `export PENTAGI_TOKEN=… PENTAGI_TARGET_MAP=localhost=juice-shop,127.0.0.1=juice-shop`
   plus the orchestrator's own `ANTHROPIC_API_KEY`, then
   `python -m orchestrator.pentagi_check --target http://localhost:3000` (all ✔).
6. `python -m orchestrator.run --engine both --target http://localhost:3000 --objective "…"`.
   Expect: live PentAGI cost lines, a combined Markdown + HTML report with both engines,
   Annexure C phases, and `pentagi_scope_drift` events only if the agent tried to leave scope.
7. `scripts/stack.sh down --all` when done (PentAGI keeps its data).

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
