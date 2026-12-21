# OctaStrike LangGraph Orchestrator

Lets a **third-party LLM** drive OctaStrike's security tools in an adaptive loop: run a tool → feed
its **redacted** output back to the LLM → the LLM picks the next tool → repeat, logging every
decision. This replaces the server's built-in *static* decision engine (which never reads tool
output — see [`../DECISION_ENGINE_EXPLAINED.md`](../DECISION_ENGINE_EXPLAINED.md)) with a real
feedback loop.

It is **purely additive**: it talks to the existing `hexstrike_server.py` over HTTP and does not
modify the server, the MCP shim, or the `redaction/` package.

```
 plan ──► act ──► observe ──┐        plan:    LLM picks ONE tool (or says DONE)
  ▲                         │        act:     ToolNode runs it via the REST API
  └──────────── loop ───────┘        observe: digest + log the result, bump step count
                   │ (budget hit / DONE)
                   ▼
                 report  ── LLM writes a Markdown findings summary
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

## Run

```bash
export LLM_PROVIDER=anthropic ANTHROPIC_API_KEY=sk-...
./octastrike-env/bin/python -m orchestrator.run \
    --target http://localhost:3000 \
    --objective "find injection and auth flaws" \
    --max-steps 10
# add --approve to confirm each tool call interactively
```

Outputs:
- live trace of each decision on stdout,
- `orchestrator_report_<run_id>.md` — the final Markdown report,
- `orchestrator_decisions.jsonl` — one record per step.

## Reading the decision log

Each line is one step:

```json
{"run_id":"…","step":0,"ts":"…","node":"observe","target":"http://localhost:3000",
 "objective":"…","tool_selected":"httpx_probe","tool_args":{"target":"http://localhost:3000"},
 "llm_rationale":"Probe first to fingerprint the stack.",
 "result_digest":{"success":true,"return_code":0,"stdout_preview":"…"},"success":true}
```

```bash
# pretty-print the decisions for a run
jq -c 'select(.node=="observe") | {step, tool_selected, success}' orchestrator_decisions.jsonl
```

## Redaction guarantee

Secrets never reach the LLM or the log:
1. the server already redacts every HTTP response;
2. each tool wrapper runs `redact()` again on the response before returning (`tools.py:_post`);
3. the `DecisionLogger` runs `redact()` once more on the whole record before writing, and installs
   the redaction log filter on its stdlib logger.

So the only unredacted data in play is what **you** put in — the target and the arguments the LLM
chooses (never secret material).

## Safety

- **Scope allowlist** — tools refuse any host not in `OCTASTRIKE_SCOPE` before making a call.
- **Step budget** — `--max-steps` bounds the loop (and the LLM spend).
- **Human-in-the-loop** — `--approve` / `OCTASTRIKE_REQUIRE_APPROVAL=1` interrupts before every tool
  call. Use it until you trust a given target/objective.

Only run this against systems you are authorized to test.
