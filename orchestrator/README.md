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
Declining an approval or pressing Ctrl-C stops the whole run. The PentAGI engine itself is
not built yet (see [PENTAGI_INTEGRATION_PLAN.md](PENTAGI_INTEGRATION_PLAN.md)): `--engine pentagi`
exits with "not implemented yet", and under `both` it is reported as failed. Every decision
and security record carries an `engine` field.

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

## Reading the decision log

Each line is one step. Pretty-print a run:

```bash
jq -c '{step, node, tool_selected, success}' orchestrator_decisions.jsonl
```

## Safety

Output is redacted before it reaches the model or the logs; an engagement scope is enforced; runs
are bounded by `--max-steps`; and `--approve` / `OCTASTRIKE_REQUIRE_APPROVAL=1` pauses for human
confirmation before each tool call.

Only run this against systems you are authorized to test.
