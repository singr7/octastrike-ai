# OctaStrike "Intelligent Decision Engine" — How the Tool Decisioning Actually Works

> **TL;DR:** The built-in "AI decision engine" is **deterministic, rule-based Python** — a set of
> hand-written lookup tables and `if/elif` branches. There is **no machine learning and no LLM**
> involved. It builds a **static plan up front** and never looks at the output of the tools it runs.
> (All code references are in `hexstrike_server.py`.)

---

## 1. The pipeline at a glance

```
            target string (e.g. "http://localhost:3000")
                              │
                              ▼
        ┌─────────────────────────────────────────────┐
        │ analyze_target()                   (L819)     │
        │  • _determine_target_type()  URL/IP/domain    │  ← string regex only
        │  • _resolve_domain()         DNS lookup        │
        │  • _detect_technologies()    substring match   │  ← looks at the URL TEXT,
        │  • _calculate_attack_surface()                 │     NOT the live site
        │  • _determine_risk_level()                     │
        │  → TargetProfile                               │
        └─────────────────────────────────────────────┘
                              │
             ┌────────────────┴─────────────────┐
             ▼                                   ▼
  ┌───────────────────────┐        ┌──────────────────────────────┐
  │ select_optimal_tools()│        │ create_attack_chain()  (L1470)│
  │        (L979)         │        │  pick a named "attack_pattern"│
  │ rank by effectiveness │        │  → ordered list of AttackSteps│
  └───────────────────────┘        └──────────────────────────────┘
                                                  │
                                                  ▼
                                   ┌──────────────────────────────┐
                                   │ optimize_parameters()  (L1011)│
                                   │  fill in per-tool flags        │
                                   └──────────────────────────────┘
```

Everything above runs **before any tool executes**. The plan is fixed at creation time.

---

## 2. The two lookup tables that drive every decision

### 2a. `tool_effectiveness` — "how good is tool X for target type Y?"
A static dictionary of hand-assigned scores (`_initialize_tool_effectiveness`, L~584).

| Target type | Example tool scores (0–1, higher = preferred) |
|---|---|
| `web_application` | nuclei **0.95**, wpscan 0.95, dalfox 0.93, jaeles 0.92, gobuster 0.90, sqlmap 0.90, ffuf 0.90, nikto 0.85, nmap 0.80, … |
| `network_host` | nmap-advanced **0.97**, nmap 0.95, autorecon 0.95, masscan 0.92, rustscan 0.90, … |

These numbers are **author-chosen constants**, not learned from data.

### 2b. `attack_patterns` — named playbooks of ordered tool steps
A static dictionary of recipes (`_initialize_attack_patterns`, L~`<init>`). Each entry is an
ordered list of `{tool, priority, params}`. Examples:

| Pattern name | Ordered tools |
|---|---|
| `web_reconnaissance` | nmap → httpx → katana → gau → waybackurls → nuclei → dirsearch → gobuster |
| `vulnerability_assessment` | nuclei → jaeles → dalfox → nikto → sqlmap |
| `api_testing` | httpx → arjun → x8 → paramspider → nuclei → ffuf |
| `network_discovery` | arp-scan → rustscan → nmap-advanced → masscan → enum4linux-ng → … |
| `binary_exploitation` | checksec → ghidra → ropper → one-gadget → pwntools → gdb-peda |
| `aws_security_assessment` | prowler → scout-suite → cloudmapper → pacu |

---

## 3. How a plan is chosen — the actual logic

`create_attack_chain(profile, objective)` is a big `if/elif` on **target type + objective**:

```
if target_type == WEB_APPLICATION:
    if objective == "quick":        pattern = vulnerability_assessment[:2]      # first 2 steps
    else:                           pattern = web_reconnaissance + vulnerability_assessment
elif target_type == API_ENDPOINT:  pattern = api_testing
elif target_type == NETWORK_HOST:
    if objective == "comprehensive":pattern = comprehensive_network_pentest
    else:                           pattern = network_discovery
elif target_type == BINARY_FILE:    pattern = ctf_pwn_challenge | binary_exploitation
elif target_type == CLOUD_SERVICE:  pattern = aws | kubernetes | containers | iac | multi_cloud
else:                               pattern = (bug-bounty patterns) | web_reconnaissance
```

Then for **each** step in the chosen pattern it computes, with no feedback from reality:

```
success_probability = tool_effectiveness[target_type][tool]  ×  profile.confidence_score
execution_time      = TIME_ESTIMATES[tool]            # hardcoded, e.g. nmap=120s, sqlmap=600s
```

The whole chain's success probability is just the **product** of each step's probability
(`calculate_success_probability` — compound multiplication).

`select_optimal_tools()` is a parallel, simpler path used by the `/select-tools` endpoint:
- `quick` → top 3 tools by effectiveness
- `comprehensive` → every tool with effectiveness > 0.7
- `stealth` → only passive tools (amass, subfinder, httpx, nuclei)
- then bolt on tech-specific tools (WordPress → add wpscan; PHP → add nikto)

---

## 4. Worked example — what happened in our Juice Shop test

Input: `target = "http://localhost:3000"`, `objective = "comprehensive"`

1. `_determine_target_type` → starts with `http://`, no `/api/` → **`web_application`**.
2. `_resolve_domain` → DNS → **`127.0.0.1`**.
3. `_detect_technologies` → scans the **URL string** for `wordpress`/`.php`/`.aspx` → none →
   **`unknown`**. *(This is why tech detection came back empty — it never fetched the site.)*
4. `_calculate_attack_surface` → base 7.0 for web + small adds → **7.5**; risk → **high**;
   confidence → **0.7**.
5. `select_optimal_tools("comprehensive")` → every web tool with effectiveness > 0.7 →
   **the 20-tool list** you saw (nmap, gobuster, nuclei, nikto, sqlmap, ffuf, …).
6. `create_attack_chain` would pick `web_reconnaissance + vulnerability_assessment` and assign each
   step `effectiveness × 0.7` as its "success probability."

---

## 5. The key limitation (and why an LLM orchestrator is the natural next step)

> **The engine never reads tool output.** The entire chain is decided from the *target string* plus
> static tables. `analyze_target` does not fetch the site; `create_attack_chain` does not see what
> nmap/nuclei/etc. actually returned. There is **no feedback loop** — step N's results cannot
> influence step N+1.

That means it cannot do things a human pentester (or an LLM) does naturally:
- "nmap found port 3000 running Node/Express → pivot to prototype-pollution checks"
- "nuclei flagged an exposed `/ftp` → go pull files"
- "login form found → try the known Juice Shop SQLi in the email field"

Replacing this static planner with a **third-party LLM that observes each tool's (redacted) output
and chooses the next tool** is exactly what the LangGraph design below enables.
