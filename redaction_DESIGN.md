# HexStrike Redaction Module — Design Spec

**Status:** design / pre-build
**Target repo:** your fork of `hexstrike-ai` (fork + clean module boundary; Track-3 model #2)
**Build tool:** Claude Code in VS Code
**Author of module:** you (new code, your copyright). Upstream MIT `LICENSE` file stays untouched.

---

## 1. Goal & guarantees

Add a standalone, self-contained `redaction/` package that guarantees:

| # | Requirement | How it's met |
|---|-------------|--------------|
| G1 | No client-sensitive data reaches third-party LLMs | Server redacts the result dict **before** `jsonify()`; MCP client redacts again on the way back (defense in depth). The LLM only ever sees redacted JSON. |
| G2 | Nothing sensitive retained in logs | A `RedactingLogFilter` attached to every logger scrubs **each log record** — covers real-time streamed stdout, debug request/response dumps, tracebacks. |
| G3 | Nothing sensitive retained in cache | Redaction runs in the two execution funnels **before** `cache.set()`, so only clean data is persisted. |
| G4 | Easy to configure | Single `redaction/rules.yaml` (hot-reloadable), env-var overrides, named rule groups you can toggle per engagement. |

Design principles: **fail closed** (if config is broken, redact aggressively, don't pass raw), **single source of truth** (one `Redactor` instance shared), **zero edits to tool routes** (hook only at funnels + logging).

---

## 2. Repository layout (clean boundary)

```
hexstrike-ai/
├── LICENSE                     # UPSTREAM MIT — do not modify/remove (G-legal)
├── NOTICE                      # NEW: your copyright + "contains HexStrike AI (MIT, (c) 2026 M. Osama)"
├── hexstrike_server.py         # ~6 lines added (import + 2 funnel hooks + 1 logging-filter install)
├── hexstrike_mcp.py            # ~4 lines added (import + 2 safe_* hooks + 1 logging-filter install)
├── redaction/                  # NEW — YOUR module, your copyright, self-contained
│   ├── __init__.py             # public API: get_redactor(), redact(), install_log_filter()
│   ├── redactor.py             # Redactor, RedactionResult
│   ├── ruleset.py              # Rule, RuleSet, loader + validation
│   ├── vault.py                # TokenVault (reversible tokenization, in-memory)
│   ├── logfilter.py            # RedactingLogFilter (logging.Filter)
│   ├── rules.yaml              # DEFAULT ruleset (edit this to configure)
│   ├── rules.schema.json       # validation schema for rules.yaml
│   └── README.md               # module docs + your license header
└── tests/redaction/            # NEW — unit + integration tests
    ├── test_rules.py
    ├── test_redactor.py
    ├── test_vault.py
    ├── test_logfilter.py
    └── test_integration.py
```

Keeping all logic under `redaction/` means: (a) your copyright is cleanly separable, (b) `git pull` from upstream almost never conflicts (you touched ~10 lines of their files), (c) you can later lift the module into its own PyPI package or relicense it independently.

---

## 3. Configuration model (`rules.yaml`)

Easy-to-edit YAML. Rules are grouped; groups can be enabled/disabled wholesale.

```yaml
version: 1

settings:
  default_action: mask          # mask | remove | tokenize
  mask_char: "*"
  mask_keep_prefix: 2           # show first N chars (e.g. sk-**** )
  mask_keep_suffix: 0
  fail_closed: true             # on error, redact aggressively instead of passing raw
  tokenize_enabled: false       # master switch for reversible tokenization
  redact_command_echo: true     # also scrub the echoed command string in results/logs

groups:

  credentials:
    enabled: true
    action: mask                # per-group override of default_action
    rules:
      - name: aws_access_key
        pattern: 'AKIA[0-9A-Z]{16}'
      - name: aws_secret_key
        pattern: '(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}'
      - name: generic_api_key
        pattern: '(?i)(api[_-]?key|token|secret)\s*[=:]\s*[A-Za-z0-9._\-]{16,}'
      - name: bearer_token
        pattern: '(?i)bearer\s+[A-Za-z0-9._\-]{20,}'
      - name: private_key_block
        pattern: '-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END[^-]+-----'
      - name: password_flag           # catches `hydra -p Passw0rd`, `-P pass`, `--password=`
        pattern: '(?i)(?:-p|--password)[=\s]+(\S+)'
        capture_group: 1              # redact only the captured value, keep the flag

  pii:
    enabled: true
    action: tokenize                  # reversible so you can still correlate in your own notes
    rules:
      - name: email
        pattern: '[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}'
      - name: us_ssn
        pattern: '\b\d{3}-\d{2}-\d{4}\b'
      - name: credit_card
        pattern: '\b(?:\d[ \-]*?){13,16}\b'

  network:
    enabled: false                    # off by default — internal IPs are often the point of a scan
    action: tokenize
    rules:
      - name: private_ipv4
        pattern: '\b(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){1,3}\b'
      - name: internal_hostname
        pattern: '\b[a-z0-9\-]+\.(?:internal|corp|local|lan)\b'

  custom:                             # per-engagement: client names, scope hostnames, etc.
    enabled: true
    action: mask
    rules: []                         # fill in on-site, hot-reloads without restart
```

**Config resolution order:** `HEXSTRIKE_REDACTION_RULES` env var (path) → `redaction/rules.yaml` → built-in safe defaults baked into `ruleset.py` (so it still redacts credentials even if the file is missing — fail closed).

**Hot reload:** `Redactor` stat-checks the file mtime (or watches it); editing `rules.yaml` takes effect on the next command with no server restart. Good for adding a client's scope strings mid-engagement.

---

## 4. Module internals (public API Claude Code will implement)

### `redaction/ruleset.py`
```python
@dataclass
class Rule:
    name: str
    pattern: str                 # raw regex
    action: str                  # mask | remove | tokenize (inherits group/default if None)
    capture_group: int | None    # redact only this group; None = whole match
    group: str
    _compiled: re.Pattern        # pre-compiled with re.MULTILINE

class RuleSet:
    @classmethod
    def load(cls, path: str | None) -> "RuleSet": ...   # parse+validate yaml, compile regex
    def active_rules(self) -> list[Rule]: ...           # only enabled groups
    def validate(self) -> list[str]: ...                # returns errors; bad regex => skip rule + log (scrubbed)
    def fingerprint(self) -> str: ...                   # hash for hot-reload / cache-key salting
```

### `redaction/vault.py`
```python
class TokenVault:
    """Reversible tokenization. In-memory ONLY. Never serialized to cache/logs/MCP."""
    def tokenize(self, value: str, rule_name: str) -> str:   # -> "[REDACTED:EMAIL:a1b2c3]"
    def detokenize(self, token: str) -> str | None:          # operator-only reverse lookup
    def export(self, path: str, passphrase: str) -> None:    # OPTIONAL encrypted dump (Fernet), opt-in
    def clear(self) -> None:
```
- Token format: `[REDACTED:<RULE>:<shortid>]`. Same input → same token within a session (stable correlation) via `HMAC(secret, value)[:8]`.
- The map `token -> original` lives in process memory. It is **never** put in a result dict, cache entry, log line, or MCP response. The only way out is `detokenize()` called locally by the operator, or an explicit, passphrase-encrypted `export()`.
- This is the one place secrets persist, by design — document it loudly in the module README.

### `redaction/redactor.py`
```python
@dataclass
class RedactionResult:
    text: str
    hits: dict[str, int]         # {rule_name: count} — safe to log (counts only, no values)

class Redactor:
    def __init__(self, ruleset: RuleSet, vault: TokenVault): ...
    def redact_text(self, text: str) -> RedactionResult: ...
    def redact_obj(self, obj: Any, _keys_too: bool = True) -> Any:
        """Recursively walk dict/list/str. Redacts string VALUES and,
           optionally, string keys. Used on the whole result dict."""
    def reload_if_changed(self) -> None: ...   # hot reload hook
```

### `redaction/logfilter.py`
```python
class RedactingLogFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        # redact record.msg and record.args in place, then return True
        ...
```

### `redaction/__init__.py` (facade)
```python
get_redactor() -> Redactor            # process-wide singleton
redact(obj) -> Any                    # convenience: get_redactor().redact_obj(obj)
install_log_filter(*logger_names)     # attach RedactingLogFilter to given loggers (+ root)
```

---

## 5. Exact integration points (the ~10 lines in their files)

### Layer A — Logging catch-all (covers G2). `hexstrike_server.py`, near logger setup (top of file, after logger is created ~line 90)
```python
# --- redaction ---
from redaction import install_log_filter, redact, get_redactor
install_log_filter("hexstrike", "werkzeug")   # scrubs streamed STDOUT/STDERR + debug dumps
```
This single install neutralizes the real-time `📤 STDOUT:` / `📥 STDERR:` logging (line ~6804/6815), the `📡 POST ... with data` debug lines, and tracebacks — regardless of which code path emitted them.

### Layer B — Execution funnel (covers G1 + G3). `hexstrike_server.py`
**`execute_command`** (line 8636) — redact before caching and before returning:
```python
def execute_command(command: str, use_cache: bool = True) -> Dict[str, Any]:
    if use_cache:
        cached = cache.get(command, {})
        if cached:
            return cached                      # already redacted when stored
    executor = EnhancedCommandExecutor(command)
    result = executor.execute()
    result = redact(result)                    # <-- ADDED: scrub stdout/stderr/command
    if use_cache and result.get("success", False):
        cache.set(command, {}, result)         # stores redacted copy
    return result
```
**`execute_command_with_recovery`** (line 8664) — same one-line `result = redact(result)` immediately before its return(s). (It wraps the executor on the recovery path, so it needs its own hook.)

> Note for the build: also scan for any code path that calls `EnhancedCommandExecutor(...).execute()` *directly* without going through these two funnels (e.g. `EnhancedProcessManager.execute_command_async` ~line 5236, and `execute_command` method ~line 8035, plus the `combined_output` aggregator ~line 9795). Either route them through `redact()` too, or — safer — add `result = redact(result)` inside `EnhancedCommandExecutor.execute()` at each of its 3 return points. Belt-and-suspenders; cost is one extra pass. Decide during build (see §8 open item O3).

### Layer C — MCP boundary (defense-in-depth for G1). `hexstrike_mcp.py`
At top (after logger ~line 25):
```python
from redaction import install_log_filter, redact
install_log_filter("hexstrike-mcp")
```
In `safe_get` (line 192) and `safe_post` (line 220), redact the parsed response before returning:
```python
        response.raise_for_status()
        return redact(response.json())         # <-- ADDED
```
Because `redaction/` is importable by **both** processes, the same rules apply on both sides. If the server is ever run without the module (misconfig), the MCP client still shields the LLM. Fail closed.

---

## 6. Data-flow after integration

```
tool subprocess
   │ stdout/stderr (RAW)
   ├─────────────► logger  ──[RedactingLogFilter]──►  log sink   (G2 ✓)
   ▼
EnhancedCommandExecutor.execute() -> result{stdout,stderr,command,...}
   ▼
execute_command() ── redact(result) ──┬──► cache.set()  (redacted)   (G3 ✓)
                                       └──► return to Flask route
   ▼
route: jsonify(result)  (redacted)
   ▼  HTTP
MCP safe_post() ── redact(json) ──►  @mcp.tool returns  ──►  LLM  (G1 ✓✓)
```

Every arrow that leaves the trusted boundary carries redacted data; the only raw copy is the live subprocess buffer in memory, and the operator-only `TokenVault`.

---

## 7. Default behavior summary

- **Credentials** → masked (`sk-**********`), keep 2-char prefix for recognizability. Never reversible.
- **PII** → tokenized (reversible by operator) so you can still correlate "the same email appeared in 3 scans" without seeing it.
- **Network identifiers** → off by default (internal IPs are usually in-scope and the point of the test); flip `network.enabled: true` when a client requires it.
- **Custom group** → your on-site catch-all for client names, scope domains, ticket numbers.
- **Command echo** → the `command` field in results and the `🚀 Command:` log line get scrubbed too (a `hydra -p <pw>` invocation leaks the password in the command string, not just output).

---

## 8. Design decisions (O1, O3 locked ✅ — O2, O4, O5 still open)

- **O1 — YAML dependency:** ✅ **RESOLVED → use PyYAML.** Config is `rules.yaml` (hand-edit friendly on-site). Add `PyYAML` to a new, separate `redaction/requirements.txt` so the module's deps stay decoupled from upstream `requirements.txt`. Loader still accepts `.json` as a fallback format (stdlib) if a YAML parse fails, so a broken install degrades to JSON rather than to raw passthrough.
- **O2 — Performance:** large scans produce MB of output. Pre-compile all regex, run one combined pass where possible, and cap: skip redaction only above a configurable size with a loud warning (never silently pass raw). Benchmark on a big `nuclei`/`nmap` dump during build.
- **O3 — Redact at funnel vs. inside executor:** ✅ **RESOLVED → funnels + logging filter now; executor-internal deferred.** Ship Layer A (logging filter) + Layer B (`redact()` in the two funnels) + Layer C (MCP boundary). Do **not** add executor-internal redaction in v1. Instead, the build includes an **audit step** (see §10 step 9b): grep for every call site that constructs `EnhancedCommandExecutor(...).execute()` or reads `.stdout_data` outside the two funnels (known suspects: `execute_command_async` ~5236, method `execute_command` ~8035, `combined_output` aggregator ~9795). For each, either route through a funnel or add a `redact()` call; if any cannot be cleanly routed, *then* add executor-internal redaction at its 3 return points as a fallback. **Hard requirement:** `redact()` MUST be idempotent — a `[REDACTED:...]` token or a mask must survive a second pass byte-for-byte unchanged — so overlapping layers never double-redact or corrupt tokens. This is enforced by a dedicated idempotency test (§9).
- **O4 — Vault persistence:** default in-memory only (cleared on restart). Offer opt-in encrypted `export()` for engagements that need the mapping later. Never on by default.
- **O5 — Cache key salting:** cache key is `md5(command+params)`. If two engagements run identical commands, they share a cache entry. Consider salting the key with `RuleSet.fingerprint()` + an engagement id so redacted outputs don't cross-contaminate. Low priority.

---

## 9. Test plan (`tests/redaction/`)

- **Unit**
  - `test_rules.py`: yaml loads; bad regex is skipped + reported (not crash); group enable/disable; env-var override; fail-closed defaults when file missing.
  - `test_redactor.py`: each default rule matches known positives and rejects negatives; `capture_group` keeps the flag and hides only the value; `redact_obj` recurses dict/list; idempotency (redact(redact(x)) == redact(x)).
  - `test_vault.py`: stable token for same input; detokenize round-trips; tokens never equal raw; export is encrypted + requires passphrase.
  - `test_logfilter.py`: a log record containing a fake AWS key comes out masked; counts-only hit summary is safe to emit.
- **Integration (`test_integration.py`)**
  - Monkeypatch a fake tool that prints a planted secret; call `execute_command()`; assert: (a) returned dict is clean, (b) the cache entry is clean, (c) captured logs are clean.
  - Call a `safe_post` against a stub server returning a planted secret; assert the MCP return is clean.
- **Red-team fixture:** a `secrets_corpus.txt` of realistic planted secrets (fake AWS keys, JWTs, PEM blocks, emails, SSNs, `-p` flags) that every layer is tested against. This doubles as your regression guard when editing rules.

---

## 10. Build sequence for Claude Code (suggested order)

1. Scaffold `redaction/` package + `NOTICE` file; add module `requirements.txt` (PyYAML, cryptography for Fernet).
2. `ruleset.py` + `rules.schema.json` + `rules.yaml` (defaults above). Write `test_rules.py`, go green.
3. `vault.py` + `test_vault.py`.
4. `redactor.py` (text + recursive obj) + `test_redactor.py`. Enforce idempotency early.
5. `logfilter.py` + `test_logfilter.py`.
6. `__init__.py` facade (singleton, `install_log_filter`, `redact`).
7. Wire **Layer A** (logging) in both files; run the server, eyeball logs with a planted secret.
8. Wire **Layer B** (funnels) + confirm cache is clean.
9. Wire **Layer C** (MCP safe_*) + `test_integration.py`.
9b. **O3 audit:** grep for direct-executor call sites (`EnhancedCommandExecutor(...).execute()`, `.stdout_data` reads) outside the two funnels; route each through a funnel or add `redact()`. Only if one can't be routed, add executor-internal redaction at its 3 return points.
10. Run full red-team fixture; tune rules; benchmark (O2).
11. Write `redaction/README.md` with your license header + the loud vault/secrets caveat.

Each step is independently testable, so you can hand Claude Code one numbered step at a time.

---

## 11. Legal checklist (keep it clean)

- [ ] Keep upstream `LICENSE` file byte-for-byte.
- [ ] Add `NOTICE`: "This product includes HexStrike AI, © 2026 Muhammad Osama, used under the MIT License" + your own copyright for `redaction/` and your fork.
- [ ] Put your own license header at the top of every file under `redaction/` (your copyright).
- [ ] If distributing publicly, rename the product (don't ship as "HexStrike AI") to avoid any trademark/brand-confusion issue. Copyright ≠ trademark.
- [ ] (If commercial) one short review with an IP lawyer on the naming/trademark point — not the MIT grant, which is clear.
```

---

# Part II — Architecture Strategy (design-time; nothing to be built yet)

These sections capture direction decided in review. They are **not** build specs — they exist so the choices and their rationale aren't lost before implementation.

## 12. Performance & language strategy

### 12.1 Bottleneck analysis (the finding that drives everything)
HexStrike is an **I/O- and subprocess-bound orchestrator**, not a compute engine. Evidence from the codebase:
- ~150 subprocess/`execute_command` references; the server shells out to `nmap`, `nuclei`, `sqlmap`, `angr`, `pwntools`, `selenium`, `mitmproxy`.
- No `numpy`/`pandas`/`torch`/`sklearn`. The "AI" logic is dict/string matching (microseconds). `while True` loops are monitoring threads, not computation.
- For an 8-minute scan, ~0.1% of wall-clock is Python; ~99.9% is the external tool.

**Consequence:** a full-language rewrite of the orchestrator does **not** speed up scans — it reimplements the conductor, not the orchestra. Scan speed won't move.

### 12.2 The only real CPU hot path
Regex over large tool output — i.e. the **redaction module**. This is bounded and local. Fixes, cheapest first:
1. **Python, done well** — pre-compiled patterns, single combined pass, stream line-by-line, cap-with-warning on huge dumps. Handles tens of MB sub-second. Almost certainly sufficient.
2. **Native hot-path module** — rewrite *only the redactor* in Rust via **PyO3/maturin** (~200 lines) if profiling ever demands it. Rest of the codebase untouched. Rust's `regex` crate is linear-time (also closes a ReDoS risk in Python `re`).

### 12.3 Language verdict per layer (choose by job, not by fashion)
| Layer | Language | Why |
|---|---|---|
| AI / MCP layer | **Python (keep)** | `fastmcp`, `angr`, `pwntools`, `selenium`, `mitmproxy` are Python-first/only; not slow. |
| Orchestration core | **Python now; Go *only if* goal becomes native single-binary distribution / product ownership** | Go's goroutines + static binary suit concurrent scan management — but a rewrite costs months and forfeits upstream mergeability (contradicts Track-3 #2). Not justified by speed. |
| Hot paths (redaction, parsing) | **Native (Rust/PyO3) when profiled** | Surgical 10–50× on the one thing that's CPU-bound. |
| Tool execution | **External subprocess (unchanged)** | This is the real workload; already native. |
| C++ | **Avoid** | No edge over Rust for glue/network; manual memory mgmt is a liability parsing hostile output. |

**Decision rule:** Python where the ecosystem lives; native only where a profiler proves a CPU bottleneck. Rewrite the orchestrator wholesale only if the driver is *deployment/ownership*, never for scan speed.

### 12.4 Redactor backend-swap interface (so this stays a non-event later)
Design the `Redactor` so its matching engine is pluggable from day one, even though v1 is pure Python:
```python
class RedactionBackend(Protocol):
    def apply(self, text: str, rules: list[CompiledRule]) -> RedactionResult: ...

class PyRegexBackend:  ...        # v1 default (stdlib re)
# class RustRegexBackend: ...     # future: PyO3 module, same interface, drop-in
```
`Redactor.__init__(..., backend: RedactionBackend = PyRegexBackend())`. Swapping to Rust later is a one-line default change, no API churn.

### 12.5 Profiling checklist — *when* (if ever) to go native
Reach for the Rust backend only when, on representative large scans:
- redaction is **>5%** of request wall-clock, **and**
- it exceeds **~250 ms** on a p95 output, **and**
- Python-side wins (compile-once, single pass, streaming) are already exhausted.
Until all three hold, native is premature optimization.

## 13. Adaptive (learnable) decision engine — design direction

Evolves `IntelligentDecisionEngine` (server line 572) from static hand-authored tables into a **learned-deterministic** policy that reduces (not eliminates) dependence on the LLM black box.

### 13.1 Thesis
Three tiers of intelligence: (1) hand-written tables [today], (2) learned-deterministic [target], (3) LLM black box. Goal: shift the **repeatable majority** of decisions from tier 3 → tier 2, keeping tier 1 as the **seed**. Right for security tooling because tier 2 is auditable, deterministic/reproducible, cheap, offline-capable, and **ownable IP** — properties the LLM lacks.

### 13.2 Technique
- **Contextual multi-armed bandit** for tool selection (arms = tools, context = `TargetProfile` features, reward = usefulness of running it).
- **Seeding = priors:** existing effectiveness scores become **Beta priors** (e.g. `nuclei:0.95` → prior mean of its distribution). Hand-authored intelligence *is* the cold-start. This is the elegant hinge.
- **v1 is almost trivial & fully explainable:** per-`(target_type, tool)` success/failure counts → posterior; show the author exactly how each weight moved and on what evidence.
- **Exploration is mandatory** (Thompson sampling / UCB) so unpicked tools keep getting probed and estimates don't ossify. Not greedy selection.
- Same pattern extends to parameter-preset selection.
- **Not** a neural net to start; **not** pushed into the LLM.

### 13.3 Governance (champion–challenger + human gate)
- Engine learns continuously into a **shadow/candidate** model; production weights unchanged.
- Author reviews a **diff + evidence** ("12 weights changed; these plans would differ") and promotes candidate → production. Versioned, approvable, reversible.
- **Mandatory-tool floor:** a safety ceiling learning can never drop below (e.g. never learn to skip a critical scan).

### 13.4 The cascade (how LLM dependency measurably shrinks)
- Learned engine proposes a plan **with a confidence**. Above threshold → act autonomously, **no LLM call**. Below → escalate to LLM (novel target type, odd output, chaining a finding).
- **LLM as teacher:** its long-tail decisions become labeled training data; similar cases later clear the threshold without it.
- **Product KPI:** "% decisions made without the LLM" — starts low, rises over time. That graph *is* the dependency-reduction goal.

### 13.5 Honest risks / open problems
- **Reward design is the crux** — "useful finding" is noisy in security (no-finding ≠ failure). Must be defined carefully before any build; getting it wrong teaches the wrong lessons.
- **Overfitting to your own target mix** — mitigated by LLM fallback + approval gate.
- **Feedback-loop ossification** — mitigated by exploration.
- **Safety regressions** — mitigated by mandatory-tool floor + human promotion gate.

### 13.6 Relationship to this repo
- Lives behind the **existing `IntelligentDecisionEngine` API** (`analyze_target`, `select_optimal_tools`, `optimize_parameters`) — same interface, learnable internals — so it's another clean module boundary, not a core rewrite.
- Persistence: weights in a local store (operator-owned), **never** serialized into cache/logs/MCP (same discipline as the redaction `TokenVault`).
- Sequencing: ships **after** the redaction module; treated as its own project with its own spec when the time comes.

