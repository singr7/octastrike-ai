# HexStrike Redaction — Claude Code Build Prompts

Companion to `redaction_DESIGN.md` (keep both in the repo root; the spec is `DESIGN.md` below).
Paste **Prompt 0** once at the start of the session, then feed **one numbered prompt per step**.
Rule of thumb: let each step finish, tests green, review the diff, *then* paste the next.

---

## Prompt 0 — Session context (paste first, once)

```
You are helping me build a redaction module in my fork of HexStrike AI.
Read redaction_DESIGN.md in full before writing any code — it is the source of truth.

Standing rules for this whole session:
- Work ONE numbered build step at a time. Do only the step I give you. Stop when its tests pass and show me the diff. Do not jump ahead.
- Never modify or delete the upstream LICENSE file. All new files under redaction/ get my own license header (I'll give the text in the last step).
- Touch hexstrike_server.py / hexstrike_mcp.py as little as possible — only the ~10 lines the spec specifies, and only in the wiring steps (7, 8, 9).
- redaction/ must be a self-contained package importable by BOTH hexstrike_server.py and hexstrike_mcp.py.
- Fail closed: on any config/parse error, redact aggressively; never pass raw data through.
- Write tests with pytest. A step isn't done until its tests pass. Run them and paste the output.
- Don't add dependencies beyond what the step names. Keep redaction/ deps in redaction/requirements.txt, separate from the repo's requirements.txt.

Confirm you've read the spec and summarize the 4 guarantees (G1–G4) and the 3 redaction layers (A/B/C) back to me in 5 lines. Then stop and wait for step 1.
```

---

## Prompt 1 — Scaffold the package

```
Build step 1 (scaffold only — no logic yet).

Create:
- redaction/__init__.py            (empty stubs for now: get_redactor, redact, install_log_filter — raise NotImplementedError)
- redaction/redactor.py            (empty class stubs per spec §4)
- redaction/ruleset.py             (empty class stubs per spec §4)
- redaction/vault.py               (empty class stubs per spec §4)
- redaction/logfilter.py           (empty class stub per spec §4)
- redaction/requirements.txt       (PyYAML, cryptography)
- tests/redaction/__init__.py
- NOTICE  (text: "This product includes HexStrike AI, © 2026 Muhammad Osama (0x4m4), used under the MIT License. See LICENSE. Modifications and the redaction/ module © <MY NAME/ORG> <YEAR>.")

Add redaction/ to any package discovery if needed so `from redaction import ...` works from repo root.
Acceptance: `python -c "import redaction"` succeeds (NotImplementedError stubs are fine); `pip install -r redaction/requirements.txt` resolves.
Stop and show me the tree + the NOTICE file.
```

---

## Prompt 2 — Ruleset + config (spec §3, §4)

```
Build step 2: the ruleset layer.

Implement in redaction/ruleset.py: Rule (dataclass) and RuleSet per spec §4, with:
- RuleSet.load(path) parsing YAML (fallback to JSON if YAML parse fails), validating against redaction/rules.schema.json.
- Config resolution order: $HEXSTRIKE_REDACTION_RULES → redaction/rules.yaml → built-in safe defaults baked into this module (credentials group only) so a missing/broken file still redacts credentials (fail closed).
- Bad regex in a rule: skip that rule, record the error, keep going — never crash. (Error text must itself be safe to log — no sample values.)
- Pre-compile every pattern with re.MULTILINE. Support per-rule capture_group and per-group action overrides.
- RuleSet.fingerprint(): stable hash of active rules for hot-reload + cache salting.

Create:
- redaction/rules.yaml  — EXACTLY the default ruleset from spec §3.
- redaction/rules.schema.json — validates the yaml structure.
- tests/redaction/test_rules.py covering: yaml loads; env-var override; missing file → credential defaults active; bad regex skipped not crashed; group enable/disable; fingerprint changes when rules change.

Acceptance: pytest tests/redaction/test_rules.py green. Stop and show me rules.yaml as loaded + test output.
```

---

## Prompt 3 — Token vault (spec §4 vault.py)

```
Build step 3: reversible tokenization vault.

Implement redaction/vault.py: TokenVault per spec §4.
- tokenize(value, rule_name) -> "[REDACTED:<RULE>:<shortid>]" where shortid = HMAC(secret, value)[:8] hex, so the SAME value yields the SAME token within a session (stable correlation).
- detokenize(token) -> original | None (operator-only, local).
- Map lives in-memory only. It must NEVER be serialized into any dict returned to callers, any log line, or any MCP response.
- export(path, passphrase): OPTIONAL encrypted dump using cryptography.Fernet (key derived from passphrase via PBKDF2). Off by default.
- clear().
- The HMAC secret is per-process-random unless HEXSTRIKE_REDACTION_HMAC_SECRET is set.

tests/redaction/test_vault.py: stable token for same input; different inputs → different tokens; token never equals raw value; detokenize round-trips; export file is encrypted + requires passphrase to read back.
Acceptance: pytest tests/redaction/test_vault.py green. Stop and show test output.
```

---

## Prompt 4 — Redactor core (spec §4 redactor.py) — idempotency is a HARD requirement

```
Build step 4: the redactor engine.

Implement redaction/redactor.py per spec §4:
- RedactionResult(text, hits: dict[rule_name,int])  — hits are COUNTS only, safe to log.
- Redactor(ruleset, vault) with redact_text(text) and redact_obj(obj) (recursively walks dict/list/str; redacts string values and, when enabled, string keys).
- Action handling: mask (respect mask_char / keep_prefix / keep_suffix), remove, tokenize (via vault).
- Honor settings.redact_command_echo for a "command" key.
- Make matching pluggable now, even though v1 is pure Python: define a RedactionBackend Protocol and a PyRegexBackend default (spec §12.4). Redactor takes backend=PyRegexBackend().
- reload_if_changed(): re-load the ruleset if the file mtime/fingerprint changed.

HARD REQUIREMENT — idempotency: redact(redact(x)) == redact(x) byte-for-byte. A [REDACTED:...] token or a produced mask must never be re-matched, re-masked, or corrupted on a second pass. Implement this explicitly (e.g. skip already-tokenized spans).

tests/redaction/test_redactor.py: every default rule matches known positives + rejects negatives; capture_group keeps the flag and hides only the value (test `hydra -p Passw0rd`); redact_obj recurses nested dict/list; AND a dedicated idempotency test over the whole red-team corpus. 
Acceptance: pytest tests/redaction/test_redactor.py green, idempotency test included. Stop and show test output.
```

---

## Prompt 5 — Logging filter (spec §4 logfilter.py — this is the G2 catch-all)

```
Build step 5: the logging filter.

Implement redaction/logfilter.py: RedactingLogFilter(logging.Filter).
- filter(record): redact record.msg AND the formatted record.args (handle %-args and dict args) in place, then return True. Must be cheap and must never raise (wrap in try/except → on error, drop the message text to "[redaction-error]" rather than leaking).
- Use the shared Redactor singleton.

tests/redaction/test_logfilter.py: a log record containing a planted fake AWS key / bearer token / email comes out redacted; a record with %-style args is redacted; filter never raises on malformed records.
Acceptance: pytest tests/redaction/test_logfilter.py green. Stop and show test output.
```

---

## Prompt 6 — Facade / singleton (spec §4 __init__.py)

```
Build step 6: wire the package facade.

Implement redaction/__init__.py:
- get_redactor(): process-wide singleton Redactor (builds RuleSet + TokenVault on first call, honoring env config).
- redact(obj): convenience → get_redactor().redact_obj(obj).
- install_log_filter(*logger_names): attach a single RedactingLogFilter instance to each named logger AND the root logger; idempotent (don't double-attach).
Replace the step-1 NotImplementedError stubs.

Add a tests/redaction/test_facade.py: singleton identity; redact() works end to end; install_log_filter attaches once and is idempotent.
Acceptance: `python -c "import redaction; print(redaction.redact({'stdout':'AKIAIOSFODNN7EXAMPLE'}))"` shows the key redacted; pytest green. Stop and show output.
```

---

## Prompt 7 — Layer A: logging hooks (spec §5 Layer A)

```
Build step 7: wire the logging filter into both processes (Layer A).

In hexstrike_server.py, right after the logger is created (~line 90), add:
    from redaction import install_log_filter, redact, get_redactor
    install_log_filter("hexstrike", "werkzeug")
In hexstrike_mcp.py, right after its logger (~line 25), add:
    from redaction import install_log_filter, redact
    install_log_filter("hexstrike-mcp")
Add nothing else in this step. Keep the imports at the top with the other imports.

Manual check: start the server, run any command that would print a fake secret, confirm the real-time "📤 STDOUT:" log lines come out redacted.
Acceptance: show me the exact diff (should be ~3 lines per file) and the redacted log sample. Stop.
```

---

## Prompt 8 — Layer B: execution funnels + clean cache (spec §5 Layer B)

```
Build step 8: redact at the execution funnels (Layer B).

In hexstrike_server.py:
- execute_command (line ~8636): after `result = executor.execute()` and BEFORE `cache.set(...)` and before return, insert `result = redact(result)`. The cached copy must be the redacted one.
- execute_command_with_recovery (line ~8664): insert `result = redact(result)` immediately before EACH return of a result dict.
Do not touch the tool routes.

Add to tests/redaction/test_integration.py: monkeypatch a fake tool whose output contains a planted secret; call execute_command(); assert (a) returned dict is clean, (b) the cache entry for that command is clean.
Acceptance: pytest green; show me the diff + the two integration assertions passing. Stop.
```

---

## Prompt 9 — Layer C: MCP boundary (spec §5 Layer C)

```
Build step 9: redact at the MCP boundary (Layer C — last line before the LLM).

In hexstrike_mcp.py:
- safe_get (line ~192): change `return response.json()` → `return redact(response.json())`.
- safe_post (line ~220): same change before its successful return.
Leave error returns as-is.

Extend tests/redaction/test_integration.py: stub a server response containing a planted secret; call safe_post against it; assert the returned object is clean (proves the LLM never receives the secret even if server-side redaction were off).
Acceptance: pytest green; show diff + assertion. Stop.
```

---

## Prompt 9b — O3 audit: catch direct-executor leak paths (spec §8 O3, §10 step 9b)

```
Build step 9b: audit for output paths that bypass the two funnels.

Grep the codebase for every site that either constructs `EnhancedCommandExecutor(` and calls .execute(), or reads `.stdout_data` / `.stderr_data`, OUTSIDE execute_command / execute_command_with_recovery. Known suspects: execute_command_async (~5236), the execute_command method (~8035), the combined_output aggregator (~9795).
For each hit: either route it through a funnel, or add `result = redact(result)` (or redact the stdout before it's aggregated/logged).
If — and only if — a site genuinely can't be routed cleanly, add `result = redact(result)` inside EnhancedCommandExecutor.execute() at each of its 3 return points as the fallback.

Give me a table: each call site found → decision (routed / redact() added / executor-fallback) → 1-line reason. Then show diffs. Stop.
```

---

## Prompt 10 — Red-team fixture, tuning, benchmark (spec §9, §12.5)

```
Build step 10: adversarial regression + performance check.

- Create tests/redaction/secrets_corpus.txt: realistic planted secrets — fake AWS access+secret keys, a JWT, a PEM private-key block, emails, a US SSN, a credit-card-shaped number, `-p <pw>` and `--password=` flags, a bearer token. (All obviously fake.)
- Add a test that pushes the corpus through all three layers (log filter, execute_command, safe_post) and asserts zero planted secrets survive in output/cache/logs. Idempotency re-checked on the corpus.
- Benchmark: redact a synthetic ~20 MB nmap/nuclei-style output; print wall-clock and % of a representative request. Apply spec §12.5 rule — only flag a native backend if redaction is >5% of request time AND >250ms p95 AND Python wins are exhausted.
Acceptance: all green, benchmark number printed. Report whether §12.5 thresholds are crossed (expected: no). Stop.
```

---

## Prompt 11 — Docs + license headers (spec §11)

```
Build step 11: finalize.

- Add my license header (I'll paste the exact text) to the top of every file under redaction/.
- Write redaction/README.md: what it does, the G1–G4 guarantees, how to edit rules.yaml, how to enable tokenization/network group, and a LOUD caveat that the TokenVault is the one place secrets persist (in-memory; encrypted export is opt-in) — never commit an exported vault.
- Confirm the upstream LICENSE is unchanged (git diff LICENSE must be empty) and NOTICE is present.
- Final full test run: pytest tests/redaction/ -v.
Acceptance: all tests green, `git diff LICENSE` empty. Show me the final file tree + README. Done.
```

---

### Operating tips
- If Claude Code tries to edit tool routes or more than the specified lines in steps 7–9, stop it and re-point at the spec's "~10 lines" constraint.
- After step 9, do a one-time manual smoke test: run a real cheap scan (e.g. nmap against a box you own) with a planted env secret in the command and confirm it's absent from logs, cache, and the MCP response.
- Keep each step's commit separate (`git commit` per step) so a bad step is easy to roll back and the diff stays reviewable.
