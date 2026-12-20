<!-- Copyright (c) 2026 radpretation.ai. All rights reserved. -->

# Redaction module

Removes credentials, personal data and client-specific terms from tool output before it
reaches a third-party LLM, a log file or the result cache. Both `hexstrike_server.py` and
`hexstrike_mcp.py` use it.

> [!CAUTION]
> **The `TokenVault` is the one place where original secrets are kept.** It is used only when
> tokenization is on. It lives in the memory of the running process and is never written to
> results, the cache, logs or MCP responses. Calling `export()` writes every original value to
> disk, encrypted with your passphrase. **Never commit an exported vault**, keep it apart from
> its passphrase, and delete it when the engagement ends.

## Install

```
pip install -r redaction/requirements.txt
```

Do this in each environment that runs the server or the MCP client. Without PyYAML, only the
built-in credential rules apply, and an error is logged at startup.

## What it guarantees

| | Guarantee | How |
|---|---|---|
| G1 | No sensitive data reaches the LLM | The server redacts results and every API response. The MCP client redacts again. |
| G2 | None stays in logs | A filter on the log handlers redacts every record, tracebacks included. |
| G3 | None stays in the result caches | Results are redacted before they are cached. |
| G4 | It is easy to configure | One YAML file, reloaded when it changes. |

These hold for data that the rules recognize; see [Limits](#limits). If something goes wrong,
data is withheld: a failed redaction gives `[REDACTED:ERROR]` or `[redaction-error]`, never the
original text.

## Set up an engagement

Your rules file **replaces** the default one, so start from a copy. Keep it outside the
repository, because client names are themselves sensitive.

1. Copy the defaults: `cp redaction/rules.yaml ~/engagements/rules.yaml`
2. Add the client's terms to the `custom` group:

   ```yaml
   custom:
     enabled: true
     action: mask
     rules:
       - name: client_name
         pattern: '(?i)acme[ -]?corp'
       - name: client_domain
         pattern: '(?i)[a-z0-9.\-]*\bacme\.example\b'
   ```

3. Set `HEXSTRIKE_REDACTION_RULES` to the full path of the file, for the server **and** the MCP
   client.
4. Start both and check the log for `Redaction active with N rules`.

**If the log says `REDACTION RULES FILE NOT USABLE`, your custom rules are not active.** The
packaged defaults are used until the file is fixed. Later edits take effect without a restart.
If an edit breaks the file, the previous rules stay in force and an error is logged.

## Configure rules

| Group | Default | Covers |
|---|---|---|
| `credentials` | on, masked | Keys, tokens, JWTs, private keys, passwords in flags, fields, URLs and plain text |
| `pii` | on, masked until tokenization is on | Email addresses, US SSNs, card numbers |
| `network` | off | Private IPv4 addresses, internal host names |
| `custom` | on, empty | Your own terms |

Turn a group on or off with `enabled`. For example, set `enabled: true` under `network` if the
client's internal addresses must not leave your machine.

Each rule has a `name`, a `pattern` (a Python regular expression) and, optionally:

- `action`: overrides the action of its group.
- `capture_group`: redacts only that group of the match, for example the value but not the flag.

Names appear in output and logs, so do not put client names in them.

| Action | Result |
|---|---|
| `mask` | `Pa******`. Values under 8 characters are masked completely. |
| `remove` | `[REDACTED:EMAIL]` |
| `tokenize` | `[REDACTED:EMAIL:a1b2c3d4]`, the same token each time for the same value |

When rules overlap, the least reversible action wins.

### Turn on tokenization

Tokens let you see that the same value appeared twice without seeing the value. Set
`tokenize_enabled: true` under `settings`. Until then, `tokenize` rules mask instead.

Only the process that created a token can reverse it, with
`get_redactor().vault.detokenize(token)`. There is no command or API route for this, so that the
LLM cannot reach it. Clear the mapping with `vault.clear()`; a restart also clears it.

To keep the mapping, call `vault.export(path, passphrase)` in that process. Read it back with
`redaction.vault.read_export(path, passphrase)`.

### Environment variables

| Variable | Purpose |
|---|---|
| `HEXSTRIKE_REDACTION_RULES` | Path of your rules file |
| `HEXSTRIKE_REDACTION_HMAC_SECRET` | Makes tokens match across processes and restarts. Treat it as a secret. Default: random for each process. |

## Limits

Redaction relies on patterns, so it reduces the risk of a leak but cannot rule one out. Check the
output of a first scan before relying on it. Known limits:

- A secret with no recognizable form or label is not caught, such as a password alone on a line.
- An unquoted plain-text password that contains spaces is masked only up to the first space.
- Ordinary text can be masked, such as `password: required`.
- Numbers are redacted only in fields with a secret name, such as `pin_token`.
- Screenshots from the browser agent are saved to `/tmp` as they are. Only their path is returned.
- Files that tools write themselves are not redacted.
- The HTTP tool's request history and the start of each async command stay in server memory as
  they are. They are redacted whenever the API returns them.

## Use it in code

```python
from redaction import install_log_filter, redact

install_log_filter("my-logger")   # after handlers are set up; call again if you add more
clean = redact(result)            # returns a redacted copy of a dict, list or string
```

Redacting the same data twice changes nothing, so layers can overlap safely.

## Test

```
pytest tests/redaction/
python -m tests.redaction.benchmark
```

The integration tests are skipped unless the dependencies of the server and MCP client are
installed.

## License

Copyright (c) 2026 radpretation.ai. All rights reserved.

This covers the `redaction/` module. The rest of OctaStrike AI is based on HexStrike AI,
which is under the MIT License; see `LICENSE` and `NOTICE` in the repository root.
