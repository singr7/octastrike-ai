# Copyright (c) 2026 radpretation.ai. All rights reserved.

"""Redaction rules: model, loading and validation.

Error strings produced here are safe to log: they give locations and rule names,
never patterns, file contents or offending values.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ENV_RULES_PATH = "HEXSTRIKE_REDACTION_RULES"
DEFAULT_RULES_PATH = Path(__file__).with_name("rules.yaml")
SCHEMA_PATH = Path(__file__).with_name("rules.schema.json")
BUILTIN_SOURCE = "<built-in>"

DEFAULT_SETTINGS: dict[str, Any] = {
    "default_action": "mask",
    "mask_char": "*",
    "mask_keep_prefix": 2,
    "mask_keep_suffix": 0,
    "fail_closed": True,
    "tokenize_enabled": False,
    "redact_command_echo": True,
}

# Last resort when no config file is usable. Mirrors the credentials group of
# rules.yaml; test_rules.py checks that the two stay in step.
_BUILTIN_CONFIG: dict[str, Any] = {
    "version": 1,
    "groups": {
        "credentials": {
            "enabled": True,
            "action": "mask",
            "rules": [
                {"name": "aws_access_key", "pattern": r"(?:AKIA|ASIA)[0-9A-Z]{16}"},
                {
                    "name": "github_token",
                    "pattern": r"(?:gh[porsu]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{60,})",
                },
                {
                    "name": "aws_secret_key",
                    "pattern": r"(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}",
                },
                {
                    "name": "generic_api_key",
                    "pattern": r"(?i)(api[_-]?key|token|secret)\s*[=:]\s*[A-Za-z0-9._\-]{16,}",
                },
                {"name": "bearer_token", "pattern": r"(?i)bearer\s+[A-Za-z0-9._\-]{20,}"},
                {
                    "name": "private_key_block",
                    "pattern": r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
                    r"(?:[\s\S]+?-----END[^-]+-----|[A-Za-z0-9+/=\s\\:,\-]*)",
                },
                {
                    "name": "password_flag",
                    "pattern": r"""(?x)
[NMRnmr] (?: (?<=^.) | (?<=[|;&(\x22\x27\x60].) | (?<=[|;&:][ \t].) | (?<=\bsudo[ \t].)
  | (?<=\bbin/.) | (?<=\\[nrt].) )
(?i: (?<=n)map | (?<=m)asscan | (?<=r)ustscan | (?<=n)aabu ) (?=[ \t])
(?i: (?! --password | \s-p[=\s] ) [^\r\n|;&] ){0,500}
[ \t]-[Pp][= \t]+
(?: [TUStus]: )? (?: \d{1,5}(?:-\d{0,5})? | -\d{0,5} )
(?: , (?: [TUStus]: )? (?: \d{1,5}(?:-\d{0,5})? | -\d{0,5} ) )*
(?= [\s;|&)\x22\x27\x60] | \Z )
|
- (?i: p | -password ) [=\s]+
(?: (\\{0,7}["\x27]) | (?! \\{0,7}["\x27] ) )
( (?<=["\x27]) (?: (?!\1) (?: \\+["\x27]? | [^\\\r\n] ) )+
  | (?<!["\x27]) \S+ )""",
                    "capture_group": 2,
                },
                {
                    "name": "secret_field",
                    "pattern": r"""(?ix)
(\\{0,7}["\x27])
(?: [\w.\- ]{0,64} (?: password | passwd | passphrase | pwd | secret | token | cookie
    | credential | authorization | (?:api|access|secret|private)[_\- ]?key ) s?
  | (?: [\w.\- ]{0,64} [_.\- ] )? pass )
\1 \s* : \s*
(?: b? (\\{0,7}["\x27]) | \[ | (?= [\d\-] ) )
( (?<=["\x27]) (?: (?!\2) (?: \\+["\x27]? | [^\\\r\n] ) )+
  | (?<=\[) (?: [^\]] | \] (?! \s* (?: [,}\]\\"\x27] | $ ) ) )+
  | -?\d[\d.e+\-]* )""",
                    "capture_group": 3,
                },
                {
                    "name": "password_assignment",
                    "pattern": r"""(?x)
[Pp] (?i: ass(?:word|wd|phrase)
  | (?: (?<![a-z0-9].) | (?<=\\[nrt].) ) (?: ass | wd (?! [ \t]* [=:] [ \t]* [/~] ) ) ) [Ss]? \d{0,3}
[ \t]* (?: => | := | [=:] ) [ \t]*
(?: (\\{0,7}["\x27]) | (?! \\{0,7}["\x27] ) )
( (?<=["\x27]) (?: (?!\1) (?: \\+["\x27]? | [^\\\r\n] ) )+
  | (?<!["\x27]) (?: (?! \\{0,7}["\x27] (?: [\s,;:}\])] | $ ) ) \S )+ )""",
                    "capture_group": 2,
                },
                {
                    "name": "url_password",
                    "pattern": r"""://[^\s/:@]*:([^\s/"\x27]+)@""",
                    "capture_group": 1,
                },
                {
                    "name": "secret_pair",
                    "pattern": r"""(?x)
[NnKk] (?: (?<![\w\-].) | (?<=\\[nrt].) ) (?i: (?<=n)ame | (?<=k)ey ) (\\{0,7}["\x27]|) \s* [:=] \s* (\\{0,7}["\x27]|)
(?i: [\w.\-\[ ]{0,64} (?: password | passwd | passphrase | pwd | secret | token | cookie
  | credential | authorization | (?:api|access|secret|private)[_\- ]?key ) s? \]? \2 (?![\w\-])
(?: (?! (?: (?<![\w\-]) | (?<=\\[nrt]) ) \1 (?:name|key) \1 \s* [:=] ) [^<>{}] ){0,200}?
(?: (?<![\w\-]) | (?<=\\[nrt]) ) \1 value \1 \s* [:=] \s* (?! (?:null|true|false)\b )
(?: (\\{0,7}["\x27]) | (?! \\{0,7}["\x27] ) )
( (?<=["\x27]) (?: (?!\3) (?: \\+["\x27]? | [^\\\r\n] ) )+
  | (?<!["\x27]) [^\s<>]+ ) )""",
                    "capture_group": 4,
                },
                {
                    "name": "user_flag",
                    "pattern": r"""(?x)
(?: curl\b [^\r\n|;&]{0,500}? \s (?: -[uU] | --user | --proxy-user ) () [=\s]*
  | - (?<!\S.) (?: u | -user | -proxy-user | -auth ) [=\s]+ )
(\\{0,7}["\x27])? [^\s:/"\x27]{1,64} : (?! // )
(?(1) | (?! \d{1,5} (?: [\s/"\x27\\] | $ ) ) )
( (?(2) (?: (?!\2) (?: \\+["\x27]? | [^\\\r\n] ) )+
  | (?: (?! \\{0,7}["\x27] (?: [\s,;:}\])] | $ ) ) \S )+ ) )""",
                    "capture_group": 3,
                },
                {
                    "name": "joined_password_flag",
                    "pattern": r"""(?x)
(?: mysql(?:dump|admin|import|show)? | mariadb(?:-dump|-admin)? | sshpass | 7z[ar]? | (?:un)?rar
  | hydra | medusa | crackmapexec | netexec | nxc ) (?![\w.\-]) [^\r\n|;&]{0,500}?
\s -p (?=\S) (\\{0,7}["\x27])?
( (?(1) (?: (?!\1) (?: \\+["\x27]? | [^\\\r\n] ) )+
  | (?: (?! \\{0,7}["\x27] (?: [\s,;:}\])] | $ ) ) \S )+ ) )""",
                    "capture_group": 2,
                },
                {
                    "name": "smb_user_flag",
                    "pattern": r"""(?x)
- (?<!\S.) (?: U | -user ) [=\s]* (\\{0,7}["\x27])? [^\s%:"\x27]{1,64} %
( (?(1) (?: (?!\1) (?: \\+["\x27]? | [^\\\r\n] ) )+
  | (?: (?! \\{0,7}["\x27] (?: [\s,;:}\])] | $ ) ) \S )+ ) )""",
                    "capture_group": 2,
                },
                {
                    "name": "jwt",
                    "pattern": r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]*)+",
                },
            ],
        }
    },
}


class ConfigError(Exception):
    """A rules file could not be used. Messages are safe to log."""

    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


@dataclass
class Rule:
    """A single redaction rule."""

    name: str
    pattern: str
    action: str  # mask | remove | tokenize
    # Redact only this group; None = whole match. If the group did not take part
    # in a match, there is nothing to redact in that match.
    capture_group: int | None
    group: str
    _compiled: re.Pattern | None = field(default=None, repr=False, compare=False)


class RuleSet:
    """The loaded set of redaction rules."""

    def __init__(
        self,
        rules: list[Rule],
        settings: dict[str, Any],
        enabled_groups: set[str],
        source: str,
        errors: list[str],
        path: Path | None = None,
        signature: tuple | None = None,
    ) -> None:
        self.rules = rules
        self.settings = settings
        self.enabled_groups = enabled_groups
        self.source = source  # where these rules actually came from
        self.path = path or DEFAULT_RULES_PATH  # the file that was asked for
        self.signature = signature  # file_signature(path) just before loading
        self._errors = errors
        # Caches for Redactor, kept here so that new rules start with empty ones.
        self.clean_texts: set[int] = set()  # hashes of text these rules leave as is
        self.field_rules: dict[str, Rule | None] = {}  # secret field name -> its rule

    @classmethod
    def load(cls, path: str | None = None) -> RuleSet:
        """Load rules, never raising.

        Tries path (or $HEXSTRIKE_REDACTION_RULES), then the packaged rules.yaml,
        then the built-in credential rules. validate() reports what went wrong.
        """
        requested = path or os.environ.get(ENV_RULES_PATH)
        wanted = Path(requested).expanduser() if requested else DEFAULT_RULES_PATH
        candidates = [wanted] if wanted == DEFAULT_RULES_PATH else [wanted, DEFAULT_RULES_PATH]
        signature = file_signature(wanted)

        errors: list[str] = []
        for candidate in candidates:
            try:
                config = _read_config(candidate)
                return cls._from_config(config, str(candidate), errors, wanted, signature)
            except ConfigError as exc:
                errors.extend(exc.errors)
            except Exception as exc:  # fail closed: fall through to the next source
                errors.append(f"cannot load rules file: {type(exc).__name__}")
        return cls._from_config(_BUILTIN_CONFIG, BUILTIN_SOURCE, errors, wanted, signature)

    @classmethod
    def _from_config(
        cls,
        config: dict[str, Any],
        source: str,
        prior: list[str],
        path: Path,
        signature: tuple | None,
    ) -> RuleSet:
        errors = list(prior)
        settings = {**DEFAULT_SETTINGS, **config.get("settings", {})}
        rules: list[Rule] = []
        enabled: set[str] = set()
        for group, spec in config["groups"].items():
            if spec.get("enabled", True):
                enabled.add(group)
            for raw in spec["rules"]:
                label = f"rule '{raw['name']}' in group '{group}'"
                try:
                    compiled = re.compile(raw["pattern"], re.MULTILINE)
                except (re.error, OverflowError, RecursionError) as exc:
                    # str(exc) can quote the pattern, so report only the position.
                    pos = getattr(exc, "pos", None)
                    errors.append(f"{label}: invalid regex at position {pos}, rule skipped")
                    continue
                capture = raw.get("capture_group")
                if capture is not None and capture > compiled.groups:
                    errors.append(f"{label}: no such capture_group, redacting whole match")
                    capture = None
                action = raw.get("action") or spec.get("action") or settings["default_action"]
                rules.append(Rule(raw["name"], raw["pattern"], action, capture, group, compiled))

        wanted = any(spec["rules"] for name, spec in config["groups"].items() if name in enabled)
        if wanted and not any(rule.group in enabled for rule in rules):
            raise ConfigError(errors[len(prior):] + ["no enabled rule is usable"])
        return cls(rules, settings, enabled, source, errors, path, signature)

    @property
    def degraded(self) -> bool:
        """True if the requested file was unusable and a fallback is active."""
        return self.source != str(self.path)

    def active_rules(self) -> list[Rule]:
        """Rules belonging to enabled groups, in file order."""
        return [rule for rule in self.rules if rule.group in self.enabled_groups]

    def validate(self) -> list[str]:
        """Problems found while loading; empty if the config was clean."""
        return list(self._errors)

    def fingerprint(self) -> str:
        """Stable hash of the active rules and settings."""
        rules = [
            [r.group, r.name, r.pattern, r.action, r.capture_group] for r in self.active_rules()
        ]
        payload = json.dumps([self.settings, rules], sort_keys=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def file_signature(path: Path) -> tuple | None:
    """Cheap change detector for path; None if it cannot be read."""
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return None
    return info.st_mtime_ns, info.st_size, info.st_ino


def _read_config(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise ConfigError([f"cannot read rules file: {type(exc).__name__}"]) from None
    data = _parse(text)
    errors = _schema_errors(data, json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
    if errors:
        raise ConfigError(errors)
    return data


def _parse(text: str) -> Any:
    """Parse YAML, falling back to JSON (also when PyYAML is not installed)."""
    try:
        import yaml

        return yaml.safe_load(text)
    except Exception as exc:
        # str(exc) can include a snippet of the file, so keep only the line number.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        reason = f"rules file is not valid YAML{where} ({type(exc).__name__}) or JSON"
    try:
        return json.loads(text)
    except ValueError:
        raise ConfigError([reason]) from None


_TYPES = {"object": dict, "array": list, "string": str, "integer": int, "boolean": bool}


def _schema_errors(value: Any, schema: dict[str, Any], where: str = "config") -> list[str]:
    """Check value against the JSON Schema keywords used by rules.schema.json.

    Covers only those keywords, which avoids a dependency on jsonschema.
    """
    expected = schema.get("type")
    if expected and (
        not isinstance(value, _TYPES[expected])
        or (expected == "integer" and isinstance(value, bool))
    ):
        return [f"{where}: expected {expected}"]

    errors: list[str] = []
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{where}: value not allowed")
    if "minimum" in schema and value < schema["minimum"]:
        errors.append(f"{where}: value too small")
    if isinstance(value, str) and len(value) < schema.get("minLength", 0):
        errors.append(f"{where}: must not be empty")
    if "pattern" in schema and not (
        isinstance(value, str) and re.search(schema["pattern"], value)
    ):
        errors.append(f"{where}: invalid format")

    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            errors.append(f"{where}: must not be empty")
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{where}: missing '{key}'")
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in properties:
                errors += _schema_errors(item, properties[key], f"{where}.{key}")
            elif extra is False:
                errors.append(f"{where}: unknown property")
            elif isinstance(extra, dict):
                if _schema_errors(key, schema.get("propertyNames", {})):
                    errors.append(f"{where}: invalid name")
                else:
                    errors += _schema_errors(item, extra, f"{where}.{key}")
    elif isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            errors += _schema_errors(item, schema["items"], f"{where}[{index}]")
    return errors
