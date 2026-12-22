# Copyright (c) 2026 radpretation.ai. All rights reserved.

"""Redaction engine for text and nested objects.

Redaction is idempotent: redacting already redacted data changes nothing.
"""

from __future__ import annotations

import logging
import re
import threading
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from .ruleset import Rule, RuleSet, file_signature
from .vault import TokenVault

logger = logging.getLogger(__name__)

# Stands in for data that could not be redacted.
ERROR_MARKER = "[REDACTED:ERROR]"

# Anything in this form is our own output and is never altered.
_PROTECTED = re.compile(r"\[REDACTED:[A-Z0-9_\-]+(?::[0-9a-f]{8,64})?\]")

_FIELD_NAME = re.compile(r"[\w.\- ]{1,80}")

# When matches overlap, the least reversible action wins.
_STRENGTH = {"tokenize": 0, "mask": 1, "remove": 2}

_MAX_PASSES = 10

# Results pass through several layers. Text at least this long is remembered, by
# hash, once redacted, so that later layers need not search it again.
_REMEMBER_LENGTH = 1024
_CACHE_LIMIT = 4096

Replace = Callable[[str, Rule], str]

# Per-thread stack of hit tallies, so a caller can ask how many values one
# operation (e.g. one API request) redacted, by rule. Counts only, never values.
_tallies = threading.local()


def _stack() -> list[dict[str, int]]:
    stack = getattr(_tallies, "stack", None)
    if stack is None:
        stack = _tallies.stack = []
    return stack


def start_tally() -> dict[str, int]:
    """Begin counting redaction hits in this thread; returns the live counts."""
    counts: dict[str, int] = {}
    _stack().append(counts)
    return counts


def stop_tally() -> dict[str, int]:
    """End the innermost tally and return its counts (also added to any outer one)."""
    stack = _stack()
    if not stack:
        return {}
    counts = stack.pop()
    if stack:
        _add_hits(stack[-1], counts)
    return counts


def _add_hits(into: dict[str, int], hits: dict[str, int]) -> None:
    for name, n in hits.items():
        if n:
            into[name] = into.get(name, 0) + n


def _record_hits(hits: dict[str, int]) -> None:
    stack = getattr(_tallies, "stack", None)
    if stack:
        _add_hits(stack[-1], hits)


@dataclass
class RedactionResult:
    """Redacted text plus per-rule hit counts (counts only, safe to log)."""

    text: str
    hits: dict[str, int] = field(default_factory=dict)


class RedactionBackend(Protocol):
    """Finds rule matches in text and swaps each for replace(value, rule)."""

    def apply(self, text: str, rules: list[Rule], replace: Replace) -> RedactionResult: ...


class PyRegexBackend:
    """Default backend, built on the standard re module."""

    def apply(self, text: str, rules: list[Rule], replace: Replace) -> RedactionResult:
        # Repeat until nothing changes. A replacement can expose a new match, and
        # stopping at a fixed point is what makes redaction idempotent.
        hits: dict[str, int] = {}
        for _ in range(_MAX_PASSES):
            redacted = self._one_pass(text, rules, replace, hits)
            if redacted == text:
                return RedactionResult(text, hits)
            text = redacted
        raise RuntimeError("redaction did not settle")

    @staticmethod
    def _one_pass(text: str, rules: list[Rule], replace: Replace, hits: dict[str, int]) -> str:
        spans = []
        for rule in rules:
            for match in rule._compiled.finditer(text):
                start, end = match.span(rule.capture_group or 0)
                if start < end:  # skips empty matches and groups that took no part
                    spans.append((start, end, rule))
        if not spans:
            return text
        spans.sort(key=lambda span: span[:2])

        # Merge overlapping matches so that each character is handled once.
        regions: list[list] = []
        for start, end, rule in spans:
            if regions and start < regions[-1][1]:
                regions[-1][1] = max(regions[-1][1], end)
                regions[-1][2].append(rule)
            else:
                regions.append([start, end, [rule]])

        protected = _protected_spans(text)
        out = []
        position = 0
        for start, end, matched in regions:
            rule = max(matched, key=lambda r: _STRENGTH[r.action])
            changed = False
            for piece_start, piece_end in _outside(start, end, protected):
                value = text[piece_start:piece_end]
                new = replace(value, rule)
                changed = changed or new != value
                out += (text[position:piece_start], new)
                position = piece_end
            if changed:
                for name in {r.name for r in matched}:
                    hits[name] = hits.get(name, 0) + 1
        out.append(text[position:])
        return "".join(out)


def _protected_spans(text: str) -> list[tuple[int, int]]:
    return [match.span() for match in _PROTECTED.finditer(text)]


def _outside(start: int, end: int, protected: list[tuple[int, int]]):
    """Yield the parts of start..end not covered by a protected span."""
    index = max(bisect_right(protected, (start, start)) - 1, 0)
    while index < len(protected) and protected[index][0] < end:
        low, high = protected[index]
        if start < low:
            yield start, low
        start = max(start, high)
        index += 1
    if start < end:
        yield start, end


class Redactor:
    """Applies a RuleSet to text and nested objects."""

    def __init__(
        self, ruleset: RuleSet, vault: TokenVault, backend: RedactionBackend | None = None
    ) -> None:
        self.ruleset = ruleset
        self.vault = vault
        self.backend = backend or PyRegexBackend()
        self._signature = ruleset.signature
        self._reload_lock = threading.Lock()

    def redact_text(self, text: str) -> RedactionResult:
        """Redact text. If that fails, the text is withheld, never passed through."""
        self.reload_if_changed()
        return self._redact_text(text)

    def redact_obj(self, obj: Any, _keys_too: bool = True) -> Any:
        """Return a copy of obj with every string in it redacted.

        Values of secret fields, such as {"password": ...}, are redacted whole,
        numbers included. Other numbers, booleans and None are returned as they are.
        """
        self.reload_if_changed()
        try:
            return self._walk(obj, _keys_too, None)
        except Exception:  # e.g. RecursionError on a self-referencing object
            return {"error": ERROR_MARKER} if isinstance(obj, dict) else ERROR_MARKER

    def reload_if_changed(self) -> None:
        """Pick up edits to the rules file.

        If the edited file is unusable, the rules already loaded stay active.
        """
        signature = file_signature(self.ruleset.path)
        if signature == self._signature:
            return
        with self._reload_lock:
            if signature == self._signature:
                return
            fresh = RuleSet.load(str(self.ruleset.path))
            self._signature = fresh.signature
            if not fresh.degraded:
                self.ruleset = fresh
        # Outside the lock: logging can re-enter this class through the log filter.
        problems = "; ".join(fresh.validate())
        if fresh.degraded:
            logger.error("Redaction rules NOT reloaded, keeping previous rules: %s", problems)
        elif problems:
            logger.warning("Redaction rules reloaded with problems: %s", problems)
        else:
            logger.info("Redaction rules reloaded")

    def _redact_text(self, text: str) -> RedactionResult:
        ruleset = self.ruleset
        long = len(text) >= _REMEMBER_LENGTH
        if long and hash(text) in ruleset.clean_texts:
            return RedactionResult(text)

        def replace(value: str, rule: Rule) -> str:
            return self._replace(value, rule, ruleset.settings)

        try:
            result = self.backend.apply(text, ruleset.active_rules(), replace)
        except Exception:
            _record_hits({"error": 1})
            return RedactionResult(ERROR_MARKER, {"error": 1})
        _record_hits(result.hits)
        if long:
            if len(ruleset.clean_texts) >= _CACHE_LIMIT:
                ruleset.clean_texts.clear()
            ruleset.clean_texts.add(hash(result.text))
        return result

    def _replace(self, value: str, rule: Rule, settings: dict[str, Any]) -> str:
        if rule.action == "remove":
            # Leave a marker: with nothing there, `-p <value> host` would become
            # `-p host`, and the next pass would take the host for the value.
            return f"[REDACTED:{rule.name.upper()}]"
        if rule.action == "tokenize" and settings["tokenize_enabled"]:
            return self.vault.tokenize(value, rule.name)
        return _mask(value, settings)

    def _walk(self, obj: Any, keys_too: bool, secret: Rule | None) -> Any:
        """Redact obj. If secret is set, obj is the value of a secret field."""
        if obj is None or isinstance(obj, bool):
            return obj
        if isinstance(obj, (int, float)):
            return self._redact_value(str(obj), secret) if secret else obj
        if isinstance(obj, str):
            return self._redact_value(obj, secret)
        if isinstance(obj, dict):
            return self._walk_dict(obj, keys_too, secret)
        if isinstance(obj, (list, tuple, set, frozenset)):
            items = [self._walk(item, keys_too, secret) for item in obj]
            if isinstance(obj, list):
                return items
            return tuple(items) if isinstance(obj, tuple) else type(obj)(items)
        if isinstance(obj, (bytes, bytearray)):
            text = bytes(obj).decode("utf-8", "surrogateescape")
            return self._redact_value(text, secret).encode("utf-8", "surrogateescape")
        # Unknown type: keep it only if its text form holds nothing sensitive.
        text = str(obj)
        redacted = self._redact_value(text, secret)
        return obj if redacted == text else redacted

    def _walk_dict(self, obj: dict, keys_too: bool, secret: Rule | None) -> dict:
        echo_raw = not self.ruleset.settings["redact_command_echo"]
        # {"name": "csrf_token", "value": ...}: the name says the value is secret.
        pair_rule = None
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() in ("name", "key"):
                pair_rule = pair_rule or self._field_rule(value)
        out: dict = {}
        for key, value in obj.items():
            if echo_raw and key == "command" and isinstance(value, str):
                new_value = value
            else:
                rule = secret or self._field_rule(key)
                if rule is None and isinstance(key, str) and key.lower() == "value":
                    rule = pair_rule
                new_value = self._walk(value, keys_too, rule)
            new_key = base = self._walk(key, keys_too, None) if keys_too else key
            # Two keys can redact to the same text; keep both entries.
            count = 2
            while new_key in out:
                new_key = f"{base}[REDACTED:KEY_{count}]"
                count += 1
            out[new_key] = new_value
        return out

    def _field_rule(self, key: Any) -> Rule | None:
        """Return the rule, if any, that treats a field called key as secret.

        Asks the rules themselves: would one redact exactly the value of
        `"key": "~"`? That keeps rules.yaml the only list of secret field names.
        """
        if not isinstance(key, str) or not _FIELD_NAME.fullmatch(key):
            return None
        ruleset = self.ruleset
        try:
            return ruleset.field_rules[key]
        except KeyError:
            pass
        rule = self._find_field_rule(key, ruleset)
        if len(ruleset.field_rules) >= _CACHE_LIMIT:
            ruleset.field_rules.clear()
        ruleset.field_rules[key] = rule
        return rule

    @staticmethod
    def _find_field_rule(key: str, ruleset: RuleSet) -> Rule | None:
        probe = f'"{key}": "~"'
        value_span = (len(probe) - 2, len(probe) - 1)
        for rule in ruleset.active_rules():
            for match in rule._compiled.finditer(probe):
                if match.span(rule.capture_group or 0) == value_span:
                    return rule
        return None

    def _redact_value(self, text: str, secret: Rule | None) -> str:
        if secret is None:
            return self._redact_text(text).text
        settings = self.ruleset.settings
        original = text
        for _ in range(_MAX_PASSES):
            # Everything except our own markers goes, then the normal rules run.
            parts, position = [], 0
            for start, end in _outside(0, len(text), _protected_spans(text)):
                parts += (text[position:start], self._replace(text[start:end], secret, settings))
                position = end
            redacted = self._redact_text("".join(parts) + text[position:]).text
            if redacted == text:
                if text != original:
                    _record_hits({secret.name: 1})  # the secret field's value itself
                return text
            text = redacted
        return ERROR_MARKER


def _mask(value: str, settings: dict[str, Any]) -> str:
    """Mask value, keeping its length and the configured prefix and suffix."""
    prefix, suffix = settings["mask_keep_prefix"], settings["mask_keep_suffix"]
    if len(value) < 4 * (prefix + suffix):
        prefix = suffix = 0  # too short to show any of it
    hidden = len(value) - prefix - suffix
    return value[:prefix] + settings["mask_char"] * hidden + value[len(value) - suffix:]
