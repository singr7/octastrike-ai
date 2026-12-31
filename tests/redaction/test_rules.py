"""Tests for redaction.ruleset."""

import json
import re
import sys

import pytest

from redaction import ruleset
from redaction.ruleset import BUILTIN_SOURCE, DEFAULT_RULES_PATH, ENV_RULES_PATH, RuleSet

CREDENTIAL_RULES = {
    "aws_access_key",
    "github_token",
    "aws_secret_key",
    "generic_api_key",
    "bearer_token",
    "private_key_block",
    "password_flag",
    "secret_field",
    "password_assignment",
    "url_password",
    "secret_pair",
    "jwt",
    "user_flag",
    "joined_password_flag",
    "smb_user_flag",
}


@pytest.fixture(autouse=True)
def no_env(monkeypatch):
    monkeypatch.delenv(ENV_RULES_PATH, raising=False)


def names(rs):
    return {r.name for r in rs.active_rules()}


def config(*rules, **group):
    return {"version": 1, "groups": {"custom": {"rules": list(rules), **group}}}


def write(tmp_path, data, name="rules.json"):
    path = tmp_path / name
    path.write_text(data if isinstance(data, str) else json.dumps(data))
    return str(path)


# --- loading -----------------------------------------------------------------


def test_default_yaml_loads():
    rs = RuleSet.load()
    assert rs.validate() == []
    assert rs.source == str(DEFAULT_RULES_PATH)
    assert names(rs) == CREDENTIAL_RULES | {"email", "us_ssn", "credit_card", "home_dir_user"}
    assert rs.settings == ruleset.DEFAULT_SETTINGS
    assert all(r._compiled.flags & re.MULTILINE for r in rs.rules)


def test_env_var_override(tmp_path, monkeypatch):
    path = write(tmp_path, config({"name": "client", "pattern": "Acme"}))
    monkeypatch.setenv(ENV_RULES_PATH, path)
    rs = RuleSet.load()
    assert rs.source == path
    assert names(rs) == {"client"}


def test_yaml_failure_falls_back_to_json(tmp_path):
    # Tab indentation is valid JSON but not valid YAML.
    data = json.dumps(config({"name": "client", "pattern": "Acme"}), indent="\t")
    assert names(RuleSet.load(write(tmp_path, data))) == {"client"}


def test_json_works_without_pyyaml(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)
    path = write(tmp_path, config({"name": "client", "pattern": "Acme"}))
    assert names(RuleSet.load(path)) == {"client"}


# --- fail closed -------------------------------------------------------------


def test_missing_default_file_uses_builtin_credentials(tmp_path, monkeypatch):
    monkeypatch.setattr(ruleset, "DEFAULT_RULES_PATH", tmp_path / "missing.yaml")
    rs = RuleSet.load()
    assert rs.source == BUILTIN_SOURCE
    assert names(rs) == CREDENTIAL_RULES
    assert rs.validate()


@pytest.mark.parametrize(
    "content",
    [
        "",
        "groups: [unclosed",
        "just text",
        "version: 1\ngroups: {}",
        "version: 2\ngroups: {custom: {rules: []}}",
        "version: 1\ngroups: {custom: {rules: [{name: x}]}}",
        "version: 1\ngroups: {custom: {enabled: 'no', rules: []}}",
        "version: 1\ngroups: {1: {rules: []}}",
        "version: 1\nsettings: {mask_char: '\"'}\ngroups: {custom: {rules: []}}",
        "version: 1\ngroups: {custom: {rules: [{name: x, pattern: '('}]}}",
    ],
)
def test_broken_file_still_redacts_credentials(tmp_path, content):
    rs = RuleSet.load(write(tmp_path, content, "rules.yaml"))
    assert CREDENTIAL_RULES <= names(rs)
    assert rs.validate()


def test_builtin_matches_yaml_credentials(tmp_path, monkeypatch):
    from_yaml = [r for r in RuleSet.load().rules if r.group == "credentials"]
    monkeypatch.setattr(ruleset, "DEFAULT_RULES_PATH", tmp_path / "missing.yaml")
    assert RuleSet.load().rules == from_yaml


def test_secret_names_agree():
    """secret_pair repeats the list of names in secret_field."""
    patterns = {r.name: "".join(r.pattern.split()) for r in RuleSet.load().rules}
    start, end = "(?:password|passwd", "?key)"
    lists = [p[p.index(start):p.index(end, p.index(start))]
             for p in (patterns["secret_field"], patterns["secret_pair"])]
    assert lists[0] == lists[1]


def test_bad_regex_skipped_not_crashed(tmp_path):
    path = write(
        tmp_path,
        config({"name": "bad", "pattern": "(?P=AcmeSecret)"}, {"name": "good", "pattern": "ok"}),
    )
    rs = RuleSet.load(path)
    assert names(rs) == {"good"}
    (error,) = rs.validate()
    assert "bad" in error and "AcmeSecret" not in error


@pytest.mark.parametrize(
    "content",
    ["a: 'AcmeSecret\n", "AcmeSecret: 1", "version: AcmeSecret\ngroups: {AcmeSecret!: {}}"],
)
def test_errors_never_quote_file_contents(tmp_path, content):
    errors = RuleSet.load(write(tmp_path, content, "rules.yaml")).validate()
    assert errors and "AcmeSecret" not in " ".join(errors)


def test_missing_capture_group_redacts_whole_match(tmp_path):
    path = write(tmp_path, config({"name": "r", "pattern": "a(b)", "capture_group": 2}))
    rs = RuleSet.load(path)
    assert rs.active_rules()[0].capture_group is None
    assert rs.validate()


# --- groups, actions, fingerprint --------------------------------------------


def test_group_enable_disable(tmp_path):
    rule = {"name": "client", "pattern": "Acme"}
    on = RuleSet.load(write(tmp_path, config(rule, enabled=True), "on.json"))
    off = RuleSet.load(write(tmp_path, config(rule, enabled=False), "off.json"))
    assert names(on) == {"client"}
    assert names(off) == set()
    assert off.validate() == []


def test_action_precedence(tmp_path):
    data = {
        "version": 1,
        "settings": {"default_action": "remove"},
        "groups": {
            "a": {"rules": [{"name": "inherits_default", "pattern": "x"}]},
            "b": {
                "action": "tokenize",
                "rules": [
                    {"name": "inherits_group", "pattern": "x"},
                    {"name": "own", "pattern": "x", "action": "mask"},
                ],
            },
        },
    }
    rs = RuleSet.load(write(tmp_path, data))
    assert {r.name: r.action for r in rs.rules} == {
        "inherits_default": "remove",
        "inherits_group": "tokenize",
        "own": "mask",
    }


def test_fingerprint(tmp_path):
    def fp(data):
        return RuleSet.load(write(tmp_path, data)).fingerprint()

    rule = {"name": "client", "pattern": "Acme"}
    base = fp(config(rule))
    assert base == fp(config(rule))
    assert base != fp(config({**rule, "pattern": "Acme2"}))
    assert base != fp(config(rule, action="remove"))
    assert base != fp(config(rule, enabled=False))
    assert base != fp({**config(rule), "settings": {"mask_keep_prefix": 0}})


# --- password_flag: port lists are kept, passwords are not --------------------


def captured(text):
    (rule,) = [r for r in RuleSet.load().rules if r.name == "password_flag"]
    matches = rule._compiled.finditer(text)
    return [m[rule.capture_group] for m in matches if m[rule.capture_group] is not None]


@pytest.mark.parametrize(
    "text",
    [
        "nmap -p 80,443 10.0.0.1",
        "nmap -sV -p 1-65535 host",
        "nmap -p- host",
        "nmap -p - host",
        "nmap -p T:80,U:53 host",
        "sudo nmap -p 22",
        "/usr/bin/nmap -p 22 host",
        "Command: masscan 10.0.0.0/8 -p 0-65535 --rate 1000",
        '{"command": "rustscan -a host -p 80"}',
        "naabu -host x -p 80; nmap -p 443 y",
    ],
)
def test_port_lists_kept(text):
    assert captured(text) == []


@pytest.mark.parametrize(
    "text, expected",
    [
        ("hydra -l admin -p Passw0rd ssh://h", ["Passw0rd"]),
        ("hydra -l admin -p 123456 ssh://h", ["123456"]),
        ("hydra -l admin -p 1234 ssh://h", ["1234"]),
        ("hydra -l nmap -p 1234 ssh://h", ["1234"]),
        ("tool --password=hunter2", ["hunter2"]),
        ("nmap -p 80 h; hydra -p 1234 h", ["1234"]),
        ("nmap -p 80 h | tool -p 1234", ["1234"]),
        ("nmap -p 80 h\nhydra -p 1234 h", ["1234"]),
        ("nmap -p 80 --password=hunter2 h", ["hunter2"]),
        ("nmap -p Passw0rd h", ["Passw0rd"]),
        ('tool --password="my secret" h', ['my secret']),
        (r'tool -p "a \" b" h', [r'a \" b']),
        ("tool -p 'my secret' h", ["my secret"]),
        (r'{"command": "tool -p \"my secret\" h"}', ["my secret"]),
        ('tool -p "unclosed h', ['unclosed h']),
        ('tool -p "" host', []),
    ],
)
def test_passwords_captured(text, expected):
    assert captured(text) == expected


def test_password_before_ports_is_captured():
    assert "hunter2" in captured("nmap --password=hunter2 -p 80 h")


@pytest.mark.parametrize("text,user", [
    ("leaked dev path /Users/alice/Projects/app (info)", "alice"),
    ('{"cwd":"/home/bob.smith/src"}', "bob.smith"),
    ("at C:\\Users\\carol\\app\\x.js", "carol"),
    ('"C:\\\\Users\\\\dave\\\\app"', "dave"),
])
def test_home_dir_username_redacted(text, user):
    from redaction import redact
    out = redact(text)
    assert user not in out and "****" in out


@pytest.mark.parametrize("text", [
    "/Users/Shared/x", "/home/<user>/x", "/var/www/home/x", "api/Users/list", "/usr/bin/nmap",
])
def test_home_dir_rule_leaves_non_user_paths(text):
    from redaction import redact
    assert redact(text) == text
