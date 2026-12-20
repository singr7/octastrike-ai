"""Tests for redaction.redactor."""

import json
import os
import random
import re
from datetime import datetime
from pathlib import Path

import pytest

from redaction.redactor import ERROR_MARKER, PyRegexBackend, RedactionResult, Redactor
from redaction.ruleset import DEFAULT_RULES_PATH, ENV_RULES_PATH, RuleSet
from redaction.vault import TokenVault

CORPUS = Path(__file__).with_name("secrets_corpus.txt").read_text()
PLANTED = [
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "FAKEfakeFAKEfake0123456789",
    "eyJzdWIiOiJmYWtlIn0",
    "eyJzdWIiOiJmYWtlMiJ9",
    "alice.fake@example.com",
    "bob.fake@example.org",
    "123-45-6789",
    "1111 1111",
    "Passw0rdFake",
    "hunter2fake",
    "fake secret",
    "RkFLRUZB",
    "Tk9UQVJF",
    "jsonfake",
    "plainfake",
    "eyJzdWIiOiJmYWtlMyJ9",
    "ASIAIOSFODNN7EXAMPLE",
    "pairfake",
    "flagfake",
]


@pytest.fixture(autouse=True)
def no_env(monkeypatch):
    monkeypatch.delenv(ENV_RULES_PATH, raising=False)


def make(tmp_path, settings=None, action=None, network=False, custom=()):
    """Redactor over the default rules with some changes."""
    import yaml

    data = yaml.safe_load(DEFAULT_RULES_PATH.read_text())
    data["settings"].update(settings or {})
    data["groups"]["network"]["enabled"] = network
    data["groups"]["custom"]["rules"] = list(custom)
    if action:
        for group in data["groups"].values():
            group["action"] = action
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(data))
    ruleset = RuleSet.load(str(path))
    assert ruleset.validate() == []
    return Redactor(ruleset, TokenVault())


@pytest.fixture
def redactor():
    return Redactor(RuleSet.load(), TokenVault())


VARIANTS = {
    "default": {},
    "tokenize": {"settings": {"tokenize_enabled": True}, "action": "tokenize"},
    "mixed": {"settings": {"tokenize_enabled": True}, "network": True},
    "remove": {"action": "remove", "network": True},
    "mask_dash": {"settings": {"mask_char": "-", "mask_keep_suffix": 3}, "network": True},
    "mask_dot": {"settings": {"mask_char": ".", "mask_keep_prefix": 0}, "network": True},
    "mask_hash": {"settings": {"mask_char": "#"}, "network": True},
    "greedy_custom": {
        "settings": {"tokenize_enabled": True},
        "custom": [
            {"name": "word", "pattern": "REDACTED|ERROR|EMAIL|[a-f0-9]{4}", "action": "tokenize"}
        ],
    },
}


# --- rules -------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule, positive, negative",
    [
        ("aws_access_key", "AKIAIOSFODNN7EXAMPLE", "AKIAshort"),
        ("aws_secret_key", "aws_secret_access_key=" + "a/B+" * 10, "aws_secret_access_key=short"),
        ("generic_api_key", "api-key: abcdef0123456789", "token: short"),
        ("bearer_token", "Bearer abcdefghij0123456789", "bearer of bad news"),
        (
            "private_key_block",
            "-----BEGIN EC PRIVATE KEY-----\nabc\n-----END EC PRIVATE KEY-----",
            "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
        ),
        ("password_flag", "hydra -p Passw0rd", "nmap -p 80,443 host"),
        ("secret_field", '{"api_key": "abc12345"}', '{"token_count": "5", "key": "v"}'),
        ("password_assignment", "password: hunter22", "password: "),
        ("url_password", "redis://:hunter22@db", "http://host:8080/a@b"),
        ("user_flag", "curl -u admin:12345 h", "tool -u host:8080"),
        ("joined_password_flag", "mysql -phunter22", "mysql -h db"),
        ("smb_user_flag", "smbclient -U bob%hunter22 //h/s", "smbclient -U bob //h/s"),
        ("email", "a.b+c@example.co.uk", "user@localhost"),
        ("us_ssn", "123-45-6789", "1234-56-789"),
        ("credit_card", "4111-1111-1111-1111", "at 1734700000123 ports 21  22  23  25  53  80"),
        ("secret_pair", "name: db_token\nvalue: abc12345", "name: region\nvalue: abc12345"),
        ("jwt", "eyJhbGciOiJI.eyJzdWIiOiJm.c2lnbmF0", "eyJhbGciOiJI.example.com"),
        ("private_ipv4", "192.168.1.20", "8.8.8.8"),
        ("internal_hostname", "db01.corp", "example.com"),
    ],
)
def test_default_rules(tmp_path, rule, positive, negative):
    redactor = make(tmp_path, network=True)
    result = redactor.redact_text(f"x\n{positive}\ny")
    assert result.hits.get(rule) == 1
    assert positive not in result.text
    # Embedded in JSON, once and twice, line breaks and tabs become \\n and \\t.
    for text in (f"x\n{positive}\ny", f"x\t{positive}\ty"):
        escaped = json.dumps(text)
        for sample in (escaped, json.dumps(escaped)):
            assert redactor.redact_text(sample).hits.get(rule), sample
    unchanged = f"x\n{negative}\ny"
    assert redactor.redact_text(unchanged) == RedactionResult(unchanged, {})


def test_corpus_is_clean(redactor):
    result = redactor.redact_text(CORPUS)
    assert [s for s in PLANTED if s in result.text] == []
    assert all(s in CORPUS for s in PLANTED)
    assert "nmap -sV -p 80,443 10.0.0.5" in result.text
    assert all(isinstance(n, int) for n in result.hits.values())


# --- actions -----------------------------------------------------------------


def test_capture_group_keeps_flag(redactor):
    text = redactor.redact_text("hydra -l admin -p Passw0rd ssh://h").text
    assert text == "hydra -l admin -p Pa****** ssh://h"
    assert redactor.redact_text('t --password="my secret" h').text == 't --password="my*******" h'


def test_short_values_show_nothing(redactor):
    assert redactor.redact_text("hydra -p abc h").text == "hydra -p *** h"


def test_mask_settings(tmp_path):
    redactor = make(tmp_path, {"mask_char": "#", "mask_keep_prefix": 1, "mask_keep_suffix": 1})
    assert redactor.redact_text("x -p Passw0rd").text == "x -p P######d"


def test_remove(tmp_path):
    text = make(tmp_path, action="remove").redact_text("hydra -p Passw0rd host").text
    assert text == "hydra -p [REDACTED:PASSWORD_FLAG] host"


def test_tokenize_only_when_enabled(tmp_path, redactor):
    assert redactor.redact_text("a@example.com").text == "a@" + "*" * 11
    enabled = make(tmp_path, {"tokenize_enabled": True})
    text = enabled.redact_text("a@example.com").text
    assert re.fullmatch(r"\[REDACTED:EMAIL:[0-9a-f]{8}\]", text)
    assert enabled.vault.detokenize(text) == "a@example.com"


def test_overlap_uses_least_reversible_action(tmp_path):
    redactor = make(tmp_path, {"tokenize_enabled": True})
    text = redactor.redact_text("hydra -p alice@example.com h").text
    assert text == "hydra -p al" + "*" * 15 + " h"


# --- objects -----------------------------------------------------------------


def test_redact_obj_recurses_without_mutating(redactor):
    key = "AKIAIOSFODNN7EXAMPLE"
    original = {
        "stdout": key,
        "nested": [{"deep": (key, 1, None, True, 1.5)}, {key}],
        "raw": key.encode(),
        key: "in key",
        "when": datetime(2026, 1, 2),
        "success": True,
    }
    out = redactor.redact_obj(original)
    assert key not in repr(out)
    assert original["stdout"] == key
    assert out["success"] is True and out["when"] == original["when"]
    assert out["nested"][0]["deep"][1:] == (1, None, True, 1.5)


def test_keys_optional_and_collisions_kept(redactor):
    data = {"a1@example.com": 1, "a1@example.org": 2}
    assert redactor.redact_obj(data, _keys_too=False) == data
    out = redactor.redact_obj(data)
    assert sorted(out.values()) == [1, 2]
    assert redactor.redact_obj(out) == out


def test_command_echo_setting(tmp_path, redactor):
    data = {"command": "hydra -p Passw0rd", "stdout": "hydra -p Passw0rd"}
    assert "Passw0rd" not in str(redactor.redact_obj(data))
    out = make(tmp_path, {"redact_command_echo": False}).redact_obj(data)
    assert out == {"command": "hydra -p Passw0rd", "stdout": "hydra -p Pa******"}


# --- secret fields -----------------------------------------------------------


@pytest.mark.parametrize(
    "text, expected",
    [
        ('{"password": "hunter22", "a": "b"}', '{"password": "hu******", "a": "b"}'),
        ('{"db_pass":"x1","bypass":"sqli"}', '{"db_pass":"**","bypass":"sqli"}'),
        ("{'X-Api-Key': 'hunter22'}", "{'X-Api-Key': 'hu******'}"),
        ("{'password': \"it's me!!\"}", "{'password': \"it*******\"}"),
        ("{'token': b'hunter22'}", "{'token': b'hu******'}"),
        (r'{"password": "hunt\"er22", "a": 1}', '{"password": "hu********", "a": 1}'),
        (r'"{\"password\": \"hunter22\", \"a\": 1}"', r'"{\"password\": \"hu******\", \"a\": 1}"'),
        (r'"{\"password\": \"hunt\\\"er2\"}"', r'"{\"password\": \"hu*********\"}"'),
        ('{"pin_token": 123456, "a": 1}', '{"pin_token": ******, "a": 1}'),
        ('{"passwords": ["one", "two"], "a": 1}', '{"passwords": ["o**********], "a": 1}'),
        ('{"tokens": ["a]b", "cde"]}', '{"tokens": ["a**********]}'),
        ('{"password": null, "token": ""}', '{"password": null, "token": ""}'),
        ('{"password": "cut off here', '{"password": "cu**********'),
    ],
)
def test_secret_fields_in_text(redactor, text, expected):
    assert redactor.redact_text(text).text == expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("login: admin   password: hunter22", "login: admin   password: hu******"),
        ("DB_PASSWORD=hunter22 X=1", "DB_PASSWORD=hu****** X=1"),
        ("Uid=sa;Pwd=hunter22", "Uid=sa;Pwd=hu******"),
        ("db_pass => 'hunter22'", "db_pass => 'hu******'"),
        ('password = "my secret" x', 'password = "my*******" x'),
        ('{"body": "password=hunter22", "a": 1}', '{"body": "password=hu******", "a": 1}'),
        ("password=hunt\"er22", "password=hu*******"),
        ("postgres://admin:hunter22@db/x", "postgres://admin:hu******@db/x"),
        ("PWD=/home/kali OLDPWD=/tmp", "PWD=/home/kali OLDPWD=/tmp"),
        ("waf bypass: sqli", "waf bypass: sqli"),
        ("Enter password:\nnext line", "Enter password:\nnext line"),
        ("https://example.com:8443/x", "https://example.com:8443/x"),
    ],
)
def test_plain_text_passwords(redactor, text, expected):
    assert redactor.redact_text(text).text == expected


@pytest.mark.parametrize(
    "text, expected",
    [
        ("curl -s -u admin:hunter22 http://h", "curl -s -u admin:hu****** http://h"),
        ("curl -uadmin:12345 http://h", "curl -uadmin:***** http://h"),
        ('curl --user "admin:my secret" http://h', 'curl --user "admin:my*******" http://h'),
        ('{"command": "curl -u a:hunter22"}', '{"command": "curl -u a:hu******"}'),
        (r'"curl -u \"a:hunter22\" http://h"', r'"curl -u \"a:hu******\" http://h"'),
        ("wget --user admin:hunter22 h", "wget --user admin:hu****** h"),
        ("mysql -u root -phunter22 db", "mysql -u root -phu****** db"),
        ("mysqldump -p'my secret' db", "mysqldump -p'my*******' db"),
        ("sshpass -phunter22 ssh h", "sshpass -phu****** ssh h"),
        ("smbclient -U 'corp/bob%hunter22' //h/s", "smbclient -U 'corp/bob%hu******' //h/s"),
        # Not passwords
        ("gobuster dir -u http://10.0.0.5:8080/", "gobuster dir -u http://10.0.0.5:8080/"),
        ("sqlmap -u host:8080/x?id=%20", "sqlmap -u host:8080/x?id=%20"),
        ("curl -u admin http://h:8080/", "curl -u admin http://h:8080/"),
        ("docker run -u 1000:1000 img", "docker run -u 1000:1000 img"),
        ("mysql -P3306 --protocol=tcp", "mysql -P3306 --protocol=tcp"),
        ("nmap -p80,443 -Pn mysql.example.com", "nmap -p80,443 -Pn mysql.example.com"),
    ],
)
def test_login_flags(redactor, text, expected):
    assert redactor.redact_text(text).text == expected


def test_secret_fields_in_objects(redactor):
    data = {
        "password": "hunter22",
        "api_key": "abcdefghijklmnop1234",
        "pin_token": 123456,
        "secret": None,
        "credentials": [{"user": "administrator", "ok": True}],
        "token_count": 5,
        "stdout": "fine",
    }
    out = redactor.redact_obj(data)
    assert out == {
        "password": "hu******",
        "api_key": "ab" + "*" * 18,
        "pin_token": "******",
        "secret": None,
        "credentials": [{"user": "ad***********", "ok": True}],
        "token_count": 5,
        "stdout": "fine",
    }
    assert redactor.redact_obj(out) == out


@pytest.mark.parametrize(
    "text, expected",
    [
        ('{"name": "csrf_token", "value": "hunter22"}', '{"name": "csrf_token", "value": "hu******"}'),
        ('{"Key":"Password","Value":"hunter22"}', '{"Key":"Password","Value":"hu******"}'),
        (r'{\"name\":\"token\",\"value\":\"hunter22\"}', r'{\"name\":\"token\",\"value\":\"hu******\"}'),
        ('<input name="pin_token" id="a" value="hunter22">', '<input name="pin_token" id="a" value="hu******">'),
        ('<input name="q" value="shoes"><input name="token">', '<input name="q" value="shoes"><input name="token">'),
        ("- name: TOKEN\n  valueFrom: x\n- name: A\n  value: b", "- name: TOKEN\n  valueFrom: x\n- name: A\n  value: b"),
        ('{"name": "token", "value": null}', '{"name": "token", "value": null}'),
    ],
)
def test_name_value_pairs_in_text(redactor, text, expected):
    assert redactor.redact_text(text).text == expected


def test_name_value_pairs_in_objects(redactor):
    data = [
        {"value": "hunter22", "name": "csrf_token"},
        {"Key": "Password", "Value": "hunter22"},
        {"name": "region", "value": "us-east-1"},
    ]
    out = redactor.redact_obj(data)
    assert [list(d.values()) for d in out] == [
        ["hu******", "csrf_token"], ["Password", "hu******"], ["region", "us-east-1"]]
    assert redactor.redact_obj(out) == out


@pytest.mark.parametrize("kind", ["RSA ", "", "ENCRYPTED ", "DSA "])
def test_private_key_kinds_and_cut_off_keys(redactor, kind):
    whole = f"-----BEGIN {kind}PRIVATE KEY-----\nRkFLRUZB\n-----END {kind}PRIVATE KEY-----"
    for text in (whole, whole[:-40], json.dumps({"out": whole[:-40], "b": "kept."})):
        assert "RkFLRUZB" not in redactor.redact_text(text).text
    assert '"b": "kept."' in redactor.redact_text(json.dumps({"out": whole[:-40], "b": "kept."})).text


def test_redacted_text_is_not_searched_again(redactor):
    class Counting(PyRegexBackend):
        calls = 0

        def apply(self, *args):
            self.calls += 1
            return super().apply(*args)

    redactor.backend = Counting()
    once = redactor.redact_text(CORPUS).text
    assert redactor.redact_text(once) == RedactionResult(once, {})
    assert redactor.backend.calls == 1
    redactor.redact_text(CORPUS)  # the raw text is never remembered as clean
    assert redactor.backend.calls == 2


def test_custom_field_rule_applies_to_objects(tmp_path):
    rule = {"name": "ticket", "pattern": '"ticket": "([^"]+)"', "capture_group": 1}
    out = make(tmp_path, custom=[rule]).redact_obj({"ticket": "ACME-12345"})
    assert out == {"ticket": "AC********"}


@pytest.mark.parametrize("variant", VARIANTS)
def test_secret_fields_idempotent(tmp_path, variant):
    redactor = make(tmp_path, **VARIANTS[variant])
    lines = CORPUS.splitlines()
    data = {"password": lines, "token": {"x": CORPUS}, "secret": [1234567, "deadbeef00", b"abcd"]}
    once = redactor.redact_obj(data)
    assert ERROR_MARKER not in str(once)
    assert redactor.redact_obj(once) == once


def test_long_odd_input_is_fast(redactor):
    import time

    start = time.perf_counter()
    for unit in ("\\", '"', '\\"', "a", '"password":"', "-p ", "nmap -p ", "password=", "://a:", "name=token ", "-----BEGIN PRIVATE KEY-----", "curl -u ", "mysql -p", " -U a%"):
        redactor.redact_text('"password": "' + unit * 20000)
    assert time.perf_counter() - start < 10


# --- fail closed -------------------------------------------------------------


class BrokenBackend:
    def apply(self, text, rules, replace):
        raise RuntimeError(text)


def test_backend_failure_withholds_text():
    redactor = Redactor(RuleSet.load(), TokenVault(), BrokenBackend())
    assert redactor.redact_text("secret").text == ERROR_MARKER
    assert redactor.redact_obj({"a": ["secret"]}) == {ERROR_MARKER: [ERROR_MARKER]}


def test_self_reference_is_withheld(redactor):
    loop = {"stdout": "secret"}
    loop["self"] = loop
    assert redactor.redact_obj(loop) == {"error": ERROR_MARKER}


# --- idempotency (hard requirement) ------------------------------------------


@pytest.mark.parametrize("variant", VARIANTS)
def test_idempotent_on_corpus(tmp_path, variant):
    redactor = make(tmp_path, **VARIANTS[variant])
    for text in [CORPUS, *CORPUS.splitlines(), json.dumps(CORPUS)]:
        once = redactor.redact_text(text)
        assert once.text != ERROR_MARKER
        assert redactor.redact_text(once.text) == RedactionResult(once.text, {})
    data = {"stdout": CORPUS, "lines": CORPUS.splitlines(), CORPUS: {"command": CORPUS}}
    once = redactor.redact_obj(data)
    assert redactor.redact_obj(once) == once


@pytest.mark.parametrize("variant", VARIANTS)
def test_idempotent_on_random_mixtures(tmp_path, variant):
    redactor = make(tmp_path, **VARIANTS[variant])
    parts = CORPUS.split() + [
        " ", "\n", '"', "'", "\\", "=", "-p ", "--password=", "nmap ", "4111 1111 ", "-", "*",
        "[REDACTED:EMAIL:deadbeef]", "[REDACTED:X]", "[REDACTED:", "]", "10.0.0.1", "db.corp",
        '\\"', '"password": "', "'token': '", '"passwords": ["', '"]', "password: ", "PASS=", "x://u:", "@", "curl -u ", "-u a:", "mysql -p", "-U a%", "name=token ", " value=", '{"name": "', '"value": "', "{", "}", ", ", '\\\\\\"',
    ]
    rng = random.Random(1234)
    for _ in range(1500):
        text = "".join(
            rng.choice(parts) + rng.choice(["", " "]) for _ in range(rng.randint(1, 12))
        )
        for sample in (text, json.dumps(text), json.dumps({"password": text, "a": [text]})):
            once = redactor.redact_text(sample).text
            assert once != ERROR_MARKER, sample
            assert redactor.redact_text(once).text == once, sample


def test_tokens_from_another_process_survive(tmp_path):
    first = make(tmp_path, **VARIANTS["tokenize"]).redact_text(CORPUS).text
    second = make(tmp_path, **VARIANTS["tokenize"])
    assert second.redact_text(first).text == first


def test_secret_next_to_token_is_still_redacted(redactor):
    text = redactor.redact_text("x -p hunter2[REDACTED:EMAIL:deadbeef]Passw0rd").text
    assert text == "x -p *******[REDACTED:EMAIL:deadbeef]Pa******"


# --- hot reload --------------------------------------------------------------


def rules_for(word):
    rule = {"name": "client", "pattern": word}
    return json.dumps({"version": 1, "groups": {"custom": {"rules": [rule]}}})


def test_hot_reload(tmp_path, caplog):
    path = tmp_path / "r.json"
    path.write_text(rules_for("AcmeCorp"))
    redactor = Redactor(RuleSet.load(str(path)), TokenVault())
    assert "Globex" in redactor.redact_text("Globex Inc").text

    long_text = "Globex Inc " * 200
    assert redactor.redact_text(long_text).text == long_text  # remembered as clean

    path.write_text(rules_for("Globex"))
    os.utime(path, (1, 1))
    assert "Globex" not in redactor.redact_text("Globex Inc").text
    assert "Globex" not in redactor.redact_text(long_text).text

    # A broken or deleted file leaves the last good rules in force, then recovers.
    path.write_text("{broken")
    os.utime(path, (2, 2))
    assert "Globex" not in redactor.redact_text("Globex Inc").text
    assert "NOT reloaded" in caplog.text
    path.unlink()
    assert "Globex" not in redactor.redact_text("Globex Inc").text
    path.write_text(rules_for("Initech"))
    assert "Initech" not in redactor.redact_text("Initech Inc").text


def test_recovers_when_broken_startup_file_is_fixed(tmp_path):
    path = tmp_path / "r.json"
    path.write_text("{broken")
    redactor = Redactor(RuleSet.load(str(path)), TokenVault())
    assert redactor.ruleset.degraded
    path.write_text(rules_for("AcmeCorp"))
    os.utime(path, (1, 1))
    assert "AcmeCorp" not in redactor.redact_text("AcmeCorp").text


def test_default_backend(redactor):
    assert isinstance(redactor.backend, PyRegexBackend)
