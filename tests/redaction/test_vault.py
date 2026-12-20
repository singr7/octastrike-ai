"""Tests for redaction.vault."""

import copy
import json
import pickle
import re
import stat

import pytest

from redaction import vault as vault_module
from redaction.vault import ENV_HMAC_SECRET, TokenVault, read_export

EMAIL = "alice@example.com"


@pytest.fixture(autouse=True)
def no_env(monkeypatch):
    monkeypatch.delenv(ENV_HMAC_SECRET, raising=False)


@pytest.fixture
def vault():
    return TokenVault()


def test_token_format_and_stability(vault):
    token = vault.tokenize(EMAIL, "email")
    assert re.fullmatch(r"\[REDACTED:EMAIL:[0-9a-f]{8}\]", token)
    assert vault.tokenize(EMAIL, "email") == token


def test_different_inputs_get_different_tokens(vault):
    values = [f"user{i}@example.com" for i in range(1000)]
    assert len({vault.tokenize(v, "email") for v in values}) == len(values)


def test_token_never_contains_raw_value(vault):
    for value in (EMAIL, "123-45-6789", "pässwörd", "\ud800"):
        token = vault.tokenize(value, "pii")
        assert token != value and value not in token


def test_odd_rule_name_keeps_token_well_formed(vault):
    assert re.fullmatch(r"\[REDACTED:A_B__C:[0-9a-f]{8}\]", vault.tokenize("x", "a]b: c"))


def test_detokenize(vault):
    assert vault.detokenize(vault.tokenize(EMAIL, "email")) == EMAIL
    assert vault.detokenize("[REDACTED:EMAIL:00000000]") is None


def test_short_id_collision_keeps_values_apart(vault, monkeypatch):
    monkeypatch.setattr(vault_module, "_SHORT_ID_LENGTH", 0)  # forces every id to collide
    tokens = {v: vault.tokenize(v, "email") for v in ("a", "b", "c")}
    assert len(set(tokens.values())) == 3
    for value, token in tokens.items():
        assert vault.detokenize(token) == value
        assert vault.tokenize(value, "email") == token


def test_clear(vault):
    token = vault.tokenize(EMAIL, "email")
    vault.clear()
    assert vault.detokenize(token) is None


def test_secret_is_random_unless_configured(monkeypatch):
    assert TokenVault().tokenize(EMAIL, "email") != TokenVault().tokenize(EMAIL, "email")
    monkeypatch.setenv(ENV_HMAC_SECRET, "fixed")
    assert TokenVault().tokenize(EMAIL, "email") == TokenVault().tokenize(EMAIL, "email")


def test_vault_cannot_be_serialized_or_printed(vault):
    vault.tokenize(EMAIL, "email")
    for attempt in (pickle.dumps, copy.deepcopy, json.dumps):
        with pytest.raises(TypeError):
            attempt(vault)
    assert EMAIL not in repr(vault)


def test_export_is_encrypted_and_needs_passphrase(vault, tmp_path):
    path = tmp_path / "vault.enc"
    token = vault.tokenize(EMAIL, "email")
    vault.export(str(path), "correct horse")

    content = path.read_text()
    assert EMAIL not in content and token not in content
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert read_export(str(path), "correct horse") == {token: EMAIL}
    for wrong in ("wrong", ""):
        with pytest.raises(ValueError):
            read_export(str(path), wrong)


def test_export_requires_passphrase_and_never_overwrites(vault, tmp_path):
    path = tmp_path / "vault.enc"
    with pytest.raises(ValueError):
        vault.export(str(path), "")
    assert not path.exists()
    path.write_text("existing")
    with pytest.raises(FileExistsError):
        vault.export(str(path), "pw")
    assert path.read_text() == "existing"
