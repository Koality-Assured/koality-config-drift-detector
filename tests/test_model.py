"""Tests for canonical config model, RFC 6901 encoding, and input safety guards."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from config_drift_detector.model import (
    MAX_JSON_DEPTH,
    InputError,
    escape_pointer_token,
    join_pointer,
    load_config_file,
    reject_credential_keys,
    strict_json_loads,
)


def test_escape_pointer_token_rfc6901() -> None:
    assert escape_pointer_token("plain") == "plain"
    assert escape_pointer_token("a/b") == "a~1b"
    assert escape_pointer_token("m~n") == "m~0n"
    assert escape_pointer_token("~1") == "~01"
    assert escape_pointer_token("~/") == "~0~1"
    assert escape_pointer_token("") == ""


def test_join_pointer() -> None:
    assert join_pointer("", "a/b") == "/a~1b"
    assert join_pointer("/a~1b", "m~n") == "/a~1b/m~0n"
    assert join_pointer("/items", 0) == "/items/0"
    assert join_pointer("", "") == "/"


@pytest.mark.parametrize(
    "payload",
    [
        '{"value": NaN}',
        '{"value": Infinity}',
        '{"value": -Infinity}',
        '{"value": 1e309}',
        '{"value": 1e999}',
        '{"value": -1e999}',
        '{"value": 9e9999999}',
    ],
)
def test_strict_json_rejects_non_rfc8259_and_overflowing_numbers(payload: str) -> None:
    with pytest.raises(
        InputError, match="Non-(standard JSON constant|finite JSON number)"
    ):
        strict_json_loads(payload)


@pytest.mark.parametrize(
    "payload",
    [
        '{"bad": "\\uD800"}',
        '{"bad": "\\uDC00"}',
        '{"list": ["ok", "\\uD83D"]}',
        '{"\\uD800": "value"}',
    ],
)
def test_strict_json_rejects_unpaired_utf16_surrogates(payload: str) -> None:
    with pytest.raises(InputError, match="Unpaired UTF-16 surrogate"):
        strict_json_loads(payload)


def test_strict_json_allows_valid_surrogate_pair_emoji() -> None:
    parsed = strict_json_loads('{"emoji": "\\uD83D\\uDE00"}')
    assert parsed == {"emoji": "\U0001f600"}


def test_strict_json_rejects_duplicate_keys() -> None:
    with pytest.raises(InputError, match="Duplicate JSON object key"):
        strict_json_loads('{"a": 1, "a": 2}')

    with pytest.raises(InputError, match="Duplicate JSON object key"):
        strict_json_loads('{"nested": {"k": 1, "k": 2}}')


def test_strict_json_depth_limit() -> None:
    # Build object nested exactly MAX_JSON_DEPTH levels deep (allowed).
    # Each {"a": ...} contributes 1 level.
    ok_payload = '{"a":' * MAX_JSON_DEPTH + "1" + "}" * MAX_JSON_DEPTH
    parsed = strict_json_loads(ok_payload)
    assert isinstance(parsed, dict)

    # One level deeper must fail before json.loads recursion.
    too_deep = '{"a":' * (MAX_JSON_DEPTH + 1) + "1" + "}" * (MAX_JSON_DEPTH + 1)
    with pytest.raises(InputError, match="maximum allowed depth"):
        strict_json_loads(too_deep)


def test_depth_prescan_ignores_brackets_inside_strings() -> None:
    tricky = json.dumps({"note": "{" * (MAX_JSON_DEPTH + 50) + 'escaped " quote [ ['})
    parsed = strict_json_loads(tricky)
    assert "{" in parsed["note"]


def test_strict_json_handles_recursion_error() -> None:
    with patch("config_drift_detector.model.json.loads", side_effect=RecursionError):
        with pytest.raises(InputError, match="maximum allowed JSON depth"):
            strict_json_loads("{}")


@pytest.mark.parametrize("payload", ["[]", '"text"', "42", "true", "null"])
def test_strict_json_requires_object_root(payload: str) -> None:
    with pytest.raises(InputError, match="root must be a JSON object"):
        strict_json_loads(payload)


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "Password",
        "PASSPHRASE",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "API_KEY",
        "credential",
    ],
)
def test_reject_credential_keys_never_echoes_raw_value(key: str) -> None:
    sentinel = "SYNTHETIC-DO-NOT-ECHO-12345"
    doc = {"nested": [{"ok": True}, {key: sentinel}]}
    with pytest.raises(InputError) as exc_info:
        strict_json_loads(json.dumps(doc))
    message = str(exc_info.value)
    assert sentinel not in message
    assert f"/nested/1/{key}" in message


def test_reject_credential_keys_non_string_key() -> None:
    with pytest.raises(InputError, match="Non-string object key"):
        reject_credential_keys({1: "value"})


def test_load_config_file_rejects_invalid_utf8(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"\xff\xfe\x00\x01")
    with pytest.raises(InputError, match="not valid UTF-8"):
        load_config_file(str(bad), source_label="snapshot")


def test_load_config_file_rejects_null_byte_path() -> None:
    with pytest.raises(InputError, match="Invalid snapshot path"):
        load_config_file("snap\x00.json", source_label="snapshot")


def test_read_utf8_source_rejects_directory_and_toctou_swap(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from config_drift_detector.model import read_utf8_source

    with pytest.raises(InputError, match="regular file"):
        read_utf8_source(tmp_path, source_label="snapshot")

    sample = tmp_path / "sample.json"
    sample.write_text("{}", encoding="utf-8")
    real_stat = sample.stat()
    swapped_stat = SimpleNamespace(
        st_mode=real_stat.st_mode,
        st_dev=real_stat.st_dev,
        st_ino=real_stat.st_ino + 1,
        st_file_attributes=0,
    )
    with patch("config_drift_detector.model.os.fstat", return_value=swapped_stat):
        with pytest.raises(InputError, match="changed while opening"):
            read_utf8_source(sample, source_label="snapshot")
