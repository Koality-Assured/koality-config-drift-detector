"""Canonical config model, strict RFC 8259 JSON loader, and input safety guards."""

from __future__ import annotations

import errno
import json
import math
import os
import stat
import sys
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2

MAX_JSON_DEPTH = 128

# Inherited verbatim from Koality-Assured/ai-router scripts/windows-security/_common.py
_FORBIDDEN_KEYS = frozenset(
    {
        "password",
        "passphrase",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "api_key",
        "credential",
    }
)


class InputError(ValueError):
    """Raised when CLI arguments, JSON inputs, or safety guards fail."""


def escape_pointer_token(token: str) -> str:
    """Encode a single JSON Pointer reference token per RFC 6901."""
    return token.replace("~", "~0").replace("/", "~1")


def join_pointer(parent: str, token: str | int) -> str:
    """Append an RFC 6901-escaped token to a JSON Pointer string."""
    return f"{parent}/{escape_pointer_token(str(token))}"


def _check_json_depth(raw: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively reject JSON payloads nested deeper than ``max_depth``."""
    depth = 0
    in_string = False
    escaped = False
    for char in raw:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "{[":
            depth += 1
            if depth > max_depth:
                raise InputError(
                    f"JSON nesting exceeds maximum allowed depth ({max_depth})"
                )
        elif char in "}]":
            if depth > 0:
                depth -= 1


def _reject_json_constant(token: str) -> Any:
    """Reject non-RFC-8259 numeric constants (NaN, Infinity, -Infinity)."""
    raise InputError(f"Non-standard JSON constant is not allowed: {token}")


def _parse_finite_float(token: str) -> float:
    """Parse a JSON float and reject overflows to +/-Infinity or NaN."""
    value = float(token)
    if not math.isfinite(value):
        raise InputError("Non-finite JSON number is not allowed")
    return value


def _has_unpaired_surrogate(text: str) -> bool:
    """Return True if ``text`` contains any UTF-16 surrogate code point."""
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _reject_unpaired_surrogates(root: Any) -> None:
    """Iteratively reject unpaired UTF-16 surrogates in all keys and string values."""
    stack: list[tuple[Any, str]] = [(root, "")]
    while stack:
        current, pointer = stack.pop()
        if isinstance(current, str):
            if _has_unpaired_surrogate(current):
                loc = pointer or "/"
                raise InputError(f"Unpaired UTF-16 surrogate at {loc} is not allowed")
        elif isinstance(current, dict):
            for key, child in current.items():
                if not isinstance(key, str):
                    loc = pointer or "/"
                    raise InputError(f"Non-string object key at {loc} is not allowed")
                child_pointer = join_pointer(pointer, key)
                if _has_unpaired_surrogate(key):
                    raise InputError(
                        f"Unpaired UTF-16 surrogate in key at {child_pointer} is not allowed"
                    )
                stack.append((child, child_pointer))
        elif isinstance(current, list):
            for index, child in enumerate(current):
                stack.append((child, join_pointer(pointer, index)))


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build a dict while rejecting duplicate keys within the same JSON object."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise InputError(f"Duplicate JSON object key {key!r} is not allowed")
        obj[key] = value
    return obj


def reject_credential_keys(value: Any, pointer: str = "") -> None:
    """Fail closed if any object contains a credential-looking key.

    Error messages report only the RFC 6901 pointer path and never echo raw values.
    """
    try:
        if isinstance(value, dict):
            for key, child in value.items():
                if not isinstance(key, str):
                    loc = pointer or "/"
                    raise InputError(f"Non-string object key at {loc} is not allowed")
                child_pointer = join_pointer(pointer, key)
                if key.casefold() in _FORBIDDEN_KEYS:
                    raise InputError(
                        f"Credential field at {child_pointer} is not accepted"
                    )
                reject_credential_keys(child, child_pointer)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                reject_credential_keys(child, join_pointer(pointer, index))
    except RecursionError as exc:
        raise InputError(
            f"Config nesting exceeds maximum allowed depth ({MAX_JSON_DEPTH})"
        ) from exc


def strict_json_loads(raw: str, *, source_label: str = "input") -> dict[str, Any]:
    """Parse one RFC 8259 JSON object with depth, constant, duplicate-key, and credential guards."""
    _check_json_depth(raw, max_depth=MAX_JSON_DEPTH)
    try:
        value = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except InputError:
        raise
    except RecursionError as exc:
        raise InputError(
            f"{source_label} exceeds maximum allowed JSON depth ({MAX_JSON_DEPTH})"
        ) from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"{source_label} is not valid JSON: {exc.msg}") from exc
    except ValueError as exc:
        raise InputError(f"{source_label} is not valid JSON: {exc}") from exc

    if not isinstance(value, dict):
        raise InputError(f"{source_label} root must be a JSON object")

    _reject_unpaired_surrogates(value)
    reject_credential_keys(value)
    return value


def _is_reparse_point(st: os.stat_result) -> bool:
    """Return True when an ``lstat`` result is a symlink or Windows reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (file_attrs & reparse_flag))


def _check_ancestors_no_reparse(path: Path, *, source_label: str) -> None:
    """On Windows, fail closed if any existing ancestor dir is a symlink or NTFS junction."""
    if os.name != "nt":
        return
    abs_path = Path(os.path.abspath(str(path)))
    for ancestor in abs_path.parents:
        if ancestor == ancestor.parent:
            continue
        try:
            anc_stat = os.lstat(ancestor)
        except OSError as exc:
            raise InputError(f"Cannot inspect {source_label} path: {exc}") from exc
        if _is_reparse_point(anc_stat):
            raise InputError(
                f"Refusing to read {source_label} through a symlink or reparse point"
            )


def reject_symlink_or_reparse_point(path: Path, *, source_label: str = "input") -> None:
    """Fail closed if ``path`` is a symlink, NTFS junction/reparse point, or non-regular file.

    On Windows, ancestor directories of the target path are also inspected for NTFS
    junctions / reparse points using ``os.path.abspath`` (without resolving links).
    """
    try:
        target_stat = os.lstat(path)
    except FileNotFoundError:
        return  # Let subsequent open raise the standard cannot-read InputError.
    except OSError as exc:
        raise InputError(f"Cannot inspect {source_label} path: {exc}") from exc

    if _is_reparse_point(target_stat):
        raise InputError(
            f"Refusing to read {source_label} through a symlink or reparse point"
        )
    if not stat.S_ISREG(target_stat.st_mode):
        raise InputError(f"{source_label} path must be a regular file")

    _check_ancestors_no_reparse(path, source_label=source_label)


def read_utf8_source(path: str | Path, *, source_label: str = "input") -> str:
    """Safely read raw UTF-8 text from a regular file or stdin (``-``).

    Guards against symlinks, NTFS junctions/reparse points, special files/FIFOs,
    and path-swap TOCTOU races using ``O_NOFOLLOW`` / ``O_NONBLOCK`` / ``O_BINARY``
    and post-open ``os.fstat`` identity verification against ``os.lstat``.
    """
    path_str = str(path)
    if not path_str or "\x00" in path_str:
        raise InputError(f"Invalid {source_label} path")

    if path_str == "-":
        try:
            return sys.stdin.buffer.read().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError(f"{source_label} is not valid UTF-8") from exc
        except OSError as exc:
            raise InputError(f"Cannot read {source_label}: {exc}") from exc

    target = Path(path)
    try:
        lstat_res = os.lstat(target)
    except OSError as exc:
        raise InputError(f"Cannot read {source_label}: {exc}") from exc

    if _is_reparse_point(lstat_res):
        raise InputError(
            f"Refusing to read {source_label} through a symlink or reparse point"
        )
    if not stat.S_ISREG(lstat_res.st_mode):
        raise InputError(f"{source_label} path must be a regular file")
    _check_ancestors_no_reparse(target, source_label=source_label)

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise InputError(
                f"Refusing to read {source_label} through a symlink or reparse point"
            ) from exc
        raise InputError(f"Cannot read {source_label}: {exc}") from exc

    try:
        opened_stat = os.fstat(fd)
        if _is_reparse_point(opened_stat):
            raise InputError(
                f"Refusing to read {source_label} through a symlink or reparse point"
            )
        if not stat.S_ISREG(opened_stat.st_mode):
            raise InputError(f"{source_label} path must be a regular file")
        if (
            opened_stat.st_dev != lstat_res.st_dev
            or opened_stat.st_ino != lstat_res.st_ino
        ):
            raise InputError(
                f"{source_label} path changed while opening; refusing to read"
            )
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError as exc:
        raise InputError(f"Cannot read {source_label}: {exc}") from exc
    finally:
        os.close(fd)

    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{source_label} is not valid UTF-8") from exc


def load_config_file(path: str, *, source_label: str = "input") -> dict[str, Any]:
    """Load and validate a canonical JSON config object from disk or stdin (``-``)."""
    raw = read_utf8_source(path, source_label=source_label)
    return strict_json_loads(raw, source_label=source_label)
