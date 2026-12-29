"""Canonical config model, strict RFC 8259 JSON loader, and input safety guards."""

from __future__ import annotations

import errno
import json
import math
import os
import re
import stat
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any, Iterable

EXIT_OK = 0
EXIT_DRIFT = 1
EXIT_ERROR = 2

MAX_JSON_DEPTH = 128
MAX_INPUT_BYTES = 64 * 1024 * 1024

_WIN_DRIVE_ABS_RE = re.compile(r"[A-Za-z]:[/\\]\Z")
_WIN_DRIVE_REL_RE = re.compile(r"[A-Za-z]:(?![/\\])")
_DOS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CLOCK$",
        "CONIN$",
        "CONOUT$",
        *(f"COM{i}" for i in range(0, 10)),
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        *(f"LPT{i}" for i in range(0, 10)),
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
    }
)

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


def has_disallowed_unicode(text: str) -> bool:
    """Return True if ``text`` contains Unicode Cc, Cf, Cs, or U+2028/U+2029."""
    for ch in text:
        if ch in ("\u2028", "\u2029"):
            return True
        if unicodedata.category(ch) in {"Cc", "Cf", "Cs"}:
            return True
    return False


def has_disallowed_raw_unicode(text: str) -> bool:
    """Return True if raw JSON/YAML source contains disallowed chars (allowing LF/CR/TAB)."""
    for ch in text:
        if ch in ("\n", "\r", "\t"):
            continue
        if ch in ("\u2028", "\u2029"):
            return True
        if unicodedata.category(ch) in {"Cc", "Cf", "Cs"}:
            return True
    return False


def _has_unpaired_surrogate(text: str) -> bool:
    """Return True if ``text`` contains any UTF-16 surrogate code point."""
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _reject_disallowed_unicode(root: Any) -> None:
    """Iteratively reject Cc/Cf/Cs and U+2028/U+2029 in all keys and string values."""
    stack: list[tuple[Any, str]] = [(root, "")]
    while stack:
        current, pointer = stack.pop()
        if isinstance(current, str):
            loc = pointer or "/"
            if _has_unpaired_surrogate(current):
                raise InputError(f"Unpaired UTF-16 surrogate at {loc!a} is not allowed")
            if has_disallowed_unicode(current):
                raise InputError(
                    f"Disallowed control or format Unicode character at {loc!a} is not allowed"
                )
        elif isinstance(current, dict):
            for key, child in current.items():
                if not isinstance(key, str):
                    loc = pointer or "/"
                    raise InputError(f"Non-string object key at {loc!a} is not allowed")
                child_pointer = join_pointer(pointer, key)
                if _has_unpaired_surrogate(key):
                    raise InputError(
                        f"Unpaired UTF-16 surrogate in key at {child_pointer!a} is not allowed"
                    )
                if has_disallowed_unicode(key):
                    raise InputError(
                        f"Disallowed control or format Unicode character in key at "
                        f"{child_pointer!a} is not allowed"
                    )
                stack.append((child, child_pointer))
        elif isinstance(current, list):
            for index, child in enumerate(current):
                stack.append((child, join_pointer(pointer, index)))


def _reject_unpaired_surrogates(root: Any) -> None:
    """Backward-compatible wrapper enforcing Cc/Cf/Cs and U+2028/U+2029 rejection."""
    _reject_disallowed_unicode(root)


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
    if raw.startswith("\ufeff"):
        raise InputError(f"{source_label} must not start with a UTF-8 BOM")
    if has_disallowed_raw_unicode(raw):
        raise InputError(
            f"{source_label} contains disallowed control or format Unicode characters"
        )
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

    _reject_disallowed_unicode(value)
    reject_credential_keys(value)
    return value


def _is_dos_reserved_component(component: str) -> bool:
    """Return True if a path component names a reserved Windows DOS device."""
    stripped = component.rstrip(" .")
    if not stripped:
        return False
    stem = stripped.split(".", 1)[0].rstrip(" ").upper()
    return stem in _DOS_RESERVED_NAMES


def validate_safe_path_string(path_str: str, *, source_label: str = "input") -> None:
    """Reject unsafe path forms across Windows and POSIX before filesystem access."""
    if not isinstance(path_str, str) or not path_str:
        raise InputError(f"Invalid {source_label} path")
    if has_disallowed_unicode(path_str):
        raise InputError(f"Invalid {source_label} path")

    # Reject trailing slash/backslash (directories cannot be regular files).
    if path_str.endswith(("/", "\\")):
        raise InputError(f"{source_label} path must not end with a directory separator")

    # Reject Windows drive-relative paths (e.g. D:foo.json).
    if _WIN_DRIVE_REL_RE.match(path_str):
        raise InputError(f"Drive-relative {source_label} path is not allowed")

    # Reject rooted-without-drive paths on Windows (\foo, /foo, \\server\share).
    if os.name == "nt" and path_str.startswith(("/", "\\")):
        raise InputError(
            f"Rooted-without-drive or UNC {source_label} path is not allowed"
        )

    # Reject NTFS Alternate Data Streams (any ':' outside an ASCII Windows drive prefix).
    colon_check = (
        path_str[2:]
        if (
            len(path_str) >= 2
            and path_str[0].isascii()
            and path_str[0].isalpha()
            and path_str[1] == ":"
        )
        else path_str
    )
    if ":" in colon_check:
        raise InputError(f"Alternate data stream in {source_label} path is not allowed")

    # Reject reserved DOS device names and trailing space/dot components (Win32 alias hazard).
    for component in re.split(r"[/\\]+", colon_check):
        if component and component not in {".", ".."}:
            if os.name == "nt" and component.endswith((" ", ".")):
                raise InputError(
                    f"Trailing space or dot in {source_label} path component is not allowed"
                )
            if _is_dos_reserved_component(component):
                raise InputError(
                    f"Reserved device name in {source_label} path is not allowed"
                )


def _is_reparse_point(st: os.stat_result) -> bool:
    """Return True when an ``lstat`` result is a symlink or Windows reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (file_attrs & reparse_flag))


def _is_anchored_abs(path_str: str) -> bool:
    """Return True if ``path_str`` is anchored to a filesystem root."""
    if os.name == "nt":
        return bool(len(path_str) >= 3 and _WIN_DRIVE_ABS_RE.match(path_str[:3]))
    return path_str.startswith("/")


def _iter_path_prefixes(path_str: str) -> list[str]:
    """Build every prefix of ``path_str`` WITHOUT collapsing ``..`` segments."""
    if not path_str:
        return []
    if len(path_str) >= 3 and _WIN_DRIVE_ABS_RE.match(path_str[:3]):
        root = path_str[:3]
        rest = path_str[3:]
        sep = path_str[2]
    elif path_str.startswith("/"):
        root = "/"
        rest = path_str[1:]
        sep = "/"
    else:
        root = ""
        rest = path_str
        sep = os.sep

    prefixes: list[str] = []
    current = root
    for segment in re.split(r"[/\\]+", rest):
        if not segment:
            continue
        if not current:
            current = segment
        elif current.endswith(("/", "\\")):
            current = current + segment
        else:
            current = current + sep + segment
        prefixes.append(current)
    return prefixes


def _check_prefixes_no_reparse(
    path_str: str,
    *,
    source_label: str,
    include_leaf: bool,
) -> None:
    """Check both non-collapsed AND ``normpath``-collapsed prefixes for symlinks/junctions.

    Checking non-collapsed prefixes catches ``junc_dir\\..\\outside``.
    Checking collapsed prefixes catches Win32 ``no_such_dir\\..\\junc_dir\\file``.
    """
    raw_abs = (
        path_str if _is_anchored_abs(path_str) else os.path.join(os.getcwd(), path_str)
    )
    norm_abs = os.path.normpath(raw_abs)

    # Track already-inspected prefixes in deterministic order.
    candidates: list[str] = []
    seen: set[str] = set()
    for path_variant in (raw_abs, norm_abs):
        prefixes = _iter_path_prefixes(path_variant)
        if not include_leaf and prefixes:
            prefixes = prefixes[:-1]
        for prefix in prefixes:
            if prefix not in seen:
                seen.add(prefix)
                candidates.append(prefix)

    for prefix in candidates:
        try:
            st = os.lstat(prefix)
        except FileNotFoundError:
            # Non-existent intermediate component (e.g. no_such_dir\..\junc\file);
            # continue scanning remaining raw and collapsed prefixes.
            continue
        except OSError as exc:
            raise InputError(f"Cannot inspect {source_label} path: {exc}") from exc
        if _is_reparse_point(st):
            raise InputError(
                f"Refusing to access {source_label} through a symlink or reparse point"
            )


def reject_symlink_or_reparse_point(path: Path, *, source_label: str = "input") -> None:
    """Fail closed if ``path`` or any prefix (raw or collapsed) is a symlink or reparse point."""
    path_str = str(path)
    validate_safe_path_string(path_str, source_label=source_label)
    _check_prefixes_no_reparse(path_str, source_label=source_label, include_leaf=True)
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


def read_utf8_source(
    path: str | Path,
    *,
    source_label: str = "input",
    max_bytes: int = MAX_INPUT_BYTES,
) -> str:
    """Safely read raw UTF-8 text from a regular file or stdin (``-``).

    Guards against unsafe path forms, symlinks, NTFS junctions/reparse points
    (both non-collapsed and ``os.path.normpath``-collapsed prefixes), special files/FIFOs,
    size exhaustion, and path-swap TOCTOU races using ``O_NOFOLLOW`` / ``O_NONBLOCK`` /
    ``O_BINARY`` and post-open ``os.fstat`` identity verification against ``os.lstat``.
    """
    path_str = str(path)
    if not path_str or has_disallowed_unicode(path_str):
        raise InputError(f"Invalid {source_label} path")

    if path_str == "-":
        try:
            raw_bytes = sys.stdin.buffer.read(max_bytes + 1)
        except OSError as exc:
            raise InputError(f"Cannot read {source_label}: {exc}") from exc
        if len(raw_bytes) > max_bytes:
            raise InputError(
                f"{source_label} exceeds maximum allowed size ({max_bytes} bytes)"
            )
        try:
            return raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InputError(f"{source_label} is not valid UTF-8") from exc

    validate_safe_path_string(path_str, source_label=source_label)
    _check_prefixes_no_reparse(path_str, source_label=source_label, include_leaf=True)

    target = Path(path_str)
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
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise InputError(
                    f"{source_label} exceeds maximum allowed size ({max_bytes} bytes)"
                )
            chunks.append(chunk)
    except OSError as exc:
        raise InputError(f"Cannot read {source_label}: {exc}") from exc
    finally:
        os.close(fd)

    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{source_label} is not valid UTF-8") from exc


def check_output_collision(
    out_path: str | Path,
    input_paths: Iterable[str | Path],
) -> None:
    """Fail closed if ``out_path`` is unsafe or collides with any input file path or inode."""
    out_str = str(out_path)
    # Validate path safety BEFORE calling realpath/lstat (prevents Windows UNC SMB lookups).
    validate_safe_path_string(out_str, source_label="output")
    _check_prefixes_no_reparse(out_str, source_label="output", include_leaf=True)
    out_norm = os.path.normcase(os.path.realpath(out_str))
    try:
        out_stat: os.stat_result | None = os.lstat(out_str)
    except FileNotFoundError:
        out_stat = None
    except OSError as exc:
        raise InputError(f"Cannot inspect output path: {exc}") from exc

    for raw_in in input_paths:
        in_str = str(raw_in)
        if in_str == "-":
            continue
        in_norm = os.path.normcase(os.path.realpath(in_str))
        if out_norm == in_norm:
            raise InputError("Refusing to overwrite input file with output")
        if out_stat is not None:
            try:
                in_stat = os.lstat(in_str)
            except OSError:
                continue
            if os.path.samestat(out_stat, in_stat):
                raise InputError("Refusing to overwrite input file with output")


def atomic_write_bytes(out_path: str | Path, data: bytes) -> None:
    """Atomically write bytes to ``out_path`` with symlink/junction and mode guards."""
    out_str = str(out_path)
    validate_safe_path_string(out_str, source_label="output")
    _check_prefixes_no_reparse(out_str, source_label="output", include_leaf=True)

    target = Path(out_str)
    existing_mode: int | None = None
    try:
        target_stat = os.lstat(target)
    except FileNotFoundError:
        target_stat = None
    except OSError as exc:
        raise InputError(f"Cannot inspect output path: {exc}") from exc

    if target_stat is not None:
        if _is_reparse_point(target_stat):
            raise InputError(
                "Refusing to write output through a symlink or reparse point"
            )
        if not stat.S_ISREG(target_stat.st_mode):
            raise InputError("Output path must be a regular file")
        existing_mode = stat.S_IMODE(target_stat.st_mode)

    parent_dir = target.parent if str(target.parent) else Path(".")
    fd = -1
    tmp_path: str | None = None
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=".cbdd-", suffix=".tmp", dir=str(parent_dir)
        )
        view = memoryview(data)
        written = 0
        while written < len(view):
            chunk_len = os.write(fd, view[written:])
            if chunk_len <= 0:
                raise OSError("Short write to temporary output file")
            written += chunk_len
        if os.name != "nt" and existing_mode is not None:
            os.fchmod(fd, existing_mode)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, target)
        tmp_path = None
    except OSError as exc:
        raise InputError(f"Cannot write output file: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def load_config_file(path: str, *, source_label: str = "input") -> dict[str, Any]:
    """Load and validate a canonical JSON config object from disk or stdin (``-``)."""
    raw = read_utf8_source(path, source_label=source_label)
    return strict_json_loads(raw, source_label=source_label)
