"""Pluggable configuration adapters (JSON and strict safe YAML) and registry."""

from __future__ import annotations

import math
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import yaml

from config_drift_detector.model import (
    MAX_JSON_DEPTH,
    InputError,
    _reject_unpaired_surrogates,
    reject_credential_keys,
    reject_symlink_or_reparse_point,
    strict_json_loads,
)
from config_drift_detector.windows_gpo import WindowsGpoAdapter

MAX_DEPTH = MAX_JSON_DEPTH

_JSON_CAPTURE_GUIDANCE = (
    "Export a single UTF-8 RFC 8259 JSON object with no duplicate keys, no NaN/Infinity "
    "constants, no credentials, and nondeterministic fields excluded (see docs/ADAPTERS.md)."
)
_YAML_CAPTURE_GUIDANCE = (
    "Export a single UTF-8 YAML mapping with no anchors/aliases, no duplicate keys, "
    "no non-finite floats, no credentials, quoted literal yes/no/on/off strings, "
    "and nondeterministic fields excluded (see docs/ADAPTERS.md)."
)

_DISALLOWED_YAML_TAGS = frozenset(
    {
        "tag:yaml.org,2002:binary",
        "tag:yaml.org,2002:merge",
        "tag:yaml.org,2002:omap",
        "tag:yaml.org,2002:pairs",
        "tag:yaml.org,2002:set",
    }
)


@runtime_checkable
class Adapter(Protocol):
    """Contract for pluggable source-format adapters producing canonical config dicts."""

    name: str
    extensions: tuple[str, ...]
    capture_guidance: str

    def parse(self, raw: str, *, source_label: str = "input") -> dict[str, Any]:
        """Parse raw UTF-8 text into a validated canonical config dict."""

    def load(self, path: str | Path, *, source_label: str = "input") -> dict[str, Any]:
        """Read a UTF-8 file (or '-' for stdin) into a validated canonical config dict."""


def _read_utf8_source(path: str | Path, *, source_label: str = "input") -> str:
    """Read raw UTF-8 text from a filesystem path or stdin (``-``)."""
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
    reject_symlink_or_reparse_point(target, source_label=source_label)
    try:
        return target.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{source_label} is not valid UTF-8") from exc
    except OSError as exc:
        raise InputError(f"Cannot read {source_label}: {exc}") from exc


def _format_utc_rfc3339(value: datetime) -> str:
    """Format an aware datetime deterministically as RFC 3339 UTC ending in ``Z``."""
    utc_dt = value.astimezone(timezone.utc)
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader enforcing depth, no-alias, duplicate-key, finite-float, and key-type guards."""

    def __init__(self, stream: str, *, max_depth: int = MAX_DEPTH) -> None:
        super().__init__(stream)
        self._depth = 0
        self._max_depth = max_depth

    def compose_document(self) -> yaml.Node | None:
        # Delegate single-document parsing, then explicitly reject trailing documents.
        self.get_event()  # DocumentStartEvent
        node = self.compose_node(None, None)
        self.get_event()  # DocumentEndEvent
        if not self.check_event(yaml.StreamEndEvent):
            raise InputError("YAML input must contain a single document")
        return node

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            raise InputError("YAML aliases are not allowed")

        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise InputError("YAML anchors are not allowed")

        enters_container = isinstance(
            event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)
        )
        if enters_container:
            self._depth += 1
            if self._depth > self._max_depth:
                raise InputError(
                    f"YAML nesting exceeds maximum allowed depth ({self._max_depth})"
                )
        try:
            node = super().compose_node(parent, index)
        finally:
            if enters_container:
                self._depth -= 1

        if node is not None and node.tag in _DISALLOWED_YAML_TAGS:
            raise InputError(f"Unsupported YAML tag is not allowed: {node.tag}")
        return node


def _construct_strict_mapping(
    loader: _StrictSafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[str, Any]:
    """Construct a dict rejecting duplicate keys, merge keys, and non-string keys."""
    if not isinstance(node, yaml.MappingNode):
        raise InputError("Expected a YAML mapping")

    mapping: dict[str, Any] = {}
    for key_node, value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            raise InputError("YAML merge keys ('<<') are not allowed")
        if key_node.tag != "tag:yaml.org,2002:str":
            raise InputError(
                f"Non-string YAML mapping key is not allowed (tag {key_node.tag})"
            )
        key = loader.construct_object(key_node, deep=True)
        if not isinstance(key, str):
            raise InputError("Non-string YAML mapping key is not allowed")
        if key in mapping:
            raise InputError(f"Duplicate YAML mapping key {key!r} is not allowed")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


def _construct_finite_float(loader: _StrictSafeLoader, node: yaml.ScalarNode) -> float:
    """Construct a YAML float and reject NaN, Infinity, -Infinity, and overflows."""
    value = yaml.SafeLoader.construct_yaml_float(loader, node)
    if not math.isfinite(value):
        raise InputError("Non-finite YAML float is not allowed")
    return value


def _construct_canonical_timestamp(
    loader: _StrictSafeLoader, node: yaml.ScalarNode
) -> str:
    """Convert YAML dates to ``YYYY-MM-DD`` and aware timestamps to UTC RFC 3339 strings.

    Naive timestamps without a timezone offset are rejected to avoid silent local-time drift.
    """
    value = yaml.SafeLoader.construct_yaml_timestamp(loader, node)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise InputError(
                "Naive YAML timestamp without timezone is not allowed; "
                "quote it as a string or include a timezone offset"
            )
        return _format_utc_rfc3339(value)
    if isinstance(value, date):
        return value.isoformat()
    raise InputError("Unsupported YAML timestamp value")


_StrictSafeLoader.add_constructor(
    "tag:yaml.org,2002:map",
    _construct_strict_mapping,
)
_StrictSafeLoader.add_constructor(
    "tag:yaml.org,2002:float",
    _construct_finite_float,
)
_StrictSafeLoader.add_constructor(
    "tag:yaml.org,2002:timestamp",
    _construct_canonical_timestamp,
)


def _validate_canonical_tree(root: Any, *, max_depth: int = MAX_DEPTH) -> None:
    """Iteratively verify canonical JSON-compatible types, finite floats, and depth."""
    stack: list[tuple[Any, int]] = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise InputError(
                f"Config nesting exceeds maximum allowed depth ({max_depth})"
            )
        if current is None or isinstance(current, (str, bool, int)):
            continue
        if isinstance(current, float):
            if not math.isfinite(current):
                raise InputError("Non-finite float is not allowed")
            continue
        if isinstance(current, dict):
            for key, child in current.items():
                if not isinstance(key, str):
                    raise InputError("Non-string mapping key is not allowed")
                stack.append((child, depth + 1))
            continue
        if isinstance(current, list):
            for child in current:
                stack.append((child, depth + 1))
            continue
        raise InputError(f"Unsupported value type in config: {type(current).__name__}")


def strict_yaml_loads(raw: str, *, source_label: str = "input") -> dict[str, Any]:
    """Parse one safe YAML mapping with depth, alias, duplicate-key, float, and credential guards."""
    if raw.startswith("\ufeff"):
        raise InputError(f"{source_label} must not start with a UTF-8 BOM")

    loader: _StrictSafeLoader | None = None
    try:
        loader = _StrictSafeLoader(raw, max_depth=MAX_DEPTH)
        value = loader.get_single_data()
    except InputError:
        raise
    except RecursionError as exc:
        raise InputError(
            f"{source_label} exceeds maximum allowed YAML depth ({MAX_DEPTH})"
        ) from exc
    except yaml.YAMLError as exc:
        detail = getattr(exc, "problem", None) or str(exc).splitlines()[0]
        raise InputError(f"{source_label} is not valid YAML: {detail}") from exc
    except ValueError as exc:
        raise InputError(f"{source_label} is not valid YAML: {exc}") from exc
    finally:
        if loader is not None:
            loader.dispose()

    if not isinstance(value, dict):
        raise InputError(f"{source_label} root must be a YAML mapping")

    _validate_canonical_tree(value, max_depth=MAX_DEPTH)
    _reject_unpaired_surrogates(value)
    reject_credential_keys(value)
    return value


class JsonAdapter:
    """Generic strict RFC 8259 JSON adapter."""

    name: str = "json"
    extensions: tuple[str, ...] = (".json",)
    capture_guidance: str = _JSON_CAPTURE_GUIDANCE

    def parse(self, raw: str, *, source_label: str = "input") -> dict[str, Any]:
        return strict_json_loads(raw, source_label=source_label)

    def load(self, path: str | Path, *, source_label: str = "input") -> dict[str, Any]:
        raw = _read_utf8_source(path, source_label=source_label)
        return self.parse(raw, source_label=source_label)


class YamlAdapter:
    """Generic strict safe YAML adapter producing canonical JSON-compatible dicts."""

    name: str = "yaml"
    extensions: tuple[str, ...] = (".yaml", ".yml")
    capture_guidance: str = _YAML_CAPTURE_GUIDANCE

    def parse(self, raw: str, *, source_label: str = "input") -> dict[str, Any]:
        return strict_yaml_loads(raw, source_label=source_label)

    def load(self, path: str | Path, *, source_label: str = "input") -> dict[str, Any]:
        raw = _read_utf8_source(path, source_label=source_label)
        return self.parse(raw, source_label=source_label)


_ADAPTER_REGISTRY: dict[str, Adapter] = {
    "json": JsonAdapter(),
    "windows-gpo": WindowsGpoAdapter(),
    "yaml": YamlAdapter(),
}

_EXTENSION_TO_ADAPTER: dict[str, str] = {
    ext.casefold(): adapter.name
    for adapter in _ADAPTER_REGISTRY.values()
    for ext in adapter.extensions
}


def list_adapters() -> tuple[Adapter, ...]:
    """Return all registered adapters ordered deterministically by name."""
    return tuple(_ADAPTER_REGISTRY[name] for name in sorted(_ADAPTER_REGISTRY))


def get_adapter(name: str) -> Adapter:
    """Look up a registered adapter by name (case-insensitive)."""
    if not isinstance(name, str) or not name.strip():
        supported = ", ".join(sorted(_ADAPTER_REGISTRY))
        raise InputError(f"Adapter name must be non-empty (supported: {supported})")
    key = name.strip().casefold()
    adapter = _ADAPTER_REGISTRY.get(key)
    if adapter is None:
        supported = ", ".join(sorted(_ADAPTER_REGISTRY))
        raise InputError(f"Unknown adapter {name!r} (supported: {supported})")
    return adapter


def detect_adapter_for_path(path: str | Path) -> Adapter:
    """Infer an adapter from a file path extension (never for stdin ``-``)."""
    path_str = str(path)
    if path_str == "-":
        supported = ", ".join(sorted(_ADAPTER_REGISTRY))
        raise InputError(
            f"Cannot auto-detect adapter for stdin '-'; pass --adapter ({supported})"
        )
    suffix = Path(path_str).suffix.casefold()
    adapter_name = _EXTENSION_TO_ADAPTER.get(suffix)
    if adapter_name is None:
        supported_exts = ", ".join(sorted(_EXTENSION_TO_ADAPTER))
        supported = ", ".join(sorted(_ADAPTER_REGISTRY))
        raise InputError(
            f"Cannot infer adapter for extension {suffix!r} "
            f"(known: {supported_exts}); pass --adapter ({supported})"
        )
    return _ADAPTER_REGISTRY[adapter_name]


def load_with_adapter(
    path: str | Path,
    *,
    adapter_name: str | None = None,
    source_label: str = "input",
) -> dict[str, Any]:
    """Load a canonical config dict using an explicit adapter or extension auto-detection."""
    adapter = (
        get_adapter(adapter_name)
        if adapter_name is not None
        else detect_adapter_for_path(path)
    )
    return adapter.load(path, source_label=source_label)
