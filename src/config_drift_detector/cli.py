"""Command-line interface for koality-config-drift-detector (``cbdd``)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import NoReturn, Sequence

from config_drift_detector import __version__
from config_drift_detector.adapters import list_adapters, load_with_adapter
from config_drift_detector.baseline import (
    evaluate_baseline,
    expired_accept_entries,
    load_baseline_file,
    parse_iso_date,
    today_utc,
)
from config_drift_detector.diff import diff_configs
from config_drift_detector.envelope import build_envelope, serialize_envelope
from config_drift_detector.model import (
    EXIT_DRIFT,
    EXIT_ERROR,
    EXIT_OK,
    InputError,
    atomic_write_bytes,
    check_output_collision,
    load_config_file,
)
from config_drift_detector.windows_gpo import annotate_windows_gpo_records


class _StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises InputError for machine-readable exit-2 reporting."""

    def error(self, message: str) -> NoReturn:
        raise InputError(message)


def _emit_error(message: str) -> int:
    """Write a machine-readable error object to stderr and return exit code 2."""
    payload = json.dumps({"error": message, "ok": False}, sort_keys=True) + "\n"
    sys.stderr.buffer.write(payload.encode("utf-8"))
    sys.stderr.buffer.flush()
    return EXIT_ERROR


def _write_output(
    text: str,
    out_path: str | None,
    *,
    input_paths: Sequence[str] = (),
) -> None:
    """Write UTF-8 LF output deterministically to stdout or atomically to a file."""
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InputError(f"Output is not valid UTF-8: {exc.reason}") from exc
    if out_path is None or out_path == "-":
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        return

    check_output_collision(out_path, input_paths)
    atomic_write_bytes(out_path, encoded)


def _build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="cbdd",
        description=(
            "Deterministic configuration drift detection against committed baselines."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    diff_parser = subparsers.add_parser(
        "diff",
        help="Compare a JSON config snapshot against a versioned baseline (or --raw tree).",
    )
    diff_parser.add_argument(
        "snapshot",
        help="Path to the snapshot JSON file (or '-' for stdin).",
    )
    diff_parser.add_argument(
        "--baseline",
        required=True,
        help="Path to the baseline JSON file (or '-' for stdin).",
    )
    diff_parser.add_argument(
        "--raw",
        action="store_true",
        help=(
            "Use Slice 0 raw JSON-tree diff instead of requiring a versioned "
            "baseline-v1 document."
        ),
    )
    diff_parser.add_argument(
        "--as-of",
        default=None,
        help=(
            "Optional UTC date (YYYY-MM-DD) for deterministic accept-list expiry "
            "evaluation (defaults to current UTC date)."
        ),
    )
    diff_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path (defaults to stdout; '-' also writes stdout).",
    )
    diff_parser.add_argument(
        "--ingested-at",
        default=None,
        help=(
            "Optional RFC 3339 UTC timestamp for findings.timestamps.ingested_at "
            "(defaults to 1970-01-01T00:00:00Z)."
        ),
    )

    adapter_names = tuple(adapter.name for adapter in list_adapters())
    detect_parser = subparsers.add_parser(
        "detect",
        help="Detect drift using a registered adapter (json/yaml/windows-gpo) against a versioned baseline.",
    )
    detect_parser.add_argument(
        "snapshot",
        help="Path to the snapshot file (.json, .yaml, .yml) or '-' for stdin.",
    )
    detect_parser.add_argument(
        "--baseline",
        required=True,
        help="Path to the versioned baseline-v1 file (.json, .yaml, .yml) or '-' for stdin.",
    )
    detect_parser.add_argument(
        "--adapter",
        choices=adapter_names,
        default=None,
        help=(
            "Snapshot adapter name (auto-detected from file extension when omitted; "
            "required when reading snapshot from stdin '-')."
        ),
    )
    detect_parser.add_argument(
        "--as-of",
        default=None,
        help=(
            "Optional UTC date (YYYY-MM-DD) for deterministic accept-list expiry "
            "evaluation (defaults to current UTC date)."
        ),
    )
    detect_parser.add_argument(
        "--out",
        default=None,
        help="Optional output file path (defaults to stdout; '-' also writes stdout).",
    )
    detect_parser.add_argument(
        "--ingested-at",
        default=None,
        help=(
            "Optional RFC 3339 UTC timestamp for findings.timestamps.ingested_at "
            "(defaults to 1970-01-01T00:00:00Z)."
        ),
    )

    validate_parser = subparsers.add_parser(
        "validate-baseline",
        help="Validate a versioned baseline-v1 JSON/YAML file against the schema and safety guards.",
    )
    validate_parser.add_argument(
        "baseline",
        help="Path to the baseline JSON or YAML file (or '-' for stdin).",
    )
    validate_parser.add_argument(
        "--as-of",
        default=None,
        help=(
            "Optional UTC date (YYYY-MM-DD) for reporting expired accept-list entries "
            "(defaults to current UTC date)."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (no drift / valid), 1 (drift found), or 2 (error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "diff":
            if args.snapshot == "-" and args.baseline == "-":
                raise InputError("Cannot read both snapshot and baseline from stdin")
            if args.raw:
                if args.as_of is not None:
                    raise InputError("--as-of cannot be used with --raw")
                baseline_obj = load_config_file(args.baseline, source_label="baseline")
                snapshot = load_config_file(args.snapshot, source_label="snapshot")
                records = diff_configs(baseline_obj, snapshot)
                envelope = build_envelope(
                    records,
                    snapshot_path=args.snapshot,
                    ingested_at=args.ingested_at,
                )
            else:
                as_of_date = (
                    today_utc()
                    if args.as_of is None
                    else parse_iso_date(args.as_of, field_label="--as-of")
                )
                baseline_v1 = load_baseline_file(args.baseline, source_label="baseline")
                snapshot = load_config_file(args.snapshot, source_label="snapshot")
                records = evaluate_baseline(baseline_v1, snapshot, as_of=as_of_date)
                envelope = build_envelope(
                    records,
                    snapshot_path=args.snapshot,
                    ingested_at=args.ingested_at,
                    baseline_version=baseline_v1.baseline_version,
                    baseline_profile=baseline_v1.baseline_profile,
                )
            _write_output(
                serialize_envelope(envelope),
                args.out,
                input_paths=(args.snapshot, args.baseline),
            )
            return EXIT_DRIFT if records else EXIT_OK

        if args.command == "detect":
            if args.snapshot == "-" and args.baseline == "-":
                raise InputError("Cannot read both snapshot and baseline from stdin")
            as_of_date = (
                today_utc()
                if args.as_of is None
                else parse_iso_date(args.as_of, field_label="--as-of")
            )
            baseline_v1 = load_baseline_file(args.baseline, source_label="baseline")
            snapshot = load_with_adapter(
                args.snapshot,
                adapter_name=args.adapter,
                source_label="snapshot",
            )
            records = evaluate_baseline(baseline_v1, snapshot, as_of=as_of_date)
            if (
                args.adapter is not None
                and args.adapter.strip().casefold() == "windows-gpo"
            ):
                records = annotate_windows_gpo_records(records, baseline=baseline_v1)
            envelope = build_envelope(
                records,
                snapshot_path=args.snapshot,
                ingested_at=args.ingested_at,
                baseline_version=baseline_v1.baseline_version,
                baseline_profile=baseline_v1.baseline_profile,
            )
            _write_output(
                serialize_envelope(envelope),
                args.out,
                input_paths=(args.snapshot, args.baseline),
            )
            return EXIT_DRIFT if records else EXIT_OK

        if args.command == "validate-baseline":
            as_of_date = (
                today_utc()
                if args.as_of is None
                else parse_iso_date(args.as_of, field_label="--as-of")
            )
            baseline_v1 = load_baseline_file(args.baseline, source_label="baseline")
            expired = expired_accept_entries(baseline_v1, as_of=as_of_date)
            summary = {
                "accept_list_count": len(baseline_v1.accept_list),
                "as_of": as_of_date.isoformat(),
                "baseline_profile": baseline_v1.baseline_profile,
                "baseline_version": baseline_v1.baseline_version,
                "expired_accept_entries": len(expired),
                "expired_accept_pointers": [entry.pointer for entry in expired],
                "ok": True,
                "rule_count": len(baseline_v1.rules),
            }
            _write_output(serialize_envelope(summary), None)
            return EXIT_OK

        raise InputError(f"Unsupported command: {args.command}")
    except InputError as exc:
        return _emit_error(str(exc))
    except (
        UnicodeEncodeError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ) as exc:
        return _emit_error(f"Input or serialization error: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
