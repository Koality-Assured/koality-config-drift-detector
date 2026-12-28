"""Command-line interface for koality-config-drift-detector (``cbdd``)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import NoReturn, Sequence

from config_drift_detector import __version__
from config_drift_detector.diff import diff_configs
from config_drift_detector.envelope import build_envelope, serialize_envelope
from config_drift_detector.model import (
    EXIT_DRIFT,
    EXIT_ERROR,
    EXIT_OK,
    InputError,
    load_config_file,
)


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


def _write_output(text: str, out_path: str | None) -> None:
    """Write UTF-8 LF output deterministically to stdout or a file path."""
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InputError(f"Output is not valid UTF-8: {exc.reason}") from exc
    if out_path is None or out_path == "-":
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        return

    try:
        Path(out_path).write_bytes(encoded)
    except OSError as exc:
        raise InputError(f"Cannot write output file: {exc}") from exc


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
        help="Compare a JSON config snapshot against a JSON baseline.",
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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (no drift), 1 (drift found), or 2 (error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        if args.command == "diff":
            if args.snapshot == "-" and args.baseline == "-":
                raise InputError("Cannot read both snapshot and baseline from stdin")
            baseline = load_config_file(args.baseline, source_label="baseline")
            snapshot = load_config_file(args.snapshot, source_label="snapshot")
            records = diff_configs(baseline, snapshot)
            envelope = build_envelope(
                records,
                snapshot_path=args.snapshot,
                ingested_at=args.ingested_at,
            )
            _write_output(serialize_envelope(envelope), args.out)
            return EXIT_DRIFT if records else EXIT_OK
        raise InputError(f"Unsupported command: {args.command}")
    except InputError as exc:
        return _emit_error(str(exc))
    except (UnicodeEncodeError, ValueError) as exc:
        return _emit_error(f"Output encoding or serialization error: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
