"""Local CLI for handover-guard: sanitize, validate, seal, and verify reports.

Never sends data over the network. Never prints original raw patient text to logs.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .sanitizer import sanitize_text
from .validator import (
    compute_digest,
    compute_hmac,
    validate_handover_payload,
    verify_digest,
    verify_hmac,
)


def _cmd_sanitize(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_text(encoding="utf-8")
    result = sanitize_text(raw, strict=not args.allow_residual)

    if args.audit:
        Path(args.audit).write_text(
            json.dumps(result.to_audit_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    if result.blocked:
        print(
            json.dumps(result.to_audit_dict(), indent=2, ensure_ascii=False),
            file=sys.stderr,
        )
        print(
            "BLOCKED: residual high-risk identifiers detected (fail-closed).",
            file=sys.stderr,
        )
        return 2

    if args.output:
        Path(args.output).write_text(result.sanitized_text, encoding="utf-8")
    else:
        sys.stdout.write(result.sanitized_text)

    if args.print_audit:
        print(
            json.dumps(result.to_audit_dict(), indent=2, ensure_ascii=False),
            file=sys.stderr,
        )
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"ERROR: invalid JSON input ({exc.msg} at line {exc.lineno})", file=sys.stderr)
        return 1

    report = validate_handover_payload(payload)
    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    return 0 if report.valid else 2


def _cmd_seal(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    hmac_key = os.environ.get("HANDOVER_HMAC_KEY")

    if args.mode == "hmac" or (args.mode == "auto" and hmac_key):
        if not hmac_key:
            print("ERROR: HANDOVER_HMAC_KEY env var is required for HMAC mode.", file=sys.stderr)
            return 1
        tag = compute_hmac(data, hmac_key.encode("utf-8"))
        out = {"algorithm": "HMAC-SHA256", "digest": tag}
    else:
        out = {"algorithm": "SHA-256", "digest": compute_digest(data)}

    print(json.dumps(out, indent=2))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    hmac_key = os.environ.get("HANDOVER_HMAC_KEY")

    if args.mode == "hmac" or (args.mode == "auto" and hmac_key):
        if not hmac_key:
            print("ERROR: HANDOVER_HMAC_KEY env var is required for HMAC verification.", file=sys.stderr)
            return 1
        ok = verify_hmac(data, hmac_key.encode("utf-8"), args.digest)
        algo = "HMAC-SHA256"
    else:
        ok = verify_digest(data, args.digest)
        algo = "SHA-256"

    print(json.dumps({"algorithm": algo, "verified": ok}, indent=2))
    return 0 if ok else 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="handover-guard",
        description="Local zero-trust sanitizer, validator, and integrity sealer for clinical/EMS handovers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_san = sub.add_parser("sanitize", help="Redact PHI/PII locally (fail-closed by default).")
    p_san.add_argument("--input", "-i", required=True, help="Path to raw UTF-8 note file.")
    p_san.add_argument("--output", "-o", help="Path to write sanitized text (default: stdout).")
    p_san.add_argument("--audit", help="Optional path to write privacy-safe JSON audit summary.")
    p_san.add_argument(
        "--print-audit",
        action="store_true",
        help="Print privacy-safe JSON audit summary to stderr.",
    )
    p_san.add_argument(
        "--allow-residual",
        action="store_true",
        help="Disable fail-closed blocking on residual warnings (NOT recommended).",
    )
    p_san.set_defaults(func=_cmd_sanitize)

    p_val = sub.add_parser("validate", help="Validate structured JSON handover payload.")
    p_val.add_argument("--input", "-i", required=True, help="Path to JSON handover file.")
    p_val.set_defaults(func=_cmd_validate)

    p_seal = sub.add_parser("seal", help="Generate SHA-256 or HMAC-SHA256 digest for a report.")
    p_seal.add_argument("--input", "-i", required=True, help="Path to report file.")
    p_seal.add_argument(
        "--mode",
        choices=("auto", "sha256", "hmac"),
        default="auto",
        help="auto uses HMAC-SHA256 if HANDOVER_HMAC_KEY is set, otherwise SHA-256.",
    )
    p_seal.set_defaults(func=_cmd_seal)

    p_ver = sub.add_parser("verify", help="Verify SHA-256 or HMAC-SHA256 digest of a report.")
    p_ver.add_argument("--input", "-i", required=True, help="Path to report file.")
    p_ver.add_argument("--digest", "-d", required=True, help="Expected hex digest/tag.")
    p_ver.add_argument(
        "--mode",
        choices=("auto", "sha256", "hmac"),
        default="auto",
        help="auto uses HMAC-SHA256 if HANDOVER_HMAC_KEY is set, otherwise SHA-256.",
    )
    p_ver.set_defaults(func=_cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
