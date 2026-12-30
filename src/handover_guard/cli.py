"""Local CLI for handover-guard (v0.2.0): sanitize, validate, seal, verify, and envelopes.

Never sends data over the network. Never prints raw patient text or tracebacks to logs.
Supports --stdin / --input - to avoid writing raw PHI to disk.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .fhir_export import export_fhir_r4_bundle
from .sanitizer import sanitize_text, wrap_untrusted_note
from .validator import (
    compute_digest,
    compute_hmac,
    create_transfer_envelope,
    validate_handover_payload,
    verify_digest,
    verify_hmac,
    verify_transfer_envelope,
)


def _write_private_text(path_str: str, content: str) -> None:
    target = Path(path_str)
    target.write_text(content, encoding="utf-8")
    if os.name == "posix":
        os.chmod(target, 0o600)


def _read_text_input(input_arg: str) -> str:
    if input_arg == "-":
        return sys.stdin.read()
    return Path(input_arg).read_text(encoding="utf-8")


def _cmd_sanitize(args: argparse.Namespace) -> int:
    raw = sys.stdin.read() if args.stdin else _read_text_input(args.input)
    result = sanitize_text(raw, strict=not args.allow_residual)

    if args.audit:
        _write_private_text(
            args.audit,
            json.dumps(result.to_audit_dict(), indent=2, ensure_ascii=False) + "\n",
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

    output_text = (
        wrap_untrusted_note(result.sanitized_text) if args.wrap else result.sanitized_text
    )
    if args.output:
        _write_private_text(args.output, output_text)
    else:
        sys.stdout.write(output_text)

    if args.print_audit:
        print(
            json.dumps(result.to_audit_dict(), indent=2, ensure_ascii=False),
            file=sys.stderr,
        )
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    raw_json = _read_text_input(args.input)
    try:
        payload = json.loads(raw_json)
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


def _cmd_envelope_seal(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    hmac_key_raw = os.environ.get("HANDOVER_HMAC_KEY")
    secret_key = hmac_key_raw.encode("utf-8") if hmac_key_raw else None

    if args.require_hmac and not secret_key:
        print("ERROR: HANDOVER_HMAC_KEY env var is required when --require-hmac is set.", file=sys.stderr)
        return 1

    envelope = create_transfer_envelope(
        report_bytes=data,
        case_id=args.case_id,
        report_type=args.report_type,
        sender_role=args.sender_role,
        receiver_role=args.receiver_role,
        secret_key=secret_key,
    )
    rendered = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        _write_private_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_envelope_verify(args: argparse.Namespace) -> int:
    data = Path(args.input).read_bytes()
    try:
        envelope = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"ERROR: invalid envelope JSON ({exc.msg} at line {exc.lineno})", file=sys.stderr)
        return 1

    hmac_key_raw = os.environ.get("HANDOVER_HMAC_KEY")
    secret_key = hmac_key_raw.encode("utf-8") if hmac_key_raw else None
    ok, reasons = verify_transfer_envelope(
        report_bytes=data,
        envelope=envelope,
        secret_key=secret_key,
        expected_case_id=args.expected_case_id,
        max_age_seconds=args.max_age_seconds,
        require_hmac=args.require_hmac,
    )
    print(json.dumps({"verified": ok, "reasons": reasons}, indent=2, ensure_ascii=False))
    return 0 if ok else 3


def _cmd_export_fhir(args: argparse.Namespace) -> int:
    raw_json = _read_text_input(args.input)
    try:
        payload = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        print(f"ERROR: invalid JSON input ({exc.msg} at line {exc.lineno})", file=sys.stderr)
        return 1

    bundle = export_fhir_r4_bundle(payload)
    rendered = json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        _write_private_text(args.output, rendered)
    else:
        sys.stdout.write(rendered)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="handover-guard",
        description="Local zero-trust sanitizer, validator, and signed envelope tool for clinical/EMS handovers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_san = sub.add_parser("sanitize", help="Redact PHI/PII locally (fail-closed by default).")
    src_group = p_san.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--input", "-i", help="Path to raw UTF-8 note file, or '-' for stdin.")
    src_group.add_argument("--stdin", action="store_true", help="Read raw note from stdin (avoids writing PHI to disk).")
    p_san.add_argument("--output", "-o", help="Path to write sanitized text (default: stdout).")
    p_san.add_argument("--audit", help="Optional path to write privacy-safe JSON audit summary.")
    p_san.add_argument("--wrap", action="store_true", help="Wrap output in <nota_desidentificada> delimiters.")
    p_san.add_argument("--print-audit", action="store_true", help="Print privacy-safe JSON audit summary to stderr.")
    p_san.add_argument(
        "--allow-residual",
        action="store_true",
        help="Disable fail-closed blocking on residual warnings (NOT recommended).",
    )
    p_san.set_defaults(func=_cmd_sanitize)

    p_val = sub.add_parser("validate", help="Validate structured JSON handover payload.")
    p_val.add_argument("--input", "-i", required=True, help="Path to JSON handover file, or '-' for stdin.")
    p_val.set_defaults(func=_cmd_validate)

    p_seal = sub.add_parser("seal", help="Generate SHA-256 or HMAC-SHA256 digest for a report.")
    p_seal.add_argument("--input", "-i", required=True, help="Path to report file.")
    p_seal.add_argument("--mode", choices=("auto", "sha256", "hmac"), default="auto")
    p_seal.set_defaults(func=_cmd_seal)

    p_ver = sub.add_parser("verify", help="Verify SHA-256 or HMAC-SHA256 digest of a report.")
    p_ver.add_argument("--input", "-i", required=True, help="Path to report file.")
    p_ver.add_argument("--digest", "-d", required=True, help="Expected hex digest/tag.")
    p_ver.add_argument("--mode", choices=("auto", "sha256", "hmac"), default="auto")
    p_ver.set_defaults(func=_cmd_verify)

    p_es = sub.add_parser("envelope-seal", help="Create canonical transfer envelope bound to case metadata.")
    p_es.add_argument("--input", "-i", required=True, help="Path to report file.")
    p_es.add_argument("--output", "-o", help="Optional path to write envelope JSON (default: stdout).")
    p_es.add_argument("--case-id", required=True, help="Ephemeral case ID (e.g. CASO-2026-0001).")
    p_es.add_argument("--report-type", required=True, choices=("atmist_mist", "sbar", "post_incident_fire_ems"))
    p_es.add_argument("--sender-role", default="EMS")
    p_es.add_argument("--receiver-role", default="URGENCIAS")
    p_es.add_argument("--require-hmac", action="store_true")
    p_es.set_defaults(func=_cmd_envelope_seal)

    p_ev = sub.add_parser("envelope-verify", help="Verify canonical transfer envelope and optional replay window.")
    p_ev.add_argument("--input", "-i", required=True, help="Path to report file.")
    p_ev.add_argument("--envelope", "-e", required=True, help="Path to envelope JSON file.")
    p_ev.add_argument("--expected-case-id", help="Optional case ID expected by receiver.")
    p_ev.add_argument("--max-age-seconds", type=int, help="Optional maximum envelope age in seconds.")
    p_ev.add_argument("--require-hmac", action="store_true")
    p_ev.set_defaults(func=_cmd_envelope_verify)

    p_fhir = sub.add_parser(
        "export-fhir",
        help="Validate and export handover JSON as a de-identified HL7 FHIR R4 Bundle.",
    )
    p_fhir.add_argument("--input", "-i", required=True, help="Path to JSON handover file, or '-' for stdin.")
    p_fhir.add_argument("--output", "-o", help="Optional path to write FHIR Bundle JSON (default: stdout).")
    p_fhir.set_defaults(func=_cmd_export_fhir)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"ERROR: file not found ({exc.filename})", file=sys.stderr)
        return 1
    except PermissionError:
        print("ERROR: permission denied accessing input or output file.", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print("ERROR: input file must be valid UTF-8 text.", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
