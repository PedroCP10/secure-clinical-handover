"""Deterministic validation and cryptographic integrity helpers for handovers (v0.2.0).

Enforces schema parity with schemas/handover.schema.json (stdlib-only):
- Strict type safety (never crashes on malformed/unhashable JSON).
- additionalProperties=false enforcement on root, vitals, vitals_history[], and integrity.
- case_id pattern, priority enum, integer checks on Glasgow/pain/glucose, finite floats (rejects NaN/Inf).
- Cardiac arrest (PCR) awareness on 0/0 blood pressure when HR == 0.
- Full PHI scan across string values, numeric values (outside validated clinical metrics), and dict keys.
- Signed transfer envelopes binding case_id, report_type, roles, timestamp, rules_version, and digest
  to mitigate replay and cross-case substitution attacks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .sanitizer import RULES_VERSION, sanitize_text

VALID_REPORT_TYPES = frozenset({"atmist_mist", "sbar", "post_incident_fire_ems"})
VALID_PRIORITIES = frozenset({"ROJO", "AMARILLO", "VERDE", "NEGRO", "PENDIENTE"})
VALID_INTEGRITY_ALGOS = frozenset({"SHA-256", "HMAC-SHA256"})

CASE_ID_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9_-]{3,31}$")
HEX64_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
HHMM_PATTERN = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")

ALLOWED_ROOT_KEYS = frozenset(
    {
        "case_id",
        "report_type",
        "priority",
        "human_review_confirmed",
        "allergies",
        "weight_kg",
        "vitals",
        "vitals_history",
        "content",
        "integrity",
    }
)

ALLOWED_VITAL_KEYS = frozenset(
    {
        "time_hhmm",
        "heart_rate_bpm",
        "respiratory_rate_rpm",
        "spo2_pct",
        "spo2_context",
        "systolic_bp_mmhg",
        "diastolic_bp_mmhg",
        "temperature_c",
        "glasgow",
        "pain_score_0_10",
        "glucose_mg_dl",
        "pupils_and_perfusion",
    }
)

INTEGER_VITAL_KEYS = frozenset({"glasgow", "pain_score_0_10", "glucose_mg_dl"})

ALLOWED_INTEGRITY_KEYS = frozenset({"algorithm", "digest"})

REQUIRED_FIELDS_BY_TYPE: dict[str, tuple[str, ...]] = {
    "atmist_mist": (
        "age_band",
        "time_of_incident",
        "mechanism_or_complaint",
        "injuries_or_findings",
        "signs_vitals",
        "treatments",
    ),
    "sbar": (
        "situation",
        "background",
        "assessment",
        "recommendation",
    ),
    "post_incident_fire_ems": (
        "incident_type",
        "times",
        "resources_assigned",
        "actions_taken",
        "hazards_and_safety",
        "handover_or_pending",
    ),
}

# Coarse physiological sanity limits (NOT diagnostic thresholds).
VITAL_BOUNDS: dict[str, tuple[float, float]] = {
    "heart_rate_bpm": (0, 300),
    "respiratory_rate_rpm": (0, 80),
    "spo2_pct": (0, 100),
    "systolic_bp_mmhg": (0, 320),
    "diastolic_bp_mmhg": (0, 220),
    "temperature_c": (20.0, 45.0),
    "glasgow": (3, 15),
    "pain_score_0_10": (0, 10),
    "glucose_mg_dl": (0, 1500),
}


@dataclass
class ValidationReport:
    """Deterministic validation result for a structured handover payload."""

    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    pending_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "schema": "handover-guard-validation/v2",
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "pending_fields": list(self.pending_fields),
        }


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_explicit_placeholder(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    upper = value.strip().upper()
    return "[PENDIENTE]" in upper or "[NO EVALUADO]" in upper or "[DESCONOCIDO]" in upper


def _collect_phi_scan_targets(obj: Any, prefix: str = "", skip_numeric_keys: frozenset[str] = frozenset()) -> list[tuple[str, str]]:
    """Collect all strings, dict keys, and non-vital numeric values for PHI scanning."""
    targets: list[tuple[str, str]] = []
    if isinstance(obj, str):
        targets.append((prefix, obj))
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        key_leaf = prefix.rsplit(".", 1)[-1].split("[", 1)[0]
        if key_leaf not in skip_numeric_keys:
            targets.append((prefix, str(obj)))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            path = f"{prefix}.{key_str}" if prefix else key_str
            # Scan dictionary key names themselves (prevents email/ID hidden in keys).
            targets.append((f"{path}<key>", key_str))
            targets.extend(_collect_phi_scan_targets(v, path, skip_numeric_keys))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            targets.extend(_collect_phi_scan_targets(item, f"{prefix}[{idx}]", skip_numeric_keys))
    return targets


def _validate_vitals_object(
    vitals: Any,
    label: str,
    errors: list[str],
    warnings: list[str],
    require_time: bool = False,
) -> None:
    if not isinstance(vitals, dict):
        errors.append(f"invalid_field_type: {label} (must be object)")
        return

    extra_keys = sorted(set(vitals.keys()) - ALLOWED_VITAL_KEYS)
    if extra_keys:
        errors.append(f"unexpected_properties: {label} ({','.join(extra_keys)})")

    if "time_hhmm" in vitals and vitals["time_hhmm"] is not None:
        tval = vitals["time_hhmm"]
        if not isinstance(tval, str) or not HHMM_PATTERN.match(tval):
            errors.append(f"invalid_time_format: {label}.time_hhmm (expected HH:MM)")
    elif require_time:
        errors.append(f"missing_required_field: {label}.time_hhmm")

    for str_opt in ("spo2_context", "pupils_and_perfusion"):
        if str_opt in vitals and vitals[str_opt] is not None and not isinstance(vitals[str_opt], str):
            errors.append(f"invalid_vital_type: {label}.{str_opt} (must be string)")

    for key, (low, high) in VITAL_BOUNDS.items():
        if key not in vitals or vitals[key] is None:
            continue
        val = vitals[key]
        if key in INTEGER_VITAL_KEYS:
            if not _is_strict_int(val):
                errors.append(f"invalid_vital_type: {label}.{key} (must be integer)")
                continue
        else:
            if not _is_number(val) or not math.isfinite(val):
                errors.append(f"invalid_vital_value: {label}.{key} (must be finite number)")
                continue

        if val < low or val > high:
            errors.append(f"out_of_bounds_vital: {label}.{key} outside [{low}, {high}]")

    sbp = vitals.get("systolic_bp_mmhg")
    dbp = vitals.get("diastolic_bp_mmhg")
    hr = vitals.get("heart_rate_bpm")
    if _is_number(sbp) and _is_number(dbp) and math.isfinite(sbp) and math.isfinite(dbp):
        if sbp == 0 and dbp == 0 and (hr == 0 or hr is None):
            warnings.append(f"pcr_zero_bp_detected: {label} (confirm absence of pulse / RCP context)")
        elif sbp <= dbp:
            errors.append(f"implausible_blood_pressure: {label} (systolic_must_exceed_diastolic)")


def validate_handover_payload(payload: Any) -> ValidationReport:
    """Validate a structured handover JSON object without logging raw PHI."""
    errors: list[str] = []
    warnings: list[str] = []
    pending_fields: list[str] = []

    if not isinstance(payload, dict):
        return ValidationReport(valid=False, errors=["payload_must_be_json_object"])

    # Enforce root additionalProperties=false.
    extra_root = sorted(set(payload.keys()) - ALLOWED_ROOT_KEYS)
    if extra_root:
        errors.append(f"unexpected_properties: root ({','.join(extra_root)})")

    report_type = payload.get("report_type")
    if not isinstance(report_type, str) or report_type not in VALID_REPORT_TYPES:
        errors.append(
            f"invalid_report_type: expected one of {sorted(VALID_REPORT_TYPES)}"
        )
        report_type_valid: str | None = None
    else:
        report_type_valid = report_type

    case_id = payload.get("case_id")
    if not isinstance(case_id, str) or not CASE_ID_PATTERN.match(case_id):
        errors.append(
            "invalid_case_id: must match ^[A-Z0-9][A-Z0-9_-]{3,31}$"
        )

    if "priority" in payload and payload["priority"] is not None:
        prio = payload["priority"]
        if not isinstance(prio, str) or prio not in VALID_PRIORITIES:
            errors.append(f"invalid_priority: expected one of {sorted(VALID_PRIORITIES)}")

    if "allergies" in payload and payload["allergies"] is not None:
        if not isinstance(payload["allergies"], str):
            errors.append("invalid_field_type: allergies (must be string)")
        elif _is_explicit_placeholder(payload["allergies"]):
            pending_fields.append("allergies")

    if "weight_kg" in payload and payload["weight_kg"] is not None:
        w = payload["weight_kg"]
        if not _is_number(w) or not math.isfinite(w) or w <= 0 or w > 400:
            errors.append("out_of_bounds_field: weight_kg outside (0, 400]")

    human_review = payload.get("human_review_confirmed")
    if not isinstance(human_review, bool):
        errors.append("missing_or_invalid_field: human_review_confirmed (must be boolean)")
    elif human_review is not True:
        warnings.append("human_review_not_confirmed")

    content = payload.get("content")
    if not isinstance(content, dict):
        errors.append("missing_required_field: content (must be object)")
        content = {}

    if report_type_valid is not None:
        for req_field in REQUIRED_FIELDS_BY_TYPE[report_type_valid]:
            if req_field not in content or content[req_field] in (None, "", []):
                errors.append(f"missing_required_field: content.{req_field}")
            elif _is_explicit_placeholder(content[req_field]):
                pending_fields.append(f"content.{req_field}")

    if "vitals" in payload and payload["vitals"] is not None:
        _validate_vitals_object(payload["vitals"], "vitals", errors, warnings, require_time=False)

    if "vitals_history" in payload and payload["vitals_history"] is not None:
        vh = payload["vitals_history"]
        if not isinstance(vh, list):
            errors.append("invalid_field_type: vitals_history (must be array)")
        else:
            for idx, entry in enumerate(vh):
                _validate_vitals_object(
                    entry, f"vitals_history[{idx}]", errors, warnings, require_time=True
                )

    if "integrity" in payload and payload["integrity"] is not None:
        integ = payload["integrity"]
        if not isinstance(integ, dict):
            errors.append("invalid_field_type: integrity (must be object)")
        else:
            extra_int = sorted(set(integ.keys()) - ALLOWED_INTEGRITY_KEYS)
            if extra_int:
                errors.append(f"unexpected_properties: integrity ({','.join(extra_int)})")
            algo = integ.get("algorithm")
            digest = integ.get("digest")
            if not isinstance(algo, str) or algo not in VALID_INTEGRITY_ALGOS:
                errors.append(f"invalid_integrity_algorithm: expected {sorted(VALID_INTEGRITY_ALGOS)}")
            if not isinstance(digest, str) or not HEX64_PATTERN.match(digest):
                errors.append("invalid_integrity_digest: expected 64 hex characters")

    # Privacy hygiene scan across strings, dict keys, and non-clinical numeric values.
    safe_numeric_keys = frozenset(VITAL_BOUNDS.keys()) | {"weight_kg"}
    for path, value_str in _collect_phi_scan_targets(payload, skip_numeric_keys=safe_numeric_keys):
        if not value_str.strip():
            continue
        san_result = sanitize_text(value_str, strict=True)
        if san_result.total_redactions > 0:
            cats = ",".join(sorted(san_result.redactions_by_category.keys()))
            errors.append(f"unredacted_phi_detected: {path} ({cats})")
        elif san_result.blocked:
            warns = ",".join(san_result.residual_warnings)
            errors.append(f"residual_identifier_risk: {path} ({warns})")

    return ValidationReport(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        pending_fields=pending_fields,
    )


def compute_digest(data: bytes) -> str:
    """Compute SHA-256 hex digest of report bytes for integrity verification."""
    return hashlib.sha256(data).hexdigest()


def verify_digest(data: bytes, expected_hex: str) -> bool:
    """Constant-time verification of a SHA-256 hex digest."""
    actual = compute_digest(data)
    return hmac.compare_digest(actual.lower(), expected_hex.strip().lower())


def compute_hmac(data: bytes, secret_key: bytes) -> str:
    """Compute HMAC-SHA256 hex tag for authenticated integrity across transfer."""
    if not secret_key:
        raise ValueError("secret_key must not be empty")
    return hmac.new(secret_key, data, hashlib.sha256).hexdigest()


def verify_hmac(data: bytes, secret_key: bytes, expected_hex: str) -> bool:
    """Constant-time verification of an HMAC-SHA256 hex tag."""
    actual = compute_hmac(data, secret_key)
    return hmac.compare_digest(actual.lower(), expected_hex.strip().lower())


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def create_transfer_envelope(
    report_bytes: bytes,
    case_id: str,
    report_type: str,
    sender_role: str = "EMS",
    receiver_role: str = "URGENCIAS",
    secret_key: bytes | None = None,
    issued_at_utc: str | None = None,
) -> dict[str, Any]:
    """Create a canonical integrity envelope binding report hash with case metadata."""
    if not CASE_ID_PATTERN.match(case_id):
        raise ValueError("invalid case_id format (expected ^[A-Z0-9][A-Z0-9_-]{3,31}$)")
    if report_type not in VALID_REPORT_TYPES:
        raise ValueError(f"invalid report_type (expected one of {sorted(VALID_REPORT_TYPES)})")

    envelope: dict[str, Any] = {
        "schema": "handover-guard-envelope/v1",
        "case_id": case_id,
        "report_type": report_type,
        "sender_role": sender_role,
        "receiver_role": receiver_role,
        "issued_at_utc": issued_at_utc or datetime.now(timezone.utc).isoformat(),
        "rules_version": RULES_VERSION,
        "report_sha256": compute_digest(report_bytes),
    }
    if secret_key:
        envelope["signature_algorithm"] = "HMAC-SHA256"
        envelope["signature"] = compute_hmac(_canonical_json_bytes(envelope), secret_key)
    else:
        envelope["signature_algorithm"] = "NONE"
    return envelope


def verify_transfer_envelope(
    report_bytes: bytes,
    envelope: dict[str, Any],
    secret_key: bytes | None = None,
    expected_case_id: str | None = None,
    max_age_seconds: int | None = None,
    require_hmac: bool = False,
) -> tuple[bool, list[str]]:
    """Verify report bytes and metadata binding against a transfer envelope."""
    reasons: list[str] = []
    if not isinstance(envelope, dict) or envelope.get("schema") != "handover-guard-envelope/v1":
        return False, ["invalid_envelope_schema"]

    case_id = envelope.get("case_id")
    if expected_case_id is not None and case_id != expected_case_id:
        reasons.append("case_id_mismatch")

    expected_sha = envelope.get("report_sha256")
    if not isinstance(expected_sha, str) or not verify_digest(report_bytes, expected_sha):
        reasons.append("report_digest_mismatch")

    sig_algo = envelope.get("signature_algorithm")
    if require_hmac and sig_algo != "HMAC-SHA256":
        reasons.append("hmac_signature_required")
    elif sig_algo == "HMAC-SHA256":
        if not secret_key:
            reasons.append("missing_hmac_secret_key")
        else:
            sig = envelope.get("signature")
            unsigned_copy = {k: v for k, v in envelope.items() if k != "signature"}
            if not isinstance(sig, str) or not verify_hmac(
                _canonical_json_bytes(unsigned_copy), secret_key, sig
            ):
                reasons.append("invalid_hmac_signature")

    if max_age_seconds is not None:
        issued_raw = envelope.get("issued_at_utc")
        try:
            issued_dt = datetime.fromisoformat(str(issued_raw))
            if issued_dt.tzinfo is None:
                issued_dt = issued_dt.replace(tzinfo=timezone.utc)
            age = (datetime.now(timezone.utc) - issued_dt).total_seconds()
            if age > max_age_seconds or age < -300:
                reasons.append("envelope_timestamp_out_of_window")
        except (ValueError, TypeError):
            reasons.append("invalid_issued_at_utc")

    return len(reasons) == 0, reasons
