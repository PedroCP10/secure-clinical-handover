"""Deterministic validation and cryptographic integrity helpers for handovers.

Validates:
- Structural completeness (fields present or explicitly marked [PENDIENTE] / [NO EVALUADO]).
- Physiological sanity bounds on numeric vital signs (flags corrupted/implausible values).
- Privacy hygiene (ensures no unredacted PHI patterns exist inside structured payloads).
- Transfer integrity via SHA-256 digest and optional HMAC-SHA256 authentication.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Any

from .sanitizer import sanitize_text

VALID_REPORT_TYPES = frozenset({"atmist_mist", "sbar", "post_incident_fire_ems"})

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
            "schema": "handover-guard-validation/v1",
            "valid": self.valid,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "pending_fields": list(self.pending_fields),
        }


def _collect_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    if isinstance(obj, str):
        items.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            items.extend(_collect_strings(v, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            items.extend(_collect_strings(item, f"{prefix}[{idx}]"))
    return items


def _is_explicit_placeholder(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    upper = value.strip().upper()
    return "[PENDIENTE]" in upper or "[NO EVALUADO]" in upper or "[DESCONOCIDO]" in upper


def validate_handover_payload(payload: dict[str, Any]) -> ValidationReport:
    """Validate a structured handover JSON object without logging raw PHI."""
    errors: list[str] = []
    warnings: list[str] = []
    pending_fields: list[str] = []

    if not isinstance(payload, dict):
        return ValidationReport(valid=False, errors=["payload_must_be_json_object"])

    report_type = payload.get("report_type")
    if report_type not in VALID_REPORT_TYPES:
        errors.append(
            f"invalid_report_type: expected one of {sorted(VALID_REPORT_TYPES)}"
        )

    case_id = payload.get("case_id")
    if not isinstance(case_id, str) or not case_id.strip():
        errors.append("missing_required_field: case_id")

    human_review = payload.get("human_review_confirmed")
    if human_review is not True:
        warnings.append("human_review_not_confirmed")

    content = payload.get("content")
    if not isinstance(content, dict):
        errors.append("missing_required_field: content (must be object)")
        content = {}

    if isinstance(report_type, str) and report_type in REQUIRED_FIELDS_BY_TYPE:
        for req_field in REQUIRED_FIELDS_BY_TYPE[report_type]:
            if req_field not in content or content[req_field] in (None, "", []):
                errors.append(f"missing_required_field: content.{req_field}")
            elif _is_explicit_placeholder(content[req_field]):
                pending_fields.append(f"content.{req_field}")

    # Validate optional numeric vitals if provided
    vitals = payload.get("vitals")
    if vitals is not None:
        if not isinstance(vitals, dict):
            errors.append("invalid_field_type: vitals (must be object)")
        else:
            for key, (low, high) in VITAL_BOUNDS.items():
                if key not in vitals or vitals[key] is None:
                    continue
                val = vitals[key]
                if isinstance(val, bool) or not isinstance(val, (int, float)):
                    errors.append(f"invalid_vital_type: vitals.{key}")
                    continue
                if val < low or val > high:
                    errors.append(
                        f"out_of_bounds_vital: vitals.{key} outside [{low}, {high}]"
                    )
            sbp = vitals.get("systolic_bp_mmhg")
            dbp = vitals.get("diastolic_bp_mmhg")
            if (
                isinstance(sbp, (int, float))
                and isinstance(dbp, (int, float))
                and not isinstance(sbp, bool)
                and not isinstance(dbp, bool)
                and sbp <= dbp
            ):
                errors.append("implausible_blood_pressure: systolic_must_exceed_diastolic")

    # Privacy hygiene pass over all string values (without echoing raw text!)
    for path, text_value in _collect_strings(payload):
        if not text_value.strip():
            continue
        san_result = sanitize_text(text_value, strict=True)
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
