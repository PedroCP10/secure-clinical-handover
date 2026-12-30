"""Deterministic HL7 FHIR R4 Bundle exporter for validated, de-identified handovers.

Safety & interoperability:
- Always runs `validate_handover_payload()` first and refuses to export invalid or unredacted data.
- Creates a strictly de-identified Patient placeholder (ephemeral case_id only; NO name/DOB/address).
- Uses standard LOINC and UCUM codes (incl. BP panel 85354-9 with systolic 8480-6 / diastolic 8462-4).
- Does NOT fabricate AllergyIntolerance resources when allergies is [PENDIENTE] or unknown.
- Zero external dependencies (stdlib-only).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .validator import validate_handover_payload

LOINC_SYSTEM = "http://loinc.org"
UCUM_SYSTEM = "http://unitsofmeasure.org"
OBS_CATEGORY_SYSTEM = "http://terminology.hl7.org/CodeSystem/observation-category"
CASE_ID_SYSTEM = "urn:handover-guard:case-id"

_SCALAR_OBS_MAP: dict[str, tuple[str, str, str, str]] = {
    # key: (loinc_code, display, ucum_unit, ucum_code)
    "heart_rate_bpm": ("8867-4", "Heart rate", "/min", "/min"),
    "respiratory_rate_rpm": ("9279-1", "Respiratory rate", "/min", "/min"),
    "spo2_pct": ("59408-5", "Oxygen saturation in Arterial blood by Pulse oximetry", "%", "%"),
    "temperature_c": ("8310-5", "Body temperature", "Cel", "Cel"),
    "glasgow": ("9269-2", "Glasgow coma score total", "{score}", "{score}"),
    "pain_score_0_10": ("72514-3", "Pain severity - 0-10 verbal numeric rating", "{score}", "{score}"),
    "glucose_mg_dl": ("2339-0", "Glucose [Mass/volume] in Blood", "mg/dL", "mg/dL"),
}

_PENDING_MARKERS = ("[PENDIENTE]", "[NO EVALUADO]", "[DESCONOCIDO]")


def _is_pending(text: str | None) -> bool:
    if not text:
        return True
    upper = text.strip().upper()
    return any(m in upper for m in _PENDING_MARKERS)


def _new_urn() -> str:
    return f"urn:uuid:{uuid.uuid4()}"


def _vital_category() -> list[dict[str, Any]]:
    return [
        {
            "coding": [
                {
                    "system": OBS_CATEGORY_SYSTEM,
                    "code": "vital-signs",
                    "display": "Vital Signs",
                }
            ]
        }
    ]


def _make_scalar_observation(
    patient_ref: str,
    code: str,
    display: str,
    value: int | float,
    unit: str,
    ucum_code: str,
    effective_note: str | None = None,
    extra_note: str | None = None,
) -> dict[str, Any]:
    obs: dict[str, Any] = {
        "resourceType": "Observation",
        "status": "final",
        "category": _vital_category(),
        "code": {"coding": [{"system": LOINC_SYSTEM, "code": code, "display": display}]},
        "subject": {"reference": patient_ref},
        "valueQuantity": {
            "value": value,
            "unit": unit,
            "system": UCUM_SYSTEM,
            "code": ucum_code,
        },
    }
    notes: list[dict[str, str]] = []
    if effective_note:
        notes.append({"text": f"Hora observada (HH:MM): {effective_note}"})
    if extra_note:
        notes.append({"text": extra_note})
    if notes:
        obs["note"] = notes
    return obs


def _make_bp_panel_observation(
    patient_ref: str,
    systolic: int | float,
    diastolic: int | float,
    effective_note: str | None = None,
) -> dict[str, Any]:
    obs: dict[str, Any] = {
        "resourceType": "Observation",
        "status": "final",
        "category": _vital_category(),
        "code": {
            "coding": [
                {"system": LOINC_SYSTEM, "code": "85354-9", "display": "Blood pressure panel"}
            ]
        },
        "subject": {"reference": patient_ref},
        "component": [
            {
                "code": {
                    "coding": [
                        {
                            "system": LOINC_SYSTEM,
                            "code": "8480-6",
                            "display": "Systolic blood pressure",
                        }
                    ]
                },
                "valueQuantity": {
                    "value": systolic,
                    "unit": "mmHg",
                    "system": UCUM_SYSTEM,
                    "code": "mm[Hg]",
                },
            },
            {
                "code": {
                    "coding": [
                        {
                            "system": LOINC_SYSTEM,
                            "code": "8462-4",
                            "display": "Diastolic blood pressure",
                        }
                    ]
                },
                "valueQuantity": {
                    "value": diastolic,
                    "unit": "mmHg",
                    "system": UCUM_SYSTEM,
                    "code": "mm[Hg]",
                },
            },
        ],
    }
    if effective_note:
        obs["note"] = [{"text": f"Hora observada (HH:MM): {effective_note}"}]
    return obs


def export_fhir_r4_bundle(
    payload: dict[str, Any],
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Validate and export a handover payload as a de-identified HL7 FHIR R4 Bundle."""
    validation = validate_handover_payload(payload)
    if not validation.valid:
        raise ValueError(
            "Cannot export invalid handover payload to FHIR R4: "
            + "; ".join(validation.errors)
        )

    case_id = str(payload["case_id"])
    report_type = str(payload["report_type"])
    timestamp = generated_at_utc or datetime.now(timezone.utc).isoformat()
    patient_urn = _new_urn()

    entries: list[dict[str, Any]] = []

    # 1. Strictly de-identified Patient placeholder (ephemeral case_id ONLY).
    patient_resource: dict[str, Any] = {
        "resourceType": "Patient",
        "identifier": [{"system": CASE_ID_SYSTEM, "value": case_id}],
        "meta": {
            "security": [
                {
                    "system": "http://terminology.hl7.org/CodeSystem/v3-ObservationValue",
                    "code": "PSEUDED",
                    "display": "pseudonymized",
                }
            ]
        },
    }
    entries.append({"fullUrl": patient_urn, "resource": patient_resource})

    # 2. Body weight Observation (if provided).
    weight_kg = payload.get("weight_kg")
    if isinstance(weight_kg, (int, float)) and not isinstance(weight_kg, bool):
        entries.append(
            {
                "fullUrl": _new_urn(),
                "resource": _make_scalar_observation(
                    patient_urn, "29463-7", "Body weight", weight_kg, "kg", "kg"
                ),
            }
        )

    # 3. Vital signs Observations (prefer vitals_history[] series; fallback to single vitals snapshot).
    snapshots: list[dict[str, Any]] = []
    if isinstance(payload.get("vitals_history"), list) and payload["vitals_history"]:
        snapshots = payload["vitals_history"]
    elif isinstance(payload.get("vitals"), dict):
        snapshots = [payload["vitals"]]

    for snap in snapshots:
        t_note = snap.get("time_hhmm") if isinstance(snap.get("time_hhmm"), str) else None
        spo2_ctx = snap.get("spo2_context") if isinstance(snap.get("spo2_context"), str) else None

        for key, (loinc, display, unit, ucum) in _SCALAR_OBS_MAP.items():
            val = snap.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                extra = f"Contexto O2: {spo2_ctx}" if (key == "spo2_pct" and spo2_ctx) else None
                entries.append(
                    {
                        "fullUrl": _new_urn(),
                        "resource": _make_scalar_observation(
                            patient_urn, loinc, display, val, unit, ucum, t_note, extra
                        ),
                    }
                )

        sbp = snap.get("systolic_bp_mmhg")
        dbp = snap.get("diastolic_bp_mmhg")
        if (
            isinstance(sbp, (int, float))
            and not isinstance(sbp, bool)
            and isinstance(dbp, (int, float))
            and not isinstance(dbp, bool)
        ):
            entries.append(
                {
                    "fullUrl": _new_urn(),
                    "resource": _make_bp_panel_observation(patient_urn, sbp, dbp, t_note),
                }
            )

    # 4. AllergyIntolerance ONLY when explicitly known (never fabricate when [PENDIENTE]).
    allergies_raw = payload.get("allergies")
    allergy_pending = _is_pending(allergies_raw if isinstance(allergies_raw, str) else None)
    if isinstance(allergies_raw, str) and not allergy_pending:
        entries.append(
            {
                "fullUrl": _new_urn(),
                "resource": {
                    "resourceType": "AllergyIntolerance",
                    "clinicalStatus": {
                        "coding": [
                            {
                                "system": "http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical",
                                "code": "active",
                            }
                        ]
                    },
                    "patient": {"reference": patient_urn},
                    "code": {"text": allergies_raw.strip()},
                },
            }
        )

    # 5. Communication resource capturing handover payload & review status.
    comm_payload: list[dict[str, str]] = []
    content = payload.get("content", {})
    if isinstance(content, dict):
        for k, v in content.items():
            comm_payload.append({"contentString": f"{k}: {v}"})

    comm_notes: list[dict[str, str]] = [
        {"text": f"report_type={report_type}; human_review_confirmed={payload['human_review_confirmed']}"}
    ]
    if payload.get("priority"):
        comm_notes.append({"text": f"priority={payload['priority']}"})
    if allergy_pending:
        comm_notes.append({"text": "allergies=[PENDIENTE] (no AllergyIntolerance resource emitted)"})
    for warn in validation.warnings:
        comm_notes.append({"text": f"validation_warning={warn}"})

    entries.append(
        {
            "fullUrl": _new_urn(),
            "resource": {
                "resourceType": "Communication",
                "status": "completed",
                "subject": {"reference": patient_urn},
                "sent": timestamp,
                "category": [{"text": f"clinical-handover:{report_type}"}],
                "payload": comm_payload,
                "note": comm_notes,
            },
        }
    )

    return {
        "resourceType": "Bundle",
        "type": "collection",
        "timestamp": timestamp,
        "meta": {
            "tag": [
                {
                    "system": "urn:handover-guard:meta",
                    "code": "deidentified-export",
                    "display": "De-identified handover export (not legal EHR replacement)",
                }
            ]
        },
        "entry": entries,
    }
