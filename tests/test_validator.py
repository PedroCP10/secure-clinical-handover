import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from handover_guard.validator import (
    compute_digest,
    compute_hmac,
    create_transfer_envelope,
    validate_handover_payload,
    verify_digest,
    verify_hmac,
    verify_transfer_envelope,
)


class TestValidator(unittest.TestCase):
    def _valid_atmist(self) -> dict:
        return {
            "case_id": "CASO-2026-0001",
            "report_type": "atmist_mist",
            "priority": "AMARILLO",
            "human_review_confirmed": True,
            "allergies": "[PENDIENTE]",
            "weight_kg": 76.0,
            "vitals": {
                "time_hhmm": "14:30",
                "heart_rate_bpm": 104,
                "respiratory_rate_rpm": 22,
                "spo2_pct": 94,
                "spo2_context": "AA",
                "systolic_bp_mmhg": 150,
                "diastolic_bp_mmhg": 92,
                "temperature_c": 36.8,
                "glasgow": 15,
                "pain_score_0_10": 7,
                "glucose_mg_dl": 110,
            },
            "content": {
                "age_band": "40-49 años",
                "time_of_incident": "14:15",
                "mechanism_or_complaint": "Dolor torácico opresivo",
                "injuries_or_findings": "[PENDIENTE]",
                "signs_vitals": "FC 104, PA 150/92, SpO2 94% AA",
                "treatments": "Oxígeno cánula nasal 2 L/min",
            },
        }

    def test_valid_payload_passes_and_tracks_pending_fields(self) -> None:
        report = validate_handover_payload(self._valid_atmist())
        self.assertTrue(report.valid, msg=report.errors)
        self.assertIn("allergies", report.pending_fields)
        self.assertIn("content.injuries_or_findings", report.pending_fields)

    def test_rejects_extra_keys_bad_case_id_priority_and_integrity(self) -> None:
        payload = self._valid_atmist()
        payload["secret_patient_name"] = "Juan"
        payload["case_id"] = "a"
        payload["priority"] = "ULTRA"
        payload["integrity"] = {"algorithm": "MD5", "digest": "abc"}
        report = validate_handover_payload(payload)
        self.assertFalse(report.valid)
        joined = " ".join(report.errors)
        self.assertIn("unexpected_properties: root", joined)
        self.assertIn("invalid_case_id", joined)
        self.assertIn("invalid_priority", joined)
        self.assertIn("invalid_integrity_algorithm", joined)
        self.assertIn("invalid_integrity_digest", joined)

    def test_rejects_nan_infinity_and_float_glasgow(self) -> None:
        payload = self._valid_atmist()
        payload["vitals"]["spo2_pct"] = float("nan")
        payload["vitals"]["heart_rate_bpm"] = float("inf")
        payload["vitals"]["glasgow"] = 14.5
        payload["vitals"]["pain_score_0_10"] = 3.5
        report = validate_handover_payload(payload)
        self.assertFalse(report.valid)
        joined = " ".join(report.errors)
        self.assertIn("invalid_vital_value: vitals.spo2_pct", joined)
        self.assertIn("invalid_vital_value: vitals.heart_rate_bpm", joined)
        self.assertIn("invalid_vital_type: vitals.glasgow", joined)
        self.assertIn("invalid_vital_type: vitals.pain_score_0_10", joined)

    def test_handles_unhashable_report_type_without_crashing(self) -> None:
        payload = self._valid_atmist()
        payload["report_type"] = ["sbar"]
        report = validate_handover_payload(payload)
        self.assertFalse(report.valid)
        self.assertIn("invalid_report_type", " ".join(report.errors))

    def test_pcr_zero_bp_emits_warning_not_bogus_error(self) -> None:
        payload = self._valid_atmist()
        payload["vitals"]["heart_rate_bpm"] = 0
        payload["vitals"]["systolic_bp_mmhg"] = 0
        payload["vitals"]["diastolic_bp_mmhg"] = 0
        report = validate_handover_payload(payload)
        self.assertTrue(report.valid, msg=report.errors)
        self.assertIn("pcr_zero_bp_detected", " ".join(report.warnings))

    def test_blocks_numeric_and_key_phi_inside_json(self) -> None:
        payload = self._valid_atmist()
        payload["content"]["dni"] = 12345678
        payload["content"]["juan.perez@example.com"] = "ok"
        report = validate_handover_payload(payload)
        self.assertFalse(report.valid)
        joined = " ".join(report.errors)
        self.assertIn("residual_identifier_risk: content.dni", joined)
        self.assertIn("unredacted_phi_detected: content.juan.perez@example.com<key>", joined)

    def test_synthetic_example_json_is_valid(self) -> None:
        example_path = (
            Path(__file__).resolve().parents[1]
            / "examples"
            / "atmist_handover_synthetic.json"
        )
        payload = json.loads(example_path.read_text(encoding="utf-8"))
        report = validate_handover_payload(payload)
        self.assertTrue(report.valid, msg=report.errors)

    def test_digest_and_hmac_verification(self) -> None:
        data = b"CASO-2026-0001 clean handover payload"
        tampered = b"CASO-2026-0001 tampered handover payload"

        digest = compute_digest(data)
        self.assertTrue(verify_digest(data, digest))
        self.assertFalse(verify_digest(tampered, digest))

        key = b"unit-test-key-only"
        tag = compute_hmac(data, key)
        self.assertTrue(verify_hmac(data, key, tag))
        self.assertFalse(verify_hmac(tampered, key, tag))
        self.assertFalse(verify_hmac(data, b"wrong-key", tag))

    def test_transfer_envelope_binding_and_anti_replay(self) -> None:
        data = b"report body"
        key = b"unit-test-envelope-key"
        env = create_transfer_envelope(
            report_bytes=data,
            case_id="CASO-2026-0099",
            report_type="sbar",
            sender_role="EMS",
            receiver_role="UCI",
            secret_key=key,
        )
        ok, reasons = verify_transfer_envelope(
            data, env, secret_key=key, expected_case_id="CASO-2026-0099", max_age_seconds=60, require_hmac=True
        )
        self.assertTrue(ok, msg=reasons)

        # Wrong case_id rejected
        ok2, reasons2 = verify_transfer_envelope(data, env, secret_key=key, expected_case_id="CASO-2026-0100")
        self.assertFalse(ok2)
        self.assertIn("case_id_mismatch", reasons2)

        # Expired timestamp rejected
        old_time = (datetime.now(timezone.utc) - timedelta(hours=5)).isoformat()
        env_old = create_transfer_envelope(
            report_bytes=data,
            case_id="CASO-2026-0099",
            report_type="sbar",
            secret_key=key,
            issued_at_utc=old_time,
        )
        ok3, reasons3 = verify_transfer_envelope(data, env_old, secret_key=key, max_age_seconds=3600)
        self.assertFalse(ok3)
        self.assertIn("envelope_timestamp_out_of_window", reasons3)


if __name__ == "__main__":
    unittest.main()
