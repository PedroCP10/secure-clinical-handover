import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from handover_guard.validator import (
    compute_digest,
    compute_hmac,
    validate_handover_payload,
    verify_digest,
    verify_hmac,
)


class TestValidator(unittest.TestCase):
    def _valid_atmist(self) -> dict:
        return {
            "case_id": "CASO-2026-0001",
            "report_type": "atmist_mist",
            "priority": "AMARILLO",
            "human_review_confirmed": True,
            "vitals": {
                "heart_rate_bpm": 104,
                "respiratory_rate_rpm": 22,
                "spo2_pct": 94,
                "systolic_bp_mmhg": 150,
                "diastolic_bp_mmhg": 92,
                "temperature_c": 36.8,
                "glasgow": 15,
                "pain_score_0_10": 7,
            },
            "content": {
                "age_band": "40-49 años",
                "time_of_incident": "14:15",
                "mechanism_or_complaint": "Dolor torácico opresivo",
                "injuries_or_findings": "[PENDIENTE]",
                "signs_vitals": "FC 104, PA 150/92, SpO2 94%",
                "treatments": "Oxígeno cánula nasal 2 L/min",
            },
        }

    def test_valid_payload_passes_and_tracks_pending_fields(self) -> None:
        report = validate_handover_payload(self._valid_atmist())
        self.assertTrue(report.valid, msg=report.errors)
        self.assertEqual(report.errors, [])
        self.assertIn("content.injuries_or_findings", report.pending_fields)

    def test_flags_implausible_vitals(self) -> None:
        payload = self._valid_atmist()
        payload["vitals"]["spo2_pct"] = 105
        payload["vitals"]["glasgow"] = 2
        payload["vitals"]["systolic_bp_mmhg"] = 80
        payload["vitals"]["diastolic_bp_mmhg"] = 90
        report = validate_handover_payload(payload)
        self.assertFalse(report.valid)
        joined = " ".join(report.errors)
        self.assertIn("out_of_bounds_vital: vitals.spo2_pct", joined)
        self.assertIn("out_of_bounds_vital: vitals.glasgow", joined)
        self.assertIn("implausible_blood_pressure", joined)

    def test_blocks_unredacted_phi_inside_json(self) -> None:
        payload = self._valid_atmist()
        payload["content"]["mechanism_or_complaint"] = "Paciente: Juan Pérez Prueba, DNI: 12345678"
        report = validate_handover_payload(payload)
        self.assertFalse(report.valid)
        joined = " ".join(report.errors)
        self.assertIn("unredacted_phi_detected", joined)
        self.assertNotIn("Juan Pérez Prueba", joined)
        self.assertNotIn("12345678", joined)

    def test_warns_when_human_review_not_confirmed(self) -> None:
        payload = self._valid_atmist()
        payload["human_review_confirmed"] = False
        report = validate_handover_payload(payload)
        self.assertTrue(report.valid)
        self.assertIn("human_review_not_confirmed", report.warnings)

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


if __name__ == "__main__":
    unittest.main()
