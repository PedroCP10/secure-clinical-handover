import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from handover_guard.fhir_export import export_fhir_r4_bundle


class TestFHIRExport(unittest.TestCase):
    def _load_sample(self) -> dict:
        path = (
            Path(__file__).resolve().parents[1]
            / "examples"
            / "atmist_handover_synthetic.json"
        )
        return json.loads(path.read_text(encoding="utf-8"))

    def test_exports_deidentified_bundle_with_loinc_and_bp_panel(self) -> None:
        sample = self._load_sample()
        bundle = export_fhir_r4_bundle(sample, generated_at_utc="2026-12-30T18:00:00+00:00")

        self.assertEqual(bundle["resourceType"], "Bundle")
        self.assertEqual(bundle["type"], "collection")

        resources = [e["resource"] for e in bundle["entry"]]
        types = [r["resourceType"] for r in resources]
        self.assertIn("Patient", types)
        self.assertIn("Communication", types)
        self.assertIn("Observation", types)
        # Allergies in sample is [PENDIENTE] -> must NOT fabricate AllergyIntolerance!
        self.assertNotIn("AllergyIntolerance", types)

        patient = next(r for r in resources if r["resourceType"] == "Patient")
        self.assertEqual(patient["identifier"][0]["value"], "CASO-2026-0001")
        self.assertNotIn("name", patient)
        self.assertNotIn("birthDate", patient)
        self.assertNotIn("address", patient)
        self.assertNotIn("telecom", patient)

        observations = [r for r in resources if r["resourceType"] == "Observation"]
        codes = {o["code"]["coding"][0]["code"] for o in observations}
        self.assertIn("8867-4", codes)   # HR
        self.assertIn("59408-5", codes)  # SpO2
        self.assertIn("85354-9", codes)  # BP panel
        self.assertIn("29463-7", codes)  # Weight

        bp_panels = [o for o in observations if o["code"]["coding"][0]["code"] == "85354-9"]
        self.assertEqual(len(bp_panels), 2)  # Two snapshots in vitals_history[]
        comp_codes = {c["code"]["coding"][0]["code"] for c in bp_panels[0]["component"]}
        self.assertEqual(comp_codes, {"8480-6", "8462-4"})

    def test_emits_allergy_intolerance_only_when_known(self) -> None:
        sample = self._load_sample()
        sample["allergies"] = "Penicilina (urticaria)"
        bundle = export_fhir_r4_bundle(sample)
        allergies = [
            e["resource"]
            for e in bundle["entry"]
            if e["resource"]["resourceType"] == "AllergyIntolerance"
        ]
        self.assertEqual(len(allergies), 1)
        self.assertEqual(allergies[0]["code"]["text"], "Penicilina (urticaria)")

    def test_refuses_export_when_unredacted_phi_present(self) -> None:
        sample = self._load_sample()
        sample["content"]["mechanism_or_complaint"] = "Paciente: Juan Pérez Prueba, DNI: 12345678"
        with self.assertRaises(ValueError) as ctx:
            export_fhir_r4_bundle(sample)
        self.assertIn("unredacted_phi_detected", str(ctx.exception))
        self.assertNotIn("Juan Pérez Prueba", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
