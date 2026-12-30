import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from handover_guard.calculators import (
    calculate_gcs,
    calculate_iv_drip,
    calculate_news2,
    calculate_parkland_burn,
    calculate_weight_based_dose,
)


class TestCalculators(unittest.TestCase):
    def test_gcs_normal_and_intubated(self) -> None:
        r_mild = calculate_gcs(4, 5, 6)
        self.assertEqual(r_mild["total"], 15)
        self.assertEqual(r_mild["severity_band"], "leve")

        r_severe = calculate_gcs(1, 2, 4)
        self.assertEqual(r_severe["total"], 7)
        self.assertEqual(r_severe["severity_band"], "grave")

        r_tubed = calculate_gcs(4, 1, 6, intubated=True)
        self.assertEqual(r_tubed["verbal"], "T")
        self.assertEqual(r_tubed["formatted"], "10T (E4 VT M6)")

        with self.assertRaises(ValueError):
            calculate_gcs(5, 5, 6)
        with self.assertRaises(ValueError):
            calculate_gcs(True, 5, 6)  # type: ignore[arg-type]

    def test_news2_scale1_and_scale2_and_single_3(self) -> None:
        normal = calculate_news2(
            respiratory_rate=16,
            spo2=98,
            on_supplemental_o2=False,
            systolic_bp=120,
            heart_rate=72,
            consciousness="A",
            temperature_c=36.8,
        )
        self.assertEqual(normal["total_score"], 0)
        self.assertEqual(normal["risk_band"], "bajo")
        self.assertFalse(normal["single_parameter_3"])

        # Only consciousness=C -> score 3 single red parameter
        single3 = calculate_news2(
            respiratory_rate=16,
            spo2=98,
            on_supplemental_o2=False,
            systolic_bp=120,
            heart_rate=72,
            consciousness="C",
            temperature_c=36.8,
        )
        self.assertEqual(single3["total_score"], 3)
        self.assertTrue(single3["single_parameter_3"])
        self.assertEqual(single3["risk_band"], "bajo_medio_parametro_3")

        # High risk
        high = calculate_news2(
            respiratory_rate=26,  # 3
            spo2=90,              # 3
            on_supplemental_o2=True,  # 2
            systolic_bp=88,       # 3
            heart_rate=135,       # 3
            consciousness="V",    # 3
            temperature_c=39.5,   # 2
        )
        self.assertEqual(high["total_score"], 19)
        self.assertEqual(high["risk_band"], "alto")

        # Scale 2 hypercapnic: SpO2 90 on air -> 0 points
        scale2 = calculate_news2(
            respiratory_rate=16,
            spo2=90,
            on_supplemental_o2=False,
            systolic_bp=120,
            heart_rate=72,
            consciousness="A",
            temperature_c=36.8,
            spo2_scale=2,
        )
        self.assertEqual(scale2["breakdown"]["spo2"], 0)
        self.assertEqual(scale2["total_score"], 0)

        with self.assertRaises(ValueError):
            calculate_news2(16, float("nan"), False, 120, 72, "A", 36.8)

    def test_iv_drip_macro_and_micro_and_high_rate_warning(self) -> None:
        macro = calculate_iv_drip(500, 120, drop_factor_gtt_per_ml=20)
        self.assertEqual(macro["ml_per_hour"], 250.0)
        self.assertAlmostEqual(macro["drops_per_min"], 83.33, places=2)
        self.assertEqual(macro["drops_per_min_rounded"], 83)

        micro = calculate_iv_drip(100, 60, drop_factor_gtt_per_ml=60)
        self.assertEqual(micro["ml_per_hour"], 100.0)
        self.assertEqual(micro["drops_per_min"], 100.0)

        bolus = calculate_iv_drip(1000, 30, drop_factor_gtt_per_ml=20)
        self.assertEqual(bolus["ml_per_hour"], 2000.0)
        self.assertTrue(len(bolus["warnings"]) == 1)

        with self.assertRaises(ValueError):
            calculate_iv_drip(500, 60, drop_factor_gtt_per_ml=25)

    def test_weight_based_dose_and_max_alert(self) -> None:
        ok = calculate_weight_based_dose(
            dose_mg_per_kg=10,
            weight_kg=25,
            concentration_mg_per_ml=50,
            max_single_dose_mg=500,
        )
        self.assertEqual(ok["total_mg"], 250.0)
        self.assertEqual(ok["volume_ml"], 5.0)
        self.assertFalse(ok["exceeds_max_dose"])

        over = calculate_weight_based_dose(
            dose_mg_per_kg=15,
            weight_kg=80,
            max_single_dose_mg=1000,
        )
        self.assertEqual(over["total_mg"], 1200.0)  # never silently clamped!
        self.assertTrue(over["exceeds_max_dose"])
        self.assertEqual(len(over["warnings"]), 1)

    def test_parkland_burn_formula(self) -> None:
        res = calculate_parkland_burn(weight_kg=80, tbsa_pct=25)
        self.assertEqual(res["total_24h_ml"], 8000.0)
        self.assertEqual(res["first_8h_ml"], 4000.0)
        self.assertEqual(res["first_8h_ml_per_hr"], 500.0)
        self.assertEqual(res["next_16h_ml"], 4000.0)
        self.assertEqual(res["next_16h_ml_per_hr"], 250.0)


if __name__ == "__main__":
    unittest.main()
