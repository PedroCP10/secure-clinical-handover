import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from handover_guard.sanitizer import sanitize_text


class TestSanitizer(unittest.TestCase):
    def test_redacts_common_phi_and_preserves_vitals(self) -> None:
        raw = (
            "Paciente: Juan Pérez Prueba, DNI: 12345678, FN: 1985-04-12\n"
            "Teléfono: +51 999 888 777\n"
            "Correo: juan.prueba@example.com\n"
            "Dirección: Av. Los Ejemplos 456, Dpto 202\n"
            "Placa: ABC-123\n"
            "Signos vitales 14:30: FC 104 lpm, FR 22 rpm, PA 150/92 mmHg, SpO2 94%, Glasgow 15.\n"
        )
        result = sanitize_text(raw, strict=True)

        self.assertFalse(result.blocked)
        self.assertGreaterEqual(result.total_redactions, 6)

        # Sensitive data removed
        for secret in (
            "Juan Pérez Prueba",
            "12345678",
            "1985-04-12",
            "999 888 777",
            "juan.prueba@example.com",
            "Av. Los Ejemplos 456",
            "ABC-123",
        ):
            self.assertNotIn(secret, result.sanitized_text)

        # Clinical values preserved
        for clinical in ("14:30", "FC 104 lpm", "FR 22 rpm", "PA 150/92 mmHg", "SpO2 94%", "Glasgow 15"):
            self.assertIn(clinical, result.sanitized_text)

        # Audit dict never stores raw patient text
        audit = str(result.to_audit_dict())
        self.assertNotIn("Juan", audit)
        self.assertNotIn("12345678", audit)
        self.assertNotIn("juan.prueba@example.com", audit)

    def test_fail_closed_on_residual_long_numeric_id(self) -> None:
        raw = "Nota rápida sin etiqueta con código 456789123456 pendiente."
        result = sanitize_text(raw, strict=True)
        self.assertTrue(result.blocked)
        self.assertIn("residual_long_numeric_id", result.residual_warnings)

    def test_allow_residual_when_strict_false(self) -> None:
        raw = "Código residual 456789123456."
        result = sanitize_text(raw, strict=False)
        self.assertFalse(result.blocked)
        self.assertIn("residual_long_numeric_id", result.residual_warnings)

    def test_idempotent_on_already_redacted_placeholders(self) -> None:
        already_clean = (
            "Paciente: [NOMBRE_REDACTADO], DNI: [ID_REDACTADO]\n"
            "Dirección: [DIRECCION_REDACTADA]\n"
            "FN: [FECHA_NAC_REDACTADA]\n"
            "Placa: [PLACA_REDACTADA]\n"
        )
        result = sanitize_text(already_clean, strict=True)
        self.assertFalse(result.blocked)
        self.assertEqual(result.total_redactions, 0)

    def test_redacts_ssn_url_and_ipv4(self) -> None:
        raw = "SSN 123-45-6789 link https://example.org/p/99 ip 192.168.10.25"
        result = sanitize_text(raw, strict=True)
        self.assertFalse(result.blocked)
        self.assertNotIn("123-45-6789", result.sanitized_text)
        self.assertNotIn("https://example.org/p/99", result.sanitized_text)
        self.assertNotIn("192.168.10.25", result.sanitized_text)


if __name__ == "__main__":
    unittest.main()
