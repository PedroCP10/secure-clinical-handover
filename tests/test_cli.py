import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestCLI(unittest.TestCase):
    def _run(self, args: list[str], stdin_data: str | None = None, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        env["PYTHONIOENCODING"] = "utf-8"
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, "-m", "handover_guard.cli", *args],
            input=stdin_data,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
        )

    def test_sanitize_stdin_and_wrap(self) -> None:
        raw = "Paciente: Pérez Quispe, Juan\nDNI: 12345678\nFC 92 SpO2 98%\n"
        proc = self._run(["sanitize", "--stdin", "--wrap"], stdin_data=raw)
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("<nota_desidentificada>", proc.stdout)
        self.assertIn("</nota_desidentificada>", proc.stdout)
        self.assertNotIn("12345678", proc.stdout)
        self.assertNotIn("Pérez Quispe", proc.stdout)
        self.assertIn("FC 92 SpO2 98%", proc.stdout)

    def test_missing_file_returns_clean_error_no_traceback(self) -> None:
        proc = self._run(["sanitize", "--input", "no_existe_archivo.txt"])
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ERROR: file not found", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_envelope_seal_and_verify_roundtrip(self) -> None:
        sample = str(ROOT / "examples" / "atmist_handover_synthetic.md")
        with tempfile.TemporaryDirectory() as tmp:
            env_path = str(Path(tmp) / "envelope.json")
            key_env = {"HANDOVER_HMAC_KEY": "cli-test-secret-key"}
            seal = self._run(
                [
                    "envelope-seal",
                    "--input", sample,
                    "--case-id", "CASO-2026-0001",
                    "--report-type", "atmist_mist",
                    "--sender-role", "EMS",
                    "--receiver-role", "URGENCIAS",
                    "--require-hmac",
                    "--output", env_path,
                ],
                env_extra=key_env,
            )
            self.assertEqual(seal.returncode, 0, msg=seal.stderr)

            ver = self._run(
                [
                    "envelope-verify",
                    "--input", sample,
                    "--envelope", env_path,
                    "--expected-case-id", "CASO-2026-0001",
                    "--max-age-seconds", "300",
                    "--require-hmac",
                ],
                env_extra=key_env,
            )
            self.assertEqual(ver.returncode, 0, msg=ver.stderr)
            self.assertTrue(json.loads(ver.stdout)["verified"])


if __name__ == "__main__":
    unittest.main()
