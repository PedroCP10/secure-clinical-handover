import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestMCPServer(unittest.TestCase):
    def _exchange(self, messages: list[dict], env_extra: dict[str, str] | None = None) -> list[dict]:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT / "src")
        env["PYTHONIOENCODING"] = "utf-8"
        if env_extra:
            env.update(env_extra)

        stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "handover_guard.mcp_server"],
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            check=True,
        )
        return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]

    def test_mcp_initialize_list_and_calculator_calls(self) -> None:
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "calc_gcs", "arguments": {"eye": 4, "verbal": 4, "motor": 6}}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "calc_news2",
                    "arguments": {
                        "respiratory_rate": 22,
                        "spo2": 94,
                        "on_supplemental_o2": False,
                        "systolic_bp": 115,
                        "heart_rate": 102,
                        "consciousness": "A",
                        "temperature_c": 37.5,
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "sanitize_note",
                    "arguments": {"text": "Paciente: Pérez Quispe, Juan\nDNI: 12345678\nFC 90", "wrap": True},
                },
            },
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "calc_gcs", "arguments": {"eye": 9, "verbal": 1, "motor": 1}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nonexistent_tool", "arguments": {}}},
        ]
        resps = self._exchange(reqs)
        by_id = {r["id"]: r for r in resps}

        # Notification produced no extra reply
        self.assertEqual(len(resps), 7)
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "handover-guard-mcp")
        self.assertEqual(len(by_id[2]["result"]["tools"]), 10)

        gcs_payload = json.loads(by_id[3]["result"]["content"][0]["text"])
        self.assertEqual(gcs_payload["total"], 14)

        news2_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
        self.assertEqual(news2_payload["total_score"], 4)

        san_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
        self.assertFalse(san_payload["blocked"])
        self.assertNotIn("12345678", san_payload["sanitized_text"])
        self.assertIn("<nota_desidentificada>", san_payload["sanitized_text"])

        # Out-of-bounds returns clean tool error (isError=True)
        self.assertTrue(by_id[6]["result"]["isError"])
        # Unknown tool returns JSON-RPC -32602
        self.assertEqual(by_id[7]["error"]["code"], -32602)

    def test_mcp_envelope_roundtrip_via_env_key(self) -> None:
        env_key = {"HANDOVER_HMAC_KEY": "mcp-test-env-key"}
        report = "CASO-2026-0001 limpio"
        r1 = self._exchange(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "envelope_seal",
                        "arguments": {
                            "report_text": report,
                            "case_id": "CASO-2026-0001",
                            "report_type": "atmist_mist",
                            "require_hmac": True,
                        },
                    },
                }
            ],
            env_extra=env_key,
        )
        envelope = json.loads(r1[0]["result"]["content"][0]["text"])
        self.assertEqual(envelope["signature_algorithm"], "HMAC-SHA256")

        r2 = self._exchange(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "envelope_verify",
                        "arguments": {
                            "report_text": report,
                            "envelope": envelope,
                            "expected_case_id": "CASO-2026-0001",
                            "max_age_seconds": 300,
                            "require_hmac": True,
                        },
                    },
                }
            ],
            env_extra=env_key,
        )
        ver = json.loads(r2[0]["result"]["content"][0]["text"])
        self.assertTrue(ver["verified"])

    def test_mcp_export_fhir_r4(self) -> None:
        sample = json.loads((ROOT / "examples" / "atmist_handover_synthetic.json").read_text(encoding="utf-8"))
        resp = self._exchange(
            [
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "export_fhir_r4", "arguments": {"payload": sample}},
                }
            ]
        )
        self.assertFalse(resp[0]["result"]["isError"])
        bundle = json.loads(resp[0]["result"]["content"][0]["text"])
        self.assertEqual(bundle["resourceType"], "Bundle")


if __name__ == "__main__":
    unittest.main()
