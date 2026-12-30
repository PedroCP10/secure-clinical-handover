"""Zero-dependency stdio MCP server (JSON-RPC 2.0) for handover-guard (v0.3.0).

Exposes:
- Privacy & integrity tools: sanitize_note, validate_handover, envelope_seal, envelope_verify
- Deterministic clinical calculators: calc_gcs, calc_news2, calc_iv_drip,
  calc_weight_based_dose, calc_parkland_burn

Security:
- Runs 100% locally over stdio (no listening ports, no network egress).
- HANDOVER_HMAC_KEY is read strictly from environment variables (never accepted as a tool arg).
- Keeps stdout strictly reserved for JSON-RPC 2.0 messages.
- Never echoes raw unredacted PHI or raw Python tracebacks in error messages.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Callable

from .calculators import (
    calculate_gcs,
    calculate_iv_drip,
    calculate_news2,
    calculate_parkland_burn,
    calculate_weight_based_dose,
)
from .fhir_export import export_fhir_r4_bundle
from .sanitizer import sanitize_text, wrap_untrusted_note
from .validator import (
    create_transfer_envelope,
    validate_handover_payload,
    verify_transfer_envelope,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "handover-guard-mcp"
SERVER_VERSION = "0.4.0"


def _require_str(args: dict[str, Any], name: str) -> str:
    val = args.get(name)
    if not isinstance(val, str):
        raise ValueError(f"{name} must be a string")
    return val


def _handle_sanitize_note(args: dict[str, Any]) -> dict[str, Any]:
    raw = _require_str(args, "text")
    strict = args.get("strict", True)
    wrap = args.get("wrap", True)
    if not isinstance(strict, bool) or not isinstance(wrap, bool):
        raise ValueError("strict and wrap must be booleans")

    res = sanitize_text(raw, strict=strict)
    out: dict[str, Any] = {"audit": res.to_audit_dict()}
    if res.blocked:
        out["blocked"] = True
        out["message"] = "BLOCKED: residual high-risk identifiers detected (fail-closed)."
    else:
        out["blocked"] = False
        out["sanitized_text"] = (
            wrap_untrusted_note(res.sanitized_text) if wrap else res.sanitized_text
        )
    return out


def _handle_validate_handover(args: dict[str, Any]) -> dict[str, Any]:
    payload = args.get("payload")
    return validate_handover_payload(payload).to_dict()


def _handle_envelope_seal(args: dict[str, Any]) -> dict[str, Any]:
    report_text = _require_str(args, "report_text")
    case_id = _require_str(args, "case_id")
    report_type = _require_str(args, "report_type")
    sender_role = args.get("sender_role", "EMS")
    receiver_role = args.get("receiver_role", "URGENCIAS")
    require_hmac = args.get("require_hmac", False)
    if not isinstance(sender_role, str) or not isinstance(receiver_role, str):
        raise ValueError("sender_role and receiver_role must be strings")
    if not isinstance(require_hmac, bool):
        raise ValueError("require_hmac must be a boolean")

    env_key = os.environ.get("HANDOVER_HMAC_KEY")
    secret_key = env_key.encode("utf-8") if env_key else None
    if require_hmac and not secret_key:
        raise ValueError("HANDOVER_HMAC_KEY environment variable is required when require_hmac=true")

    return create_transfer_envelope(
        report_bytes=report_text.encode("utf-8"),
        case_id=case_id,
        report_type=report_type,
        sender_role=sender_role,
        receiver_role=receiver_role,
        secret_key=secret_key,
    )


def _handle_envelope_verify(args: dict[str, Any]) -> dict[str, Any]:
    report_text = _require_str(args, "report_text")
    envelope = args.get("envelope")
    expected_case_id = args.get("expected_case_id")
    max_age_seconds = args.get("max_age_seconds")
    require_hmac = args.get("require_hmac", False)

    if expected_case_id is not None and not isinstance(expected_case_id, str):
        raise ValueError("expected_case_id must be a string")
    if max_age_seconds is not None and (isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int)):
        raise ValueError("max_age_seconds must be an integer")
    if not isinstance(require_hmac, bool):
        raise ValueError("require_hmac must be a boolean")

    env_key = os.environ.get("HANDOVER_HMAC_KEY")
    secret_key = env_key.encode("utf-8") if env_key else None
    ok, reasons = verify_transfer_envelope(
        report_bytes=report_text.encode("utf-8"),
        envelope=envelope,
        secret_key=secret_key,
        expected_case_id=expected_case_id,
        max_age_seconds=max_age_seconds,
        require_hmac=require_hmac,
    )
    return {"verified": ok, "reasons": reasons}


def _handle_export_fhir_r4(args: dict[str, Any]) -> dict[str, Any]:
    payload = args.get("payload")
    return export_fhir_r4_bundle(payload)


ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]

TOOLS: list[dict[str, Any]] = [
    {
        "name": "sanitize_note",
        "description": "Redact PHI/PII locally (NFKC + fail-closed) and return privacy-safe audit counts.",
        "inputSchema": {
            "type": "object",
            "required": ["text"],
            "properties": {
                "text": {"type": "string", "description": "Raw note text to sanitize locally."},
                "strict": {"type": "boolean", "default": True},
                "wrap": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "validate_handover",
        "description": "Validate structured ATMIST/MIST, SBAR, or Fire/EMS JSON payload against strict schema and PHI checks.",
        "inputSchema": {
            "type": "object",
            "required": ["payload"],
            "properties": {
                "payload": {"type": "object", "description": "Structured handover JSON object."},
            },
        },
    },
    {
        "name": "envelope_seal",
        "description": "Create canonical transfer envelope (SHA-256 or HMAC-SHA256 via HANDOVER_HMAC_KEY env var).",
        "inputSchema": {
            "type": "object",
            "required": ["report_text", "case_id", "report_type"],
            "properties": {
                "report_text": {"type": "string"},
                "case_id": {"type": "string"},
                "report_type": {"type": "string", "enum": ["atmist_mist", "sbar", "post_incident_fire_ems"]},
                "sender_role": {"type": "string", "default": "EMS"},
                "receiver_role": {"type": "string", "default": "URGENCIAS"},
                "require_hmac": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "envelope_verify",
        "description": "Verify canonical transfer envelope digest, optional HMAC signature, case_id, and replay window.",
        "inputSchema": {
            "type": "object",
            "required": ["report_text", "envelope"],
            "properties": {
                "report_text": {"type": "string"},
                "envelope": {"type": "object"},
                "expected_case_id": {"type": "string"},
                "max_age_seconds": {"type": "integer"},
                "require_hmac": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "calc_gcs",
        "description": "Deterministic Glasgow Coma Scale (GCS) calculator with optional intubated (T) notation.",
        "inputSchema": {
            "type": "object",
            "required": ["eye", "verbal", "motor"],
            "properties": {
                "eye": {"type": "integer", "minimum": 1, "maximum": 4},
                "verbal": {"type": "integer", "minimum": 1, "maximum": 5},
                "motor": {"type": "integer", "minimum": 1, "maximum": 6},
                "intubated": {"type": "boolean", "default": False},
            },
        },
    },
    {
        "name": "calc_news2",
        "description": "Deterministic NEWS2 early warning score calculator (Scale 1 or Scale 2).",
        "inputSchema": {
            "type": "object",
            "required": [
                "respiratory_rate",
                "spo2",
                "on_supplemental_o2",
                "systolic_bp",
                "heart_rate",
                "consciousness",
                "temperature_c",
            ],
            "properties": {
                "respiratory_rate": {"type": "number"},
                "spo2": {"type": "number"},
                "on_supplemental_o2": {"type": "boolean"},
                "systolic_bp": {"type": "number"},
                "heart_rate": {"type": "number"},
                "consciousness": {"type": "string", "enum": ["A", "C", "V", "P", "U"]},
                "temperature_c": {"type": "number"},
                "spo2_scale": {"type": "integer", "enum": [1, 2], "default": 1},
            },
        },
    },
    {
        "name": "calc_iv_drip",
        "description": "Deterministic IV drip rate calculator (mL/h and drops/min for standard macro/micro sets).",
        "inputSchema": {
            "type": "object",
            "required": ["volume_ml", "time_minutes"],
            "properties": {
                "volume_ml": {"type": "number"},
                "time_minutes": {"type": "number"},
                "drop_factor_gtt_per_ml": {"type": "integer", "enum": [10, 15, 20, 60], "default": 20},
            },
        },
    },
    {
        "name": "calc_weight_based_dose",
        "description": "Deterministic weight-based dose arithmetic from caller-supplied prescription parameters.",
        "inputSchema": {
            "type": "object",
            "required": ["dose_mg_per_kg", "weight_kg"],
            "properties": {
                "dose_mg_per_kg": {"type": "number"},
                "weight_kg": {"type": "number"},
                "concentration_mg_per_ml": {"type": "number"},
                "max_single_dose_mg": {"type": "number"},
            },
        },
    },
    {
        "name": "calc_parkland_burn",
        "description": "Deterministic adult Parkland burn fluid resuscitation estimate (4 mL x kg x %TBSA).",
        "inputSchema": {
            "type": "object",
            "required": ["weight_kg", "tbsa_pct"],
            "properties": {
                "weight_kg": {"type": "number"},
                "tbsa_pct": {"type": "number"},
            },
        },
    },
    {
        "name": "export_fhir_r4",
        "description": "Validate and export a de-identified handover JSON payload as an HL7 FHIR R4 Bundle (LOINC/UCUM).",
        "inputSchema": {
            "type": "object",
            "required": ["payload"],
            "properties": {
                "payload": {"type": "object", "description": "Validated structured handover JSON object."},
            },
        },
    },
]

TOOL_HANDLERS: dict[str, ToolHandler] = {
    "sanitize_note": _handle_sanitize_note,
    "validate_handover": _handle_validate_handover,
    "envelope_seal": _handle_envelope_seal,
    "envelope_verify": _handle_envelope_verify,
    "calc_gcs": lambda a: calculate_gcs(
        eye=a.get("eye"),
        verbal=a.get("verbal"),
        motor=a.get("motor"),
        intubated=a.get("intubated", False),
    ),
    "calc_news2": lambda a: calculate_news2(
        respiratory_rate=a.get("respiratory_rate"),
        spo2=a.get("spo2"),
        on_supplemental_o2=a.get("on_supplemental_o2"),
        systolic_bp=a.get("systolic_bp"),
        heart_rate=a.get("heart_rate"),
        consciousness=a.get("consciousness"),
        temperature_c=a.get("temperature_c"),
        spo2_scale=a.get("spo2_scale", 1),
    ),
    "calc_iv_drip": lambda a: calculate_iv_drip(
        volume_ml=a.get("volume_ml"),
        time_minutes=a.get("time_minutes"),
        drop_factor_gtt_per_ml=a.get("drop_factor_gtt_per_ml", 20),
    ),
    "calc_weight_based_dose": lambda a: calculate_weight_based_dose(
        dose_mg_per_kg=a.get("dose_mg_per_kg"),
        weight_kg=a.get("weight_kg"),
        concentration_mg_per_ml=a.get("concentration_mg_per_ml"),
        max_single_dose_mg=a.get("max_single_dose_mg"),
    ),
    "calc_parkland_burn": lambda a: calculate_parkland_burn(
        weight_kg=a.get("weight_kg"),
        tbsa_pct=a.get("tbsa_pct"),
    ),
    "export_fhir_r4": _handle_export_fhir_r4,
}


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_request(message: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return a response or None for notifications."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid Request")

    method = message.get("method")
    req_id = message.get("id")
    params = message.get("params")

    # Notifications have no id and expect no reply.
    if req_id is None and isinstance(method, str) and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        if not isinstance(params, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid params")
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or name not in TOOL_HANDLERS:
            return _jsonrpc_error(req_id, -32602, f"Unknown tool: {name}")
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Tool arguments must be an object")

        try:
            payload = TOOL_HANDLERS[name](arguments)
            is_err = bool(payload.get("blocked", False)) if name == "sanitize_note" else False
            return _jsonrpc_result(
                req_id,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, indent=2, ensure_ascii=False),
                        }
                    ],
                    "isError": is_err,
                },
            )
        except ValueError as exc:
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            )
        except Exception:
            return _jsonrpc_result(
                req_id,
                {
                    "content": [{"type": "text", "text": json.dumps({"error": "internal_tool_error"})}],
                    "isError": True,
                },
            )

    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def main() -> int:
    """Run MCP server over stdin/stdout (line-delimited JSON-RPC 2.0)."""
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response: dict[str, Any] | None = _jsonrpc_error(None, -32700, "Parse error")
        else:
            response = handle_request(message)

        if response is not None:
            sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
