"""Deterministic local PHI/PII sanitizer for clinical and emergency handover notes.

Design principles:
- Runs 100% locally with zero network calls and zero third-party dependencies.
- Preserves clinical metrics (e.g., TA 120/80, FC 96, SpO2 94%, Glasgow 14, times HH:MM).
- Audit records store ONLY category counts and policy metadata, NEVER original values.
- Fail-closed option blocks transfer if residual high-risk patterns remain.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Pattern


@dataclass(frozen=True)
class RedactionRule:
    """Single deterministic redaction rule."""

    category: str
    pattern: Pattern[str]
    replacement: str
    severity: str = "high"  # "high" | "medium"


@dataclass
class SanitizationResult:
    """Result of sanitizing a clinical/incident note."""

    sanitized_text: str
    redactions_by_category: dict[str, int] = field(default_factory=dict)
    residual_warnings: list[str] = field(default_factory=list)
    blocked: bool = False
    timestamp_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def total_redactions(self) -> int:
        return sum(self.redactions_by_category.values())

    def to_audit_dict(self) -> dict[str, object]:
        """Return a privacy-safe audit summary containing NO raw patient text."""
        return {
            "schema": "handover-guard-audit/v1",
            "timestamp_utc": self.timestamp_utc,
            "total_redactions": self.total_redactions,
            "redactions_by_category": dict(sorted(self.redactions_by_category.items())),
            "residual_warnings": list(self.residual_warnings),
            "blocked": self.blocked,
        }


# Order matters: labeled patterns and structured identifiers run first.
DEFAULT_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        category="labeled_patient_or_contact_name",
        pattern=re.compile(
            r"(?im)\b(paciente|patient|nombre(?:\s+completo)?|full\s*name|familiar|"
            r"acompañante|acompaniante|contacto(?:\s+de\s+emergencia)?|emergency\s*contact|"
            r"titular|madre|padre|espos[oa]|responsable)\s*[:=]"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])\s*([^\r\n;|,]+)",
        ),
        replacement=r"\1: [NOMBRE_REDACTADO]",
        severity="high",
    ),
    RedactionRule(
        category="labeled_id_document",
        pattern=re.compile(
            r"(?im)\b(dni|doc(?:umento)?(?:\s+de\s+identidad)?|c[eé]dula|ci|cc|curp|rfc|"
            r"rut|nif|nie|pasaporte|passport|ssn|mrn|nhc|hc|historia\s+cl[ií]nica|"
            r"n[°ºo.]?\s*seguro|p[oó]liza|insurance(?:\s*id)?|n[°ºo.]?\s*afiliado|"
            r"nro\.?\s*documento)\s*[:=#]?"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])\s*([A-Za-z0-9][A-Za-z0-9.\-/]{4,24})",
        ),
        replacement=r"\1: [ID_REDACTADO]",
        severity="high",
    ),
    RedactionRule(
        category="labeled_dob",
        pattern=re.compile(
            r"(?im)\b(fecha\s+de\s+nacimiento|f\.?\s*nac\.?|fn|dob|date\s+of\s+birth|"
            r"nacid[oa]\s+el)\s*[:=]?"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])\s*(\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4})",
        ),
        replacement=r"\1: [FECHA_NAC_REDACTADA]",
        severity="high",
    ),
    RedactionRule(
        category="labeled_address",
        pattern=re.compile(
            r"(?im)\b(direcci[oó]n|domicilio|address|ubicaci[oó]n\s+exacta|"
            r"residencia|vive\s+en)\s*[:=]"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])\s*([^\r\n;]+)",
        ),
        replacement=r"\1: [DIRECCION_REDACTADA]",
        severity="high",
    ),
    RedactionRule(
        category="labeled_vehicle_plate",
        pattern=re.compile(
            r"(?im)\b(placa|patente|matr[ií]cula|plate)\s*[:=#]?"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])\s*([A-Za-z0-9]{2,4}[-\s]?[A-Za-z0-9]{2,4})",
        ),
        replacement=r"\1: [PLACA_REDACTADA]",
        severity="medium",
    ),
    RedactionRule(
        category="email",
        pattern=re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
        ),
        replacement="[EMAIL_REDACTADO]",
        severity="high",
    ),
    RedactionRule(
        category="url",
        pattern=re.compile(r"\bhttps?://[^\s<>\"')]+", re.IGNORECASE),
        replacement="[URL_REDACTADA]",
        severity="medium",
    ),
    RedactionRule(
        category="ipv4",
        pattern=re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
        ),
        replacement="[IP_REDACTADA]",
        severity="medium",
    ),
    RedactionRule(
        category="ssn_pattern",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        replacement="[ID_REDACTADO]",
        severity="high",
    ),
    RedactionRule(
        category="phone",
        pattern=re.compile(
            r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-])\d{3,4}[\s.-]\d{3,4}(?!\w)"
            r"|(?<!\w)\+\d{9,14}(?!\w)"
            r"|(?<!\w)9\d{8}(?!\w)",  # Common 9-digit mobile format without separators
        ),
        replacement="[TELEFONO_REDACTADO]",
        severity="high",
    ),
    RedactionRule(
        category="unlabeled_street_address",
        pattern=re.compile(
            r"(?i)\b(?:av\.?|avenida|calle|jr\.?|jir[oó]n|psje\.?|pasaje|blvd\.?|"
            r"street|st\.?|road|rd\.?)\s+[A-Za-zÁÉÍÓÚáéíóúÑñ0-9.\- ]{3,35}\s+"
            r"(?:#|n[°ºo.]?\s*)?\d{2,5}(?:\s*(?:dpto|apt|int|piso)\.?\s*[A-Za-z0-9-]+)?",
        ),
        replacement="[DIRECCION_REDACTADA]",
        severity="high",
    ),
    RedactionRule(
        category="full_date",
        pattern=re.compile(
            r"\b(?:\d{1,2}[/-]\d{1,2}[/-](?:19|20)\d{2}|(?:19|20)\d{2}[/-]\d{1,2}[/-]\d{1,2})\b"
        ),
        replacement="[FECHA_REDACTADA]",
        severity="medium",
    ),
)

# Residual fail-closed checks executed AFTER redaction.
# Detects high-risk leaks that might still appear in unusual encodings or formats.
RESIDUAL_CHECKS: tuple[tuple[str, Pattern[str]], ...] = (
    ("residual_email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("residual_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("residual_long_numeric_id", re.compile(r"(?<!\w)\d{8,16}(?!\w)")),
    (
        "residual_international_phone",
        re.compile(r"(?<!\w)\+\d{8,15}(?!\w)"),
    ),
)

# Safe placeholder tokens excluded from residual numeric checks if they appear inside tags.
_PLACEHOLDER_TOKEN = re.compile(r"\[[A-Z_]+_REDACTAD[OA]\]")


def sanitize_text(
    text: str,
    rules: tuple[RedactionRule, ...] = DEFAULT_RULES,
    strict: bool = True,
) -> SanitizationResult:
    """Deterministically redact PHI/PII from raw handover text.

    Args:
        text: Raw clinical or emergency note text.
        rules: Redaction rules to apply in order.
        strict: If True (fail-closed), set `blocked=True` when residual
            high-risk identifier patterns are still detected after redaction.

    Returns:
        SanitizationResult containing sanitized text and privacy-safe audit counts.
    """
    current = text
    counts: dict[str, int] = {}

    for rule in rules:
        current, n = rule.pattern.subn(rule.replacement, current)
        if n > 0:
            counts[rule.category] = counts.get(rule.category, 0) + n

    # Strip safe placeholder tags before checking residual patterns.
    scrubbed_for_check = _PLACEHOLDER_TOKEN.sub(" ", current)
    warnings: list[str] = []
    for warning_name, pattern in RESIDUAL_CHECKS:
        if pattern.search(scrubbed_for_check):
            warnings.append(warning_name)

    blocked = strict and len(warnings) > 0
    return SanitizationResult(
        sanitized_text=current,
        redactions_by_category=counts,
        residual_warnings=warnings,
        blocked=blocked,
    )
