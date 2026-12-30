"""Deterministic local PHI/PII sanitizer for clinical and emergency handover notes.

Design principles (v0.2.0):
- Runs 100% locally with zero network calls and zero third-party dependencies.
- Applies NFKC Unicode normalization before matching to defeat fullwidth/homoglyph tricks.
- Preserves clinical metrics, vitals, times HH:MM, drug concentrations, and clinical states.
- Audit records store ONLY category counts, sanitized digest, and rules_version
  (NEVER raw patient text or unsalted hashes of raw PHI).
- Fail-closed option blocks transfer if residual high-risk patterns remain.
"""

from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Pattern

RULES_VERSION = "2.0.0"

# Safe placeholder tokens excluded from residual identifier checks.
_PLACEHOLDER_TOKEN = re.compile(
    r"\[(?:[A-Z_]+_REDACTAD[OA]|EDAD:\s*90\+|PENDIENTE|NO EVALUADO|DESCONOCIDO)\]"
)

# Common clinical/status/role words that should NOT be falsely redacted after
# labels like "Paciente:" or "Responsable:".
_CLINICAL_STATUS_PREFIX = (
    r"(?:consciente|inconsciente|alerta|orientad[oa]|desorientad[oa]|somnolient[oa]|"
    r"estuporos[oa]|comatos[oa]|vigil|agitad[oa]|calm[oa]|colaborador[a]?|"
    r"establ[e]|inestabl[e]|cr[ií]tic[oa]|grave|moderad[oa]|leve|"
    r"adult[oa]|pedi[aá]tric[oa]|neonat[oa]|lactante|ancian[oa]|gestante|"
    r"masculin[oa]|femenin[oa]|var[oó]n|mujer|hombre|niñ[oa]|"
    r"febril|afebril|taquipneic[oa]|bradic[aá]rdic[oa]|hipotens[oa]|hipertens[oa]|"
    r"politraumatizad[oa]|diafor[eé]tic[oa]|p[aá]lid[oa]|cian[oó]tic[oa]|"
    r"sin\s+respuesta|en\s+pcr|en\s+rcp|ventilad[oa]|intubad[oa])"
)

_ROLE_ONLY_PREFIX = (
    r"(?:m[eé]dic[oa](?:\s+de\s+turno|\s+urgenci[oó]log[oa]|\s+emergenci[oó]log[oa]|\s+tratante)?|"
    r"enfermer[oa](?:\s+de\s+turno|\s+jefe|\s+encargad[oa])?|"
    r"param[eé]dic[oa]|t[eé]cnic[oa](?:\s+en\s+enfermer[ií]a|\s+ems)?|"
    r"bomber[oa]|comandante(?:\s+de\s+incidente)?|jefe\s+de\s+guardia|"
    r"capit[aá]n|teniente|sargento|oficial(?:\s+de\s+seguridad)?|"
    r"rescatista|brigadista|socorrista|autoridad\s+local|polic[ií]a)"
)

_SPANISH_MONTHS = (
    r"enero|febrero|marzo|abril|mayo|junio|julio|agosto|septiembre|setiembre|"
    r"octubre|noviembre|diciembre|"
    r"january|february|march|april|may|june|july|august|september|october|november|december"
)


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
    rules_version: str = RULES_VERSION
    timestamp_utc: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def total_redactions(self) -> int:
        return sum(self.redactions_by_category.values())

    def to_audit_dict(self) -> dict[str, object]:
        """Return a privacy-safe audit summary containing NO raw patient text."""
        sanitized_sha256 = hashlib.sha256(
            self.sanitized_text.encode("utf-8")
        ).hexdigest()
        return {
            "schema": "handover-guard-audit/v2",
            "rules_version": self.rules_version,
            "timestamp_utc": self.timestamp_utc,
            "total_redactions": self.total_redactions,
            "redactions_by_category": dict(sorted(self.redactions_by_category.items())),
            "residual_warnings": list(self.residual_warnings),
            "sanitized_sha256": sanitized_sha256,
            "blocked": self.blocked,
        }


# Stop-boundary for comma-separated names (e.g., "Pérez Quispe, Juan Carlos" must NOT
# stop at the comma before "Juan Carlos", but MUST stop before ", DNI:", ", FC 90", etc.).
_NEXT_FIELD_STOP = (
    r"(?=,\s*(?:dni|doc|c[eé]dula|ci|cc|curp|rfc|rut|nif|nie|pasaporte|passport|"
    r"ssn|mrn|nhc|hc|fn|dob|edad|tel|tel[eé]fono|cel|correo|email|direcci[oó]n|"
    r"domicilio|placa|familiar|contacto|fc|fr|pa|ta|spo2|temp|glasgow|gcs|dolor|hgt|"
    r"glucemia|peso|alergias|antecedentes|caso|motivo|hora|llegada)\b)"
)

# Order matters: high-specificity structured rules run BEFORE generic phone/date rules.
DEFAULT_RULES: tuple[RedactionRule, ...] = (
    # 1. Explicit ID documents (must contain at least one digit to avoid corrupting prose
    #    like "el DNI original", and supports internal spaces like "DNI: 12 345 678").
    RedactionRule(
        category="labeled_id_document",
        pattern=re.compile(
            r"(?im)\b(dni|doc(?:umento)?(?:\s+de\s+identidad)?|c[eé]dula|ci|cc|curp|rfc|"
            r"rut|nif|nie|pasaporte|passport|ssn|mrn|nhc|hc|historia\s+cl[ií]nica|"
            r"n[°ºo.]?\s*seguro|p[oó]liza|insurance(?:\s*id)?|n[°ºo.]?\s*afiliado|"
            r"nro\.?\s*documento)\s*(?:[:=#]|[-–—])\s*"
            r"(?!\[[A-Z_]+_REDACTAD[OA]\])"
            r"(?=[A-Za-z0-9.\-/ ]*\d)"
            r"([A-Za-z0-9](?:[A-Za-z0-9.\-/]| (?=\d)){2,24})",
        ),
        replacement=r"\1: [ID_REDACTADO]",
        severity="high",
    ),
    # Also support space-only separator when clearly numeric/ID-like: "MRN 001234567"
    RedactionRule(
        category="labeled_id_document",
        pattern=re.compile(
            r"(?im)\b(dni|doc(?:umento)?(?:\s+de\s+identidad)?|c[eé]dula|curp|rfc|"
            r"rut|nif|nie|pasaporte|passport|ssn|mrn|nhc|hc|historia\s+cl[ií]nica|"
            r"p[oó]liza|nro\.?\s*documento)\s+"
            r"(?!\[[A-Z_]+_REDACTAD[OA]\])"
            r"(?=[A-Za-z0-9.\-/]*\d)"
            r"([A-Za-z0-9][A-Za-z0-9.\-/]{2,24})",
        ),
        replacement=r"\1: [ID_REDACTADO]",
        severity="high",
    ),
    # 2. Labeled phone numbers BEFORE generic contact names (fixes "Contacto de emergencia: 987654321").
    RedactionRule(
        category="phone",
        pattern=re.compile(
            r"(?im)\b(tel(?:[eé]fono)?|cel(?:ular)?|fono|m[oó]vil|phone|whatsapp|"
            r"contacto(?:\s+de\s+emergencia)?|emergency\s*contact)\s*[:=#-]?\s*"
            r"(?!\[[A-Z_]+_REDACTAD[OA]\])"
            r"((?:\+\d{1,3}[\s.-]?)?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\d{7,15})\b",
        ),
        replacement=r"\1: [TELEFONO_REDACTADO]",
        severity="high",
    ),
    # 3. Labeled patient/contact names (supports "Apellido, Nombre", newline after label,
    #    and avoids redacting clinical states like "Paciente: consciente y orientado"
    #    or role-only values like "Responsable: Médico de turno").
    RedactionRule(
        category="labeled_patient_or_contact_name",
        pattern=re.compile(
            r"(?im)\b(paciente|patient|nombre(?:\s+completo)?|full\s*name|familiar|"
            r"acompañante|acompaniante|contacto(?:\s+de\s+emergencia)?|emergency\s*contact|"
            r"titular|madre|padre|espos[oa]|responsable)\s*[:=]"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])"
            r"(?!\s*" + _CLINICAL_STATUS_PREFIX + r"\b)"
            r"(?!\s*" + _ROLE_ONLY_PREFIX + r"\s*(?:$|[;\r\n|.]))"
            r"\s*([^\r\n;|]+?(?:" + _NEXT_FIELD_STOP + r"|$|[;\r\n|]))",
        ),
        replacement=r"\1: [NOMBRE_REDACTADO]",
        severity="high",
    ),
    # 4. Dates of birth (numeric and written month in Spanish/English).
    RedactionRule(
        category="labeled_dob",
        pattern=re.compile(
            r"(?im)\b(fecha\s+de\s+nacimiento|f\.?\s*nac\.?|fn|dob|date\s+of\s+birth|"
            r"naci[oó]\s+el|nacid[oa]\s+el)\s*[:=]?"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])\s*"
            r"(?:\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}|"
            r"\d{1,2}\s+de\s+(?:" + _SPANISH_MONTHS + r")\s+(?:de(?:l)?\s+)?(?:19|20)\d{2}|"
            r"(?:" + _SPANISH_MONTHS + r")\s+\d{1,2},?\s+(?:19|20)\d{2})",
        ),
        replacement=r"\1: [FECHA_NAC_REDACTADA]",
        severity="high",
    ),
    # 5. Written full dates anywhere in text.
    RedactionRule(
        category="written_date",
        pattern=re.compile(
            r"(?i)\b(?:\d{1,2}\s+de\s+(?:" + _SPANISH_MONTHS + r")\s+(?:de(?:l)?\s+)?(?:19|20)\d{2}|"
            r"(?:" + _SPANISH_MONTHS + r")\s+\d{1,2},?\s+(?:19|20)\d{2})\b",
        ),
        replacement="[FECHA_REDACTADA]",
        severity="medium",
    ),
    # 6. HIPAA Safe Harbor age > 89 aggregation rule -> [EDAD: 90+].
    RedactionRule(
        category="age_over_89",
        pattern=re.compile(
            r"(?i)\b((?:edad\s*[:=]?\s*|de\s+))(?:9\d|1[0-2]\d)(\s*(?:años|año|y/o|years?\s*old|yo))\b"
        ),
        replacement=r"\1[EDAD: 90+]",
        severity="high",
    ),
    # 7. Labeled street/home addresses.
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
    # 8. Labeled vehicle plates.
    RedactionRule(
        category="labeled_vehicle_plate",
        pattern=re.compile(
            r"(?im)\b(placa|patente|matr[ií]cula|plate)\s*[:=#]?"
            r"(?!\s*\[[A-Z_]+_REDACTAD[OA]\])\s*([A-Za-z0-9]{2,4}[-\s]?[A-Za-z0-9]{2,4})",
        ),
        replacement=r"\1: [PLACA_REDACTADA]",
        severity="medium",
    ),
    # 9. GPS coordinates (latitude, longitude).
    RedactionRule(
        category="gps_coordinates",
        pattern=re.compile(
            r"(?<!\d)[-+]?(?:[1-8]?\d(?:\.\d{3,})|90(?:\.0{3,}))\s*[,;\s]\s*"
            r"[-+]?(?:180(?:\.0{3,})|(?:1[0-7]\d|[1-9]?\d)(?:\.\d{3,}))(?!\d)"
        ),
        replacement="[COORD_REDACTADAS]",
        severity="high",
    ),
    # 10. Emails, URLs, IPv4, social handles.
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
        category="social_handle",
        pattern=re.compile(r"(?<![A-Za-z0-9._%+-])@[A-Za-z][A-Za-z0-9._]{2,30}\b"),
        replacement="[HANDLE_REDACTADO]",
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
    # 11. SSN and unlabeled phone numbers (including 7-digit XXX-XXXX and 3-3-3 mobile).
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
            r"|(?<!\w)9\d{8}(?!\w)"
            r"|(?<!\w)\d{3}-\d{4}(?!\w)",
        ),
        replacement="[TELEFONO_REDACTADO]",
        severity="high",
    ),
    # 12. Unlabeled street addresses (including interior / mz / lote / urb).
    RedactionRule(
        category="unlabeled_street_address",
        pattern=re.compile(
            r"(?i)\b(?:av\.?|avenida|calle|jr\.?|jir[oó]n|psje\.?|pasaje|blvd\.?|"
            r"street|st\.?|road|rd\.?|urb\.?|urbanizaci[oó]n)\s+[A-Za-zÁÉÍÓÚáéíóúÑñ0-9.\- ]{3,35}\s+"
            r"(?:#|n[°ºo.]?\s*)?\d{2,5}"
            r"(?:\s*,?\s*(?:dpto|apartment|apt|interior|int|piso|manzana|mz|lote|lt|block|blq)\.?\s*[A-Za-z0-9-]+)*",
        ),
        replacement="[DIRECCION_REDACTADA]",
        severity="high",
    ),
    # 13. Numeric full dates (YYYY-MM-DD / DD/MM/YYYY).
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
RESIDUAL_CHECKS: tuple[tuple[str, Pattern[str]], ...] = (
    ("residual_email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("residual_ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("residual_long_numeric_id", re.compile(r"(?<!\w)\d{8,16}(?!\w)")),
    ("residual_international_phone", re.compile(r"(?<!\w)\+\d{8,15}(?!\w)")),
    ("residual_spaced_phone", re.compile(r"(?<!\w)\d{3}\s+\d{3}\s+\d{3}(?!\w)")),
    (
        "residual_gps_coordinates",
        re.compile(
            r"(?<!\d)[-+]?(?:[1-8]?\d(?:\.\d{3,})|90(?:\.0{3,}))\s*[,;\s]\s*"
            r"[-+]?(?:180(?:\.0{3,})|(?:1[0-7]\d|[1-9]?\d)(?:\.\d{3,}))(?!\d)"
        ),
    ),
    (
        "residual_social_handle",
        re.compile(r"(?<![A-Za-z0-9._%+-])@[A-Za-z][A-Za-z0-9._]{2,30}\b"),
    ),
)


def wrap_untrusted_note(sanitized_text: str) -> str:
    """Wrap sanitized text in explicit delimiters to mitigate indirect prompt injection."""
    safe_body = sanitized_text.replace("</nota_desidentificada>", "[ETIQUETA_REMOVIDA]")
    return f"<nota_desidentificada>\n{safe_body.strip()}\n</nota_desidentificada>\n"


def sanitize_text(
    text: str,
    rules: tuple[RedactionRule, ...] = DEFAULT_RULES,
    strict: bool = True,
) -> SanitizationResult:
    """Deterministically redact PHI/PII from raw handover text.

    Applies NFKC normalization before matching so fullwidth digits and
    compatibility Unicode characters cannot bypass redaction rules.
    """
    current = unicodedata.normalize("NFKC", text)
    counts: dict[str, int] = {}

    for rule in rules:
        current, n = rule.pattern.subn(rule.replacement, current)
        if n > 0:
            counts[rule.category] = counts.get(rule.category, 0) + n

    # Strip safe placeholder tokens before running residual risk checks.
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
