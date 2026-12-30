"""Zero-trust local privacy gate, integrity validator, and deterministic calculators."""

from .calculators import (
    calculate_gcs,
    calculate_iv_drip,
    calculate_news2,
    calculate_parkland_burn,
    calculate_weight_based_dose,
)
from .fhir_export import export_fhir_r4_bundle
from .sanitizer import (
    RULES_VERSION,
    RedactionRule,
    SanitizationResult,
    sanitize_text,
    wrap_untrusted_note,
)
from .validator import (
    ValidationReport,
    compute_digest,
    compute_hmac,
    create_transfer_envelope,
    validate_handover_payload,
    verify_digest,
    verify_hmac,
    verify_transfer_envelope,
)

__all__ = [
    "RULES_VERSION",
    "RedactionRule",
    "SanitizationResult",
    "ValidationReport",
    "calculate_gcs",
    "calculate_iv_drip",
    "calculate_news2",
    "calculate_parkland_burn",
    "calculate_weight_based_dose",
    "compute_digest",
    "compute_hmac",
    "create_transfer_envelope",
    "export_fhir_r4_bundle",
    "sanitize_text",
    "validate_handover_payload",
    "verify_digest",
    "verify_hmac",
    "verify_transfer_envelope",
    "wrap_untrusted_note",
]

__version__ = "0.4.0"
