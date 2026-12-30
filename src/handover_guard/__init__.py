"""Zero-trust local privacy gate and integrity validator for clinical/EMS handovers."""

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
    "compute_digest",
    "compute_hmac",
    "create_transfer_envelope",
    "sanitize_text",
    "validate_handover_payload",
    "verify_digest",
    "verify_hmac",
    "verify_transfer_envelope",
    "wrap_untrusted_note",
]

__version__ = "0.2.0"
