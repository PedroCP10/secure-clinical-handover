"""Zero-trust local privacy gate and integrity validator for clinical/EMS handovers."""

from .sanitizer import RedactionRule, SanitizationResult, sanitize_text
from .validator import (
    ValidationReport,
    compute_digest,
    compute_hmac,
    validate_handover_payload,
    verify_digest,
    verify_hmac,
)

__all__ = [
    "RedactionRule",
    "SanitizationResult",
    "ValidationReport",
    "compute_digest",
    "compute_hmac",
    "sanitize_text",
    "validate_handover_payload",
    "verify_digest",
    "verify_hmac",
]

__version__ = "0.1.0"
