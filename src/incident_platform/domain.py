"""Pure domain logic: severity scoring, status machine, IOC/MITRE validation,
and deterministic synthetic threat-intel enrichment (no external lookups)."""

from __future__ import annotations

import ipaddress
import re

CATEGORIES = {
    "account_compromise", "malware", "phishing", "unauthorised_access",
    "data_exposure", "network_anomaly", "policy_violation", "other",
}
SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

# status -> allowed next statuses (enforced; anything else is rejected)
TRANSITIONS: dict[str, set[str]] = {
    "NEW": {"IN_TRIAGE", "CLOSED"},
    "IN_TRIAGE": {"INVESTIGATING", "FALSE_POSITIVE", "CLOSED"},
    "INVESTIGATING": {"ESCALATED", "CONTAINED", "FALSE_POSITIVE", "CLOSED"},
    "ESCALATED": {"INVESTIGATING", "CONTAINED", "CLOSED"},
    "CONTAINED": {"CLOSED", "INVESTIGATING"},
    "FALSE_POSITIVE": set(),
    "CLOSED": set(),
}

IOC_TYPES = {"ip", "domain", "url", "sha256", "md5", "email", "file_name"}
_MITRE_RE = re.compile(r"^TA\d{4}$|^T\d{4}(\.\d{3})?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
_MD5_RE = re.compile(r"^[0-9a-f]{32}$", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Synthetic lab "known-bad" indicators used ONLY for the offline enrichment demo.
SYNTHETIC_KNOWN_BAD = {
    "203.0.113.66", "evil-c2.example.lab", "bad-payload.example.lab",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}


class DomainError(ValueError):
    pass


def severity_from_score(impact: int, likelihood: int) -> str:
    for name, value in (("impact", impact), ("likelihood", likelihood)):
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 5:
            raise DomainError(f"{name} must be an integer in 1..5")
    score = impact * likelihood
    if score >= 20:
        return "CRITICAL"
    if score >= 12:
        return "HIGH"
    if score >= 6:
        return "MEDIUM"
    return "LOW"


def validate_transition(current: str, new_status: str) -> None:
    if current not in TRANSITIONS:
        raise DomainError(f"Unknown incident status: {current}")
    if new_status not in TRANSITIONS:
        raise DomainError(f"Unknown target status: {new_status}")
    if new_status not in TRANSITIONS[current]:
        raise DomainError(f"Invalid transition {current} -> {new_status}")


def validate_ioc(ioc_type: str, value: str) -> str:
    """Validate an IOC value for its type; return the normalized value."""
    if ioc_type not in IOC_TYPES:
        raise DomainError(f"Unsupported IOC type: {ioc_type}")
    cleaned = (value or "").strip()
    if not cleaned or len(cleaned) > 512:
        raise DomainError("IOC value must be 1..512 characters")
    if ioc_type == "ip":
        try:
            ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise DomainError(f"Invalid IP address: {cleaned}") from exc
    elif ioc_type == "domain" and not _DOMAIN_RE.match(cleaned):
        raise DomainError(f"Invalid domain: {cleaned}")
    elif ioc_type == "url" and not re.match(r"^https?://[^\s]+$", cleaned, re.IGNORECASE):
        raise DomainError(f"Invalid URL (expected http/https): {cleaned}")
    elif ioc_type == "sha256" and not _SHA256_RE.match(cleaned):
        raise DomainError("sha256 IOC must be 64 hex characters")
    elif ioc_type == "md5" and not _MD5_RE.match(cleaned):
        raise DomainError("md5 IOC must be 32 hex characters")
    elif ioc_type == "email" and not _EMAIL_RE.match(cleaned):
        raise DomainError(f"Invalid email IOC: {cleaned}")
    return cleaned.lower() if ioc_type in {"domain", "email", "sha256", "md5"} else cleaned


def validate_mitre(value: str) -> list[str]:
    techniques = [t.strip().upper() for t in (value or "").split(",") if t.strip()]
    for technique in techniques:
        if not _MITRE_RE.match(technique):
            raise DomainError(f"Invalid MITRE ATT&CK id: {technique}")
    return techniques


def enrich_ioc(ioc_type: str, value: str) -> dict[str, object]:
    """Deterministic synthetic enrichment (offline lab data only).

    This never contacts external reputation services; it flags values present
    in the bundled synthetic known-bad list and adds structural observations.
    """
    normalized = value.strip().lower()
    notes: list[str] = []
    known_bad = normalized in SYNTHETIC_KNOWN_BAD
    if ioc_type == "url":
        notes.append("URL host extracted for correlation (no fetch performed).")
    if ioc_type == "domain" and normalized.endswith(".lab"):
        notes.append("Synthetic lab domain (.lab) — not resolvable on the public internet.")
    if ioc_type == "ip":
        ip = ipaddress.ip_address(normalized)
        if ip.is_private:
            notes.append("Private/RFC1918 or documentation-range address.")
    return {
        "source": "synthetic-lab-offline",
        "known_bad_synthetic": known_bad,
        "risk": "high" if known_bad else "unknown",
        "notes": notes,
    }
