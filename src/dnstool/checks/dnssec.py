"""DNSSEC checks backed by full validation (``dnstool.dnssec``)."""

from __future__ import annotations

from dnstool.checks._base import make, records, register
from dnstool.dnssec import DnssecAnalysis
from dnstool.models import CheckCategory, CheckResult, CheckSeverity, DomainResult, RecordType

SEC = CheckCategory.DNSSEC
CRIT, WARN, INFO, PASS = (
    CheckSeverity.CRITICAL,
    CheckSeverity.WARNING,
    CheckSeverity.INFO,
    CheckSeverity.PASS,
)


@register("dnssec", category=SEC, needs={"dnssec"})
def check_dnssec(result: DomainResult) -> list[CheckResult]:
    """DNSSEC: chain of trust, signature validity, expiry, and algorithm hygiene."""
    analysis = result.probes.dnssec
    if analysis is None:
        return [_presence_only(result)]

    zone = analysis.zone.rstrip(".")
    a = analysis
    if a.status == "unsigned":
        return [
            make(
                "dnssec",
                WARN,
                f"DNSSEC is not enabled for {zone}; responses are not cryptographically validated.",
                category=SEC,
                remediation=(
                    "Enable DNSSEC signing at your DNS provider, then add the DS record "
                    "at your registrar."
                ),
            )
        ]
    if a.status == "indeterminate":
        return [
            make(
                "dnssec",
                INFO,
                f"DNSSEC state of {zone} could not be determined.",
                category=SEC,
                details="; ".join(a.problems) or None,
            )
        ]
    if a.status == "insecure-island":
        return [
            make(
                "dnssec",
                WARN,
                f"{zone} is signed but the parent has no DS record, so nothing validates it.",
                category=SEC,
                details=_key_summary(a),
                record_type=RecordType.DS,
                remediation="Publish the DS record (from your DNS provider) at your registrar.",
            )
        ]
    if a.status == "bogus":
        return [
            make(
                "dnssec",
                CRIT,
                f"DNSSEC for {zone} is broken; validating resolvers will fail to resolve it.",
                category=SEC,
                details="; ".join(a.problems) + f". {_key_summary(a)}",
                record_type=RecordType.DNSKEY,
                remediation=(
                    "Fix the DS at the registrar to match the current KSK, or re-sign the zone."
                ),
            )
        ]

    out = [
        make(
            "dnssec",
            PASS,
            f"DNSSEC chain of trust for {zone} validates.",
            category=SEC,
            details=_key_summary(a),
            record_type=RecordType.DNSKEY,
        )
    ]
    if a.warnings:
        out.append(
            make(
                "dnssec_hygiene",
                WARN,
                f"{len(a.warnings)} DNSSEC maintenance issue(s).",
                category=SEC,
                details="; ".join(a.warnings),
                remediation=(
                    "Roll to ECDSAP256SHA256 (13) keys with SHA-256 DS; set NSEC3 iterations to 0."
                ),
            )
        )
    else:
        exp = a.earliest_expiry.strftime("%Y-%m-%d %H:%M UTC") if a.earliest_expiry else "n/a"
        denial = a.denial.upper() if a.denial else "unknown"
        out.append(
            make(
                "dnssec_hygiene",
                PASS,
                "Modern algorithms, healthy signature lifetimes and denial settings.",
                category=SEC,
                details=f"earliest signature expiry {exp}; denial of existence {denial}"
                + ("; CDS published (automated DS updates)" if a.cds_published else ""),
            )
        )
    return out


def _key_summary(a: DnssecAnalysis) -> str:
    keys = ", ".join(f"{k.role} {k.key_tag} {k.algorithm_name}" for k in a.keys) or "no DNSKEY"
    ds = (
        ", ".join(
            f"DS {d.key_tag}/digest {d.digest_type}{' (matches)' if d.matched else ' (no match)'}"
            for d in a.ds
        )
        or "no DS"
    )
    return f"{keys}; {ds}"


def _presence_only(result: DomainResult) -> CheckResult:
    dnskey = records(result, RecordType.DNSKEY)
    if dnskey:
        return make(
            "dnssec",
            PASS,
            f"DNSSEC is enabled ({len(dnskey)} DNSKEY record(s) at the zone apex).",
            category=SEC,
            record_type=RecordType.DNSKEY,
        )
    if records(result, RecordType.DS):
        return make(
            "dnssec",
            PASS,
            "DNSSEC is enabled (DS records published at the parent zone).",
            category=SEC,
            record_type=RecordType.DS,
        )
    return make(
        "dnssec",
        WARN,
        "DNSSEC is not enabled; responses are not cryptographically validated.",
        category=SEC,
        remediation=(
            "Enable DNSSEC signing at your DNS provider, then add the DS record at your registrar."
        ),
    )
