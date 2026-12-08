"""Record-level best-practice checks: SOA, NS, CAA, TXT."""

from __future__ import annotations

from dnstool.checks._base import is_ip_address, make, records, register, txt_records
from dnstool.models import (
    CheckCategory,
    CheckResult,
    CheckSeverity,
    DNSRecord,
    DomainResult,
    RecordType,
)

REC = CheckCategory.RECORDS
CRIT, WARN, INFO, PASS = (
    CheckSeverity.CRITICAL,
    CheckSeverity.WARNING,
    CheckSeverity.INFO,
    CheckSeverity.PASS,
)

_KNOWN_CAA_TAGS = {
    "issue",
    "issuewild",
    "iodef",
    "issuemail",
    "issuevmc",
    "contactemail",
    "contactphone",
}


@register("soa_best_practices", category=REC, record_types={RecordType.SOA})
def check_soa_best_practices(result: DomainResult) -> CheckResult:
    """SOA: sensible timer values (refresh/retry/expire/minimum) and metadata."""
    soas = records(result, RecordType.SOA)

    if not soas:
        return make(
            "soa_best_practices",
            WARN,
            "No SOA record found; zone metadata is missing.",
            category=REC,
            record_type=RecordType.SOA,
            details="If this name is not a zone apex, check the zone's own apex instead.",
            remediation="Query the zone apex, or fix the zone's SOA.",
        )

    soa = soas[0]
    issues: list[str] = []
    if soa.mname is None or not soa.mname.endswith("."):
        issues.append("mname is not a canonical hostname")
    if soa.serial is None or soa.serial <= 0:
        issues.append("serial is missing or zero")

    refresh, retry = soa.refresh or 0, soa.retry or 0
    expire, minimum = soa.expire or 0, soa.minimum or 0

    if refresh <= 0:
        issues.append("refresh must be positive")
    elif refresh > 86400:
        issues.append(f"refresh ({refresh}s) exceeds the 24h recommended maximum")
    if retry <= 0:
        issues.append("retry must be positive")
    elif refresh > 0 and retry >= refresh:
        issues.append("retry should be less than refresh")
    if expire < 604800:
        issues.append(f"expire ({expire}s) is below the 7-day recommended minimum")
    if minimum <= 0:
        issues.append("minimum (negative TTL) must be positive")
    elif minimum > 86400:
        issues.append(f"minimum ({minimum}s) exceeds the 24h recommended maximum")

    if issues:
        return make(
            "soa_best_practices",
            WARN,
            f"{len(issues)} SOA parameter issue(s).",
            category=REC,
            details="; ".join(issues),
            record_type=RecordType.SOA,
            remediation="Typical values: refresh 3600-86400, retry < refresh, expire >= 1209600, "
            "minimum 300-86400.",
        )

    return make(
        "soa_best_practices",
        PASS,
        "SOA parameters are within recommended ranges.",
        category=REC,
        details=(
            f"serial={soa.serial} refresh={refresh} retry={retry} expire={expire} minimum={minimum}"
        ),
        record_type=RecordType.SOA,
    )


@register("ns_best_practices", category=REC, record_types={RecordType.NS})
def check_ns_best_practices(result: DomainResult) -> CheckResult:
    """NS: presence, canonical hostnames, and redundancy."""
    nss = records(result, RecordType.NS)

    if not nss:
        delegation = result.probes.delegation
        if delegation is not None and delegation.zone and not delegation.is_apex:
            return make(
                "ns_best_practices",
                INFO,
                f"{result.domain} is not a zone apex (it lives in {delegation.zone.rstrip('.')}); "
                "it has no NS records of its own.",
                category=REC,
                record_type=RecordType.NS,
            )
        return make(
            "ns_best_practices",
            CRIT,
            "No NS records found; the zone delegation is broken.",
            category=REC,
            record_type=RecordType.NS,
            remediation=(
                "Publish at least two NS records at the apex and matching delegation at the parent."
            ),
        )

    hosts = [ns.value.strip().lower() for ns in nss]
    issues: list[str] = []
    for host in hosts:
        if is_ip_address(host):
            issues.append(f"NS {host!r} is an IP literal; a hostname is required")
        elif not host.endswith("."):
            issues.append(f"NS {host!r} is not canonical (missing trailing dot)")
    if len(set(hosts)) == 1:
        issues.append("single nameserver; consider adding redundancy")

    if issues:
        return make(
            "ns_best_practices",
            WARN,
            f"{len(nss)} NS record(s) with issues.",
            category=REC,
            details="; ".join(issues),
            record_type=RecordType.NS,
            remediation="Use at least two canonical nameserver hostnames.",
        )

    return make(
        "ns_best_practices",
        PASS,
        f"{len(nss)} canonical NS record(s) with redundancy.",
        category=REC,
        record_type=RecordType.NS,
    )


@register("caa_best_practices", category=REC, record_types={RecordType.CAA})
def check_caa_best_practices(result: DomainResult) -> CheckResult:
    """CAA: presence and tags restricting certificate issuance.

    CAA is optional hardening; a missing record is informational and does
    not affect the score.
    """
    caas = records(result, RecordType.CAA)

    if not caas:
        return make(
            "caa_best_practices",
            INFO,
            "No CAA records found; any certificate authority may issue for this domain.",
            category=REC,
            record_type=RecordType.CAA,
            details='Publish e.g. CAA 0 issue "letsencrypt.org" for each CA you use.',
        )

    tags = [(c.tag or "").lower() for c in caas]
    unknown = sorted({t for t in tags if t not in _KNOWN_CAA_TAGS})
    if unknown:
        return make(
            "caa_best_practices",
            WARN,
            f"CAA records use unknown tag(s): {', '.join(unknown)}.",
            category=REC,
            record_type=RecordType.CAA,
            remediation="Check for typos; unknown critical-flagged tags block all issuance.",
        )
    if "issue" not in tags:
        return make(
            "caa_best_practices",
            INFO,
            "CAA records exist but no 'issue' tag restricts certificate issuance.",
            category=REC,
            record_type=RecordType.CAA,
        )

    notes = []
    if "iodef" not in tags:
        notes.append("no iodef contact for CA violation reports")
    if "issuewild" not in tags:
        notes.append("wildcard issuance follows the 'issue' list (no issuewild)")
    issuers = sorted({c.value.split(" ", 2)[-1].strip('"') for c in caas if c.tag == "issue"})
    return make(
        "caa_best_practices",
        PASS,
        "CAA records restrict which certificate authorities may issue.",
        category=REC,
        details=f"Allowed: {', '.join(issuers)}" + ("; " + "; ".join(notes) if notes else ""),
        record_type=RecordType.CAA,
    )


@register("txt_best_practices", category=REC, record_types={RecordType.TXT})
def check_txt_best_practices(result: DomainResult) -> CheckResult:
    """TXT: records within RFC 1035 string size limits.

    RFC 1035 caps each TXT character-string at 255 bytes. A long value may be
    split across multiple character-strings in one record, so the limit is
    applied per string (``DNSRecord.txt_strings``) rather than to the joined value.
    """
    txts = txt_records(result)

    if not txts:
        return make(
            "txt_best_practices",
            INFO,
            "No TXT records found.",
            category=REC,
            record_type=RecordType.TXT,
        )

    violations: list[tuple[DNSRecord, list[tuple[int, int]]]] = []
    for record in txts:
        strings = record.txt_strings or [record.value]
        oversized = [(i, len(s.encode())) for i, s in enumerate(strings) if len(s.encode()) > 255]
        if oversized:
            violations.append((record, oversized))

    if violations:
        names = ", ".join(sorted({r.name for r, _ in violations}))
        return make(
            "txt_best_practices",
            WARN,
            f"{len(violations)} TXT record(s) contain character-strings exceeding 255 bytes.",
            category=REC,
            details=f"Records at: {names}",
            record_type=RecordType.TXT,
            remediation="Split long values into multiple quoted strings of <=255 bytes.",
        )

    return make(
        "txt_best_practices",
        PASS,
        f"{len(txts)} TXT record(s) within RFC 1035 string size limits.",
        category=REC,
        record_type=RecordType.TXT,
    )
