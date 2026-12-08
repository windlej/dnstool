"""Check registry and shared helpers."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable

from dnstool.models import (
    CheckCategory,
    CheckResult,
    CheckSeverity,
    DNSRecord,
    DomainResult,
    RecordType,
)

CheckOutput = CheckResult | list[CheckResult]
CheckFn = Callable[[DomainResult], CheckOutput]

#: Registry mapping a check name to its implementation.
CHECK_REGISTRY: dict[str, CheckFn] = {}

#: Analyses each check needs gathered before it runs (see ``checks.gather_probes``).
CHECK_NEEDS: dict[str, set[str]] = {}

#: Record types each check reads from ``DomainResult.unique_records``.
CHECK_RECORD_TYPES: dict[str, set[RecordType]] = {}

#: Category of each registered check (for --only filtering and listings).
CHECK_CATEGORY: dict[str, CheckCategory] = {}


class UnknownCheckError(ValueError):
    """Raised when a configured check name is not in the registry."""


def register(
    name: str,
    *,
    category: CheckCategory = CheckCategory.RECORDS,
    needs: set[str] | None = None,
    record_types: set[RecordType] | None = None,
) -> Callable[[CheckFn], CheckFn]:
    """Register a check under ``name``.

    ``needs`` names analyses (``mail``, ``spf``, ``dnssec``, ``delegation``,
    ``hygiene``) to gather first; ``record_types`` are fetched if the base
    query did not include them.
    """

    def deco(fn: CheckFn) -> CheckFn:
        CHECK_REGISTRY[name] = fn
        CHECK_NEEDS[name] = set(needs or ())
        CHECK_RECORD_TYPES[name] = set(record_types or ())
        CHECK_CATEGORY[name] = category
        return fn

    return deco


def fqdn(name: str) -> str:
    return f"{name.rstrip('.')}.".lower()


def records(result: DomainResult, rtype: RecordType) -> list[DNSRecord]:
    return result.unique_records.get(rtype, [])


def txt_records(result: DomainResult) -> list[DNSRecord]:
    return records(result, RecordType.TXT)


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.rstrip("."))
    except ValueError:
        return False
    return True


def mx_host(record: DNSRecord) -> str:
    parts = record.value.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].isdigit():
        return parts[1]
    return record.value.strip()


def make(
    name: str,
    severity: CheckSeverity,
    message: str,
    *,
    category: CheckCategory,
    details: str | None = None,
    record_type: RecordType | None = None,
    remediation: str | None = None,
) -> CheckResult:
    return CheckResult(
        name=name,
        severity=severity,
        message=message,
        details=details,
        record_type=record_type,
        category=category,
        remediation=remediation
        if severity in (CheckSeverity.CRITICAL, CheckSeverity.WARNING)
        else None,
    )


def worst(*severities: CheckSeverity) -> CheckSeverity:
    return min(severities, key=lambda s: s.rank)


def semicolon_tags(value: str) -> dict[str, str]:
    """Parse ``key=value; key2=value2`` style tags, lower-casing values."""
    tags: dict[str, str] = {}
    for part in value.split(";"):
        key, _, val = part.partition("=")
        if key.strip():
            tags[key.strip().lower()] = val.strip().lower()
    return tags
