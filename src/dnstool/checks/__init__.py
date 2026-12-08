"""Compliance and best-practice checks.

Running checks is two phases:

1. :func:`gather_probes` collects whatever the selected checks need beyond the
   base query: the delegation (traced from the root), DNSSEC validation, the
   SPF include tree, mail records (DMARC/DKIM/MTA-STS/...) and hygiene probes.
   The delegation is resolved first because the others depend on the zone
   apex; everything else runs concurrently.
2. :func:`run_checks` evaluates registered checks against the augmented
   :class:`~dnstool.models.DomainResult`. Each check returns one or more
   :class:`~dnstool.models.CheckResult` objects.

New checks are added by decorating a function with ``@register("name")``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone

import dns.exception

from dnstool.authority import DelegationReport, discover_delegation
from dnstool.checks import delegation as _delegation  # noqa: F401  (registers checks)
from dnstool.checks import dnssec as _dnssec_checks  # noqa: F401
from dnstool.checks import email as _email  # noqa: F401
from dnstool.checks import hygiene as _hygiene_checks  # noqa: F401
from dnstool.checks import records as _records  # noqa: F401
from dnstool.checks._base import (
    CHECK_CATEGORY,
    CHECK_NEEDS,
    CHECK_RECORD_TYPES,
    CHECK_REGISTRY,
    UnknownCheckError,
    register,
)
from dnstool.config import DEFAULT_CHECKS, Config
from dnstool.dns_engine import DNSClient, DNSEngineError, run_sync
from dnstool.dnssec import analyze_dnssec
from dnstool.hygiene import analyze_hygiene
from dnstool.mail import DEFAULT_DKIM_SELECTORS, analyze_mail
from dnstool.models import (
    CheckCategory,
    CheckResult,
    CheckSeverity,
    ComplianceReport,
    DNSRecord,
    DNSServerStatus,
    DomainResult,
    ProbeData,
    RecordType,
    ServerResponse,
)
from dnstool.spf import analyze_spf

__all__ = [
    "CHECK_CATEGORY",
    "CHECK_REGISTRY",
    "DEFAULT_DKIM_SELECTORS",
    "Audit",
    "ProbeOptions",
    "UnknownCheckError",
    "audit",
    "audit_async",
    "gather_probes",
    "register",
    "run_checks",
    "run_compliance",
    "with_compliance_probes",
]

PROBE_SERVER = "probe"


@dataclass
class ProbeOptions:
    """Tunables for the probe phase."""

    dkim_selectors: list[str] = field(default_factory=lambda: list(DEFAULT_DKIM_SELECTORS))
    hygiene_hosts: list[str] | None = None
    axfr: bool = False
    fetch_mta_sts: bool = True

    @classmethod
    def from_config(cls, cfg: Config, domain: str | None = None) -> ProbeOptions:
        selectors = list(DEFAULT_DKIM_SELECTORS) + list(cfg.dkim_selectors)
        hosts = list(cfg.hygiene_hosts) if cfg.hygiene_hosts else None
        domain_cfg = cfg.domains.get(domain) if domain else None
        if domain_cfg is not None:
            selectors = list(domain_cfg.dkim_selectors) + selectors
        return cls(
            dkim_selectors=list(dict.fromkeys(selectors)),
            hygiene_hosts=hosts,
            axfr=cfg.test_axfr,
            fetch_mta_sts=cfg.fetch_mta_sts,
        )


@dataclass
class Audit:
    """A base query, the probes gathered for it, and the resulting report."""

    result: DomainResult
    report: ComplianceReport


def _validate_names(names: Iterable[str]) -> list[str]:
    out = list(names)
    for name in out:
        if name not in CHECK_REGISTRY:
            available = ", ".join(sorted(CHECK_REGISTRY))
            raise UnknownCheckError(f"unknown check {name!r}; available: {available}")
    return out


def _needs(names: list[str]) -> set[str]:
    return set().union(*(CHECK_NEEDS[n] for n in names)) if names else set()


async def _delegation_for(
    domain: str, client: DNSClient, names: list[str], opts: ProbeOptions
) -> DelegationReport | None:
    """Delegation report if any selected check depends on it (never raises)."""
    needs = _needs(names)
    if not needs & {"delegation", "dnssec", "mail", "hygiene"}:
        return None
    try:
        return await discover_delegation(
            domain,
            client.resolver,
            timeout=min(client.timeout, 3.0),
            probe="delegation" in needs,
            axfr=opts.axfr,
        )
    except (dns.exception.DNSException, DNSEngineError, OSError):
        return None


async def gather_probes(
    result: DomainResult,
    client: DNSClient,
    check_names: Iterable[str] | None = None,
    options: ProbeOptions | None = None,
    *,
    delegation: DelegationReport | None = None,
) -> DomainResult:
    """Return a copy of ``result`` with the probe data the checks need.

    ``delegation`` may be passed in when it was already discovered (e.g.
    concurrently with the base query). Probe failures never raise; they are
    recorded in ``probes.errors`` and the affected checks fall back to
    record-only analysis.
    """
    names = _validate_names(check_names if check_names is not None else DEFAULT_CHECKS)
    opts = options or ProbeOptions()
    needs = _needs(names)
    rtypes: set[RecordType] = (
        set().union(*(CHECK_RECORD_TYPES[n] for n in names)) if names else set()
    )
    resolver = client.resolver
    domain = result.domain.rstrip(".")
    probes = ProbeData()

    deleg = delegation
    if deleg is None:
        deleg = await _delegation_for(domain, client, names, opts)
    if deleg is not None:
        probes.nxdomain = deleg.nxdomain
        if deleg.zone is None and deleg.errors:
            probes.errors.append("delegation: " + "; ".join(deleg.errors))
    if "delegation" in needs:
        probes.delegation = deleg
    zone = deleg.zone.rstrip(".") if deleg is not None and deleg.zone else None
    is_apex = deleg.is_apex if deleg is not None and deleg.zone else None
    auth_ips = [ip for h in deleg.hosts for ip in h.addresses] if deleg is not None else []
    nxdomain = deleg is not None and deleg.nxdomain

    present = set(result.unique_records)
    missing = sorted(rtypes - present, key=lambda t: t.value)
    have_mx = RecordType.MX in present

    async def fetch_missing() -> list[DNSRecord]:
        answers = await asyncio.gather(*(resolver.records(domain, t) for t in missing))
        return [r for recs in answers for r in recs]

    jobs: dict[str, object] = {"records": fetch_missing()}
    if not nxdomain:
        if "mail" in needs:
            jobs["mail"] = analyze_mail(
                domain,
                resolver,
                mx_records=result.unique_records.get(RecordType.MX, []) if have_mx else None,
                org_domain=zone if zone and is_apex is False else None,
                selectors=opts.dkim_selectors,
                timeout=client.timeout,
                fetch_mta_sts=opts.fetch_mta_sts,
            )
        if "spf" in needs:
            jobs["spf"] = analyze_spf(domain, resolver)
        if "dnssec" in needs:
            jobs["dnssec"] = analyze_dnssec(
                zone or domain, resolver, servers=auth_ips or None, timeout=min(client.timeout, 3.0)
            )
        if "hygiene" in needs:
            jobs["hygiene"] = analyze_hygiene(
                domain, resolver, is_apex=is_apex, hostnames=opts.hygiene_hosts
            )

    keys = list(jobs)
    outcomes = await asyncio.gather(*jobs.values(), return_exceptions=True)  # type: ignore[call-overload]
    extra: list[DNSRecord] = []
    for key, outcome in zip(keys, outcomes, strict=True):
        if isinstance(outcome, BaseException):
            if not isinstance(outcome, Exception):
                raise outcome
            probes.errors.append(f"{key}: {outcome}")
            continue
        if key == "records":
            extra.extend(outcome)
        else:
            setattr(probes, key, outcome)
    if probes.mail is not None:
        extra.extend(probes.mail.txt_records)

    responses = list(result.server_responses)
    if extra:
        responses.append(
            ServerResponse(server=PROBE_SERVER, status=DNSServerStatus.OK, records=extra)
        )
    return DomainResult(
        domain=result.domain,
        queried_at=result.queried_at,
        server_responses=responses,
        source=result.source,
        probes=probes,
    )


def with_compliance_probes(
    result: DomainResult,
    client: DNSClient | None = None,
    check_names: Iterable[str] | None = None,
    options: ProbeOptions | None = None,
) -> DomainResult:
    """Synchronous :func:`gather_probes`."""
    return run_sync(gather_probes(result, client or DNSClient(), check_names, options))


def run_checks(result: DomainResult, check_names: Iterable[str] | None = None) -> ComplianceReport:
    """Run the named (or default) checks against a ``DomainResult``."""
    names = _validate_names(check_names if check_names is not None else DEFAULT_CHECKS)
    if result.probes.nxdomain:
        return ComplianceReport(
            domain=result.domain,
            checked_at=datetime.now(timezone.utc),
            checks=[
                CheckResult(
                    name="domain_exists",
                    severity=CheckSeverity.CRITICAL,
                    message=(
                        f"{result.domain} does not exist (NXDOMAIN); other checks were skipped."
                    ),
                    category=CheckCategory.DELEGATION,
                    remediation=(
                        "Check the spelling, or that the domain is registered and delegated."
                    ),
                )
            ],
        )
    check_results: list[CheckResult] = []
    for name in names:
        output = CHECK_REGISTRY[name](result)
        if isinstance(output, list):
            check_results.extend(output)
        else:
            check_results.append(output)
    return ComplianceReport(
        domain=result.domain,
        checked_at=datetime.now(timezone.utc),
        checks=check_results,
    )


async def audit_async(
    domain: str | DomainResult,
    client: DNSClient | None = None,
    check_names: Iterable[str] | None = None,
    options: ProbeOptions | None = None,
    record_types: Iterable[RecordType] | None = None,
) -> Audit:
    """Query (unless given a result), probe, and check a domain."""
    client = client or DNSClient()
    names = _validate_names(check_names if check_names is not None else client.config.checks)
    name = domain.domain if isinstance(domain, DomainResult) else domain
    opts = options or ProbeOptions.from_config(client.config, name)
    if isinstance(domain, DomainResult):
        base = domain
        deleg = await _delegation_for(name, client, names, opts)
    else:
        # The base query and the root trace are independent: run them together.
        base, deleg = await asyncio.gather(
            client.query_domain_async(domain, record_types),
            _delegation_for(name, client, names, opts),
        )
    augmented = await gather_probes(base, client, names, opts, delegation=deleg)
    return Audit(result=augmented, report=run_checks(augmented, names))


def audit(
    domain: str | DomainResult,
    client: DNSClient | None = None,
    check_names: Iterable[str] | None = None,
    options: ProbeOptions | None = None,
    record_types: Iterable[RecordType] | None = None,
) -> Audit:
    """Synchronous :func:`audit_async`."""
    return run_sync(audit_async(domain, client, check_names, options, record_types))


def run_compliance(
    domain: str | DomainResult,
    client: DNSClient | None = None,
    check_names: Iterable[str] | None = None,
    options: ProbeOptions | None = None,
) -> ComplianceReport:
    """Compliance report for a fresh domain query or an existing ``DomainResult``."""
    names = list(check_names) if check_names is not None else list(DEFAULT_CHECKS)
    return audit(domain, client, names, options).report
