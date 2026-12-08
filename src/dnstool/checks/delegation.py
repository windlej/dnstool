"""Delegation health checks backed by direct authoritative-server probes."""

from __future__ import annotations

import ipaddress

from dnstool.authority import DelegationReport
from dnstool.checks._base import make, register
from dnstool.models import CheckCategory, CheckResult, CheckSeverity, DomainResult, RecordType

DEL = CheckCategory.DELEGATION
CRIT, WARN, INFO, PASS = (
    CheckSeverity.CRITICAL,
    CheckSeverity.WARNING,
    CheckSeverity.INFO,
    CheckSeverity.PASS,
)


def _short(name: str) -> str:
    return name.rstrip(".")


@register("delegation", category=DEL, needs={"delegation"})
def check_delegation(result: DomainResult) -> list[CheckResult]:
    """Delegation: NS count, reachability, lameness, serial/NS consistency, glue,
    network diversity, TCP/EDNS support, open recursion and zone transfers."""
    rep = result.probes.delegation
    if rep is None:
        return [make("delegation", INFO, "Delegation was not analyzed.", category=DEL)]
    if rep.nxdomain:
        return [
            make(
                "delegation",
                CRIT,
                f"{result.domain} does not exist (NXDOMAIN).",
                category=DEL,
                details="; ".join(rep.errors) or None,
                remediation="Check the spelling, or that the domain is registered and delegated.",
            )
        ]
    if rep.zone is None or not rep.hosts:
        return [
            make(
                "delegation",
                CRIT,
                "Could not trace the delegation from the root.",
                category=DEL,
                details="; ".join(rep.errors) or None,
                remediation="Check that the registrar's nameserver list points at working servers.",
            )
        ]
    zone = _short(rep.zone)
    out: list[CheckResult] = []
    out.append(_ns_count(rep, zone))
    out.append(_consistency(rep, zone))
    out.append(_glue(rep, zone))
    if rep.probes:
        out.extend(_probe_checks(rep, zone))
    out.append(_diversity(rep, zone))
    return out


def _ns_count(rep: DelegationReport, zone: str) -> CheckResult:
    names = sorted(set(rep.parent_ns) | set(rep.child_ns))
    if len(names) < 2:
        return make(
            "delegation_ns_count",
            CRIT,
            f"{zone} has only {len(names)} nameserver; RFC 1034 requires at least two.",
            category=DEL,
            record_type=RecordType.NS,
            remediation="Add a second nameserver, ideally on a different network/provider.",
        )
    return make(
        "delegation_ns_count",
        PASS,
        f"{zone} is served by {len(names)} nameservers.",
        category=DEL,
        details=", ".join(_short(n) for n in names),
        record_type=RecordType.NS,
    )


def _consistency(rep: DelegationReport, zone: str) -> CheckResult:
    issues: list[str] = []
    if rep.parent_ns and rep.child_ns and set(rep.parent_ns) != set(rep.child_ns):
        only_parent = sorted(set(rep.parent_ns) - set(rep.child_ns))
        only_child = sorted(set(rep.child_ns) - set(rep.parent_ns))
        if only_parent:
            issues.append(
                f"only at parent ({rep.parent_zone and _short(rep.parent_zone) or 'parent'}): "
                + ", ".join(map(_short, only_parent))
            )
        if only_child:
            issues.append("only in zone: " + ", ".join(map(_short, only_child)))
    views = {tuple(p.ns_set) for p in rep.probes if p.reachable and p.ns_set}
    if len(views) > 1:
        issues.append(f"authoritative servers return {len(views)} different NS sets")
    if issues:
        return make(
            "delegation_consistency",
            WARN,
            f"NS records for {zone} differ between the parent and the zone.",
            category=DEL,
            details="; ".join(issues),
            record_type=RecordType.NS,
            remediation="Make the registrar's NS list and the zone's own NS records identical.",
        )
    return make(
        "delegation_consistency",
        PASS,
        "Parent delegation and the zone's NS records agree.",
        category=DEL,
        record_type=RecordType.NS,
    )


def _glue(rep: DelegationReport, zone: str) -> CheckResult:
    zone_fqdn = zone.lower() + "."
    parent = (rep.parent_zone or "").lower()
    issues: list[str] = []
    severity = PASS
    for host in rep.hosts:
        in_bailiwick = host.name.lower().endswith("." + zone_fqdn) or host.name.lower() == zone_fqdn
        if host.resolve_error:
            issues.append(f"{_short(host.name)}: {host.resolve_error}")
            severity = CRIT
            continue
        if host.in_parent and in_bailiwick and not host.glue:
            issues.append(f"{_short(host.name)} is inside {zone} but the parent has no glue for it")
            severity = CRIT
        if host.glue and host.resolved:
            # Compare per address family, only where both sides have data.
            for v6 in (False, True):
                glue = {a for a in host.glue if (":" in a) == v6}
                resolved = {a for a in host.resolved if (":" in a) == v6}
                if glue and resolved and glue != resolved:
                    fam = "AAAA" if v6 else "A"
                    issues.append(
                        f"{_short(host.name)} glue {', '.join(sorted(glue))} differs from its "
                        f"{fam} records {', '.join(sorted(resolved))}"
                    )
                    severity = CRIT if severity == CRIT else WARN
    if issues:
        return make(
            "delegation_glue",
            severity,
            f"{len(issues)} nameserver address problem(s).",
            category=DEL,
            details="; ".join(issues),
            remediation=f"Update glue records at the registrar for {parent or 'the parent zone'}.",
        )
    return make(
        "delegation_glue",
        PASS,
        "All nameserver hostnames resolve and glue is consistent.",
        category=DEL,
    )


def _probe_checks(rep: DelegationReport, zone: str) -> list[CheckResult]:
    out: list[CheckResult] = []
    total = len(rep.probes)
    unreachable = [p for p in rep.probes if not p.reachable]
    reachable = [p for p in rep.probes if p.reachable]

    if unreachable:
        sev = CRIT if len(unreachable) == total else WARN
        out.append(
            make(
                "delegation_reachability",
                sev,
                f"{len(unreachable)} of {total} nameserver address(es) did not answer.",
                category=DEL,
                details="; ".join(f"{_short(p.host)} ({p.ip}): {p.error}" for p in unreachable),
                remediation="Check firewalls (UDP+TCP 53) and that the server is running.",
            )
        )
    else:
        fastest = min((p.rtt_ms for p in reachable), default=0.0)
        slowest = max((p.rtt_ms for p in reachable), default=0.0)
        out.append(
            make(
                "delegation_reachability",
                PASS,
                f"All {total} nameserver address(es) answered.",
                category=DEL,
                details=f"response times {fastest:.0f}-{slowest:.0f} ms"
                + ("" if rep.ipv6_tested else "; IPv6 not tested (no IPv6 route from this host)"),
            )
        )

    lame = [p for p in reachable if not p.authoritative]
    if lame:
        out.append(
            make(
                "delegation_lame",
                CRIT,
                f"{len(lame)} lame delegation(s): server does not answer authoritatively for "
                f"{zone}.",
                category=DEL,
                details="; ".join(f"{_short(p.host)} ({p.ip}) rcode={p.rcode}" for p in lame),
                remediation="Remove the server from the NS list or load the zone on it.",
            )
        )
    else:
        out.append(
            make(
                "delegation_lame",
                PASS,
                "Every responding server is authoritative for the zone.",
                category=DEL,
            )
        )

    serials = rep.serials
    if len(serials) > 1:
        details = "; ".join(
            f"serial {s}: {', '.join(sorted(set(hosts)))}" for s, hosts in sorted(serials.items())
        )
        out.append(
            make(
                "delegation_serials",
                WARN,
                f"Nameservers disagree on the SOA serial ({len(serials)} different values).",
                category=DEL,
                details=details
                + ". Normal for a few seconds after a change; persistent drift means a "
                "secondary is not transferring, or providers are not synchronized.",
                record_type=RecordType.SOA,
                remediation="Check zone transfers/NOTIFY to secondaries, or multi-provider sync.",
            )
        )
    elif serials:
        out.append(
            make(
                "delegation_serials",
                PASS,
                f"All nameservers serve SOA serial {next(iter(serials))}.",
                category=DEL,
                record_type=RecordType.SOA,
            )
        )

    no_tcp = [p for p in reachable if p.tcp_ok is False]
    no_edns = [p for p in reachable if p.edns_ok is False]
    proto_issues = [f"{_short(p.host)} ({p.ip}) does not answer over TCP" for p in no_tcp]
    proto_issues += [f"{_short(p.host)} ({p.ip}) does not support EDNS" for p in no_edns]
    out.append(
        make(
            "delegation_protocols",
            WARN if proto_issues else PASS,
            f"{len(proto_issues)} protocol compliance issue(s)."
            if proto_issues
            else "All servers answer over UDP and TCP with EDNS.",
            category=DEL,
            details="; ".join(proto_issues) or None,
            remediation="Allow TCP 53 (RFC 7766) and enable EDNS (RFC 6891).",
        )
    )

    open_rec = [p for p in reachable if p.open_recursion]
    out.append(
        make(
            "delegation_open_recursion",
            WARN if open_rec else PASS,
            f"{len(open_rec)} authoritative server(s) also act as open recursive resolvers."
            if open_rec
            else "No authoritative server offers open recursion.",
            category=DEL,
            details="; ".join(f"{_short(p.host)} ({p.ip})" for p in open_rec) or None,
            remediation=(
                "Disable recursion on authoritative servers; open resolvers are abused for DDoS."
            ),
        )
    )

    if rep.axfr_tested:
        axfr = [p for p in reachable if p.axfr_allowed]
        out.append(
            make(
                "delegation_axfr",
                CRIT if axfr else PASS,
                f"{len(axfr)} server(s) allow anyone to transfer the whole zone (AXFR)."
                if axfr
                else "No server allows public zone transfers.",
                category=DEL,
                details="; ".join(f"{_short(p.host)} ({p.ip})" for p in axfr) or None,
                remediation="Restrict AXFR to your secondaries' addresses or TSIG keys.",
            )
        )
    return out


def _diversity(rep: DelegationReport, zone: str) -> CheckResult:
    v4 = [a for h in rep.hosts for a in h.addresses if ":" not in a]
    v6 = [a for h in rep.hosts for a in h.addresses if ":" in a]
    nets = {ipaddress.ip_network(f"{a}/24", strict=False) for a in v4}
    notes: list[str] = []
    severity = PASS
    if len(v4) > 1 and len(nets) == 1:
        notes.append(
            f"all IPv4 addresses are in {next(iter(nets))}; one outage takes the zone down"
        )
        severity = WARN
    has_v6 = bool(v6) or any(":" in g for h in rep.hosts for g in h.glue)
    if not has_v6 and rep.ipv6_tested:
        notes.append("no IPv6 nameserver addresses")
    if severity == WARN:
        return make(
            "delegation_diversity",
            WARN,
            f"Nameservers for {zone} lack network diversity.",
            category=DEL,
            details="; ".join(notes),
            remediation="Use nameservers in different networks (RFC 2182), e.g. a second provider.",
        )
    return make(
        "delegation_diversity",
        PASS,
        f"Nameservers span {len(nets)} IPv4 /24 network(s).",
        category=DEL,
        details="; ".join(notes) or None,
    )
