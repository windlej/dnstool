"""Delegation discovery and authoritative-server health.

``trace`` resolves a name iteratively from the root, exactly as a recursive
resolver would, recording every referral. ``discover_delegation`` uses the
trace to find the zone apex, the parent's NS set and glue, the zone's own NS
set, and every nameserver address. With ``probe=True`` each authoritative
address is then interrogated directly (no recursion) for SOA serial, the AA
flag, its view of the NS set, TCP and EDNS support, open recursion and,
optionally, whether it allows zone transfers.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
from dataclasses import asdict, dataclass, field
from typing import Any

import dns.exception
import dns.flags
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.xfr
import dns.zone

from dnstool.dns_engine import Exchange, Resolver, exchange, hedged_exchange, validate_domain

#: IPv4 root server addresses (IANA root hints).
ROOT_SERVERS: dict[str, str] = {
    "a.root-servers.net.": "198.41.0.4",
    "b.root-servers.net.": "170.247.170.2",
    "c.root-servers.net.": "192.33.4.12",
    "d.root-servers.net.": "199.7.91.13",
    "e.root-servers.net.": "192.203.230.10",
    "f.root-servers.net.": "192.5.5.241",
    "g.root-servers.net.": "192.112.36.4",
    "h.root-servers.net.": "198.97.190.53",
    "i.root-servers.net.": "192.36.148.17",
    "j.root-servers.net.": "192.58.128.30",
    "k.root-servers.net.": "193.0.14.129",
    "l.root-servers.net.": "199.7.83.42",
    "m.root-servers.net.": "202.12.27.33",
}

#: Name used to test for open recursion; outside any zone we are probing.
_RECURSION_TEST_NAMES = ("example.org.", "example.net.")

_MAX_TRACE_STEPS = 24
_SERVERS_PER_STEP = 4


def _fqdn(name: str) -> str:
    return name.lower().rstrip(".") + "."


def _is_v6(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).version == 6
    except ValueError:
        return False


_ipv6_ok: bool | None = None


def ipv6_available() -> bool:
    """Whether this host can route IPv6 at all (cached)."""
    global _ipv6_ok
    if _ipv6_ok is None:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
                s.connect(("2001:503:ba3e::2:30", 53))  # a.root-servers.net
            _ipv6_ok = True
        except OSError:
            _ipv6_ok = False
    return _ipv6_ok


# --------------------------------------------------------------------------
# Trace
# --------------------------------------------------------------------------


@dataclass
class TraceStep:
    """One hop of an iterative resolution."""

    zone: str
    server_name: str
    server_ip: str
    rtt_ms: float
    rcode: str
    kind: str  # referral | answer | cname | nodata | nxdomain | error
    referral_zone: str | None = None
    referral_ns: list[str] = field(default_factory=list)
    glue: dict[str, list[str]] = field(default_factory=dict)
    ds_present: bool | None = None
    answer: list[str] = field(default_factory=list)
    authority_soa: str | None = None
    authoritative: bool = False
    error: str | None = None
    attempts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in (None, [], {})}


@dataclass
class TraceResult:
    qname: str
    rdtype: str
    steps: list[TraceStep] = field(default_factory=list)
    error: str | None = None

    @property
    def final(self) -> TraceStep | None:
        return self.steps[-1] if self.steps else None

    @property
    def total_ms(self) -> float:
        return round(sum(s.rtt_ms for s in self.steps), 3)

    def to_dict(self) -> dict[str, Any]:
        return {
            "qname": self.qname,
            "rdtype": self.rdtype,
            "total_ms": self.total_ms,
            "error": self.error,
            "steps": [s.to_dict() for s in self.steps],
        }


def _classify(ex: Exchange, qname: str, rdtype: str, zone: str) -> TraceStep | None:
    """Turn a response into a ``TraceStep``; ``None`` means lame/unusable."""
    resp = ex.response
    assert resp is not None
    rcode = dns.rcode.to_text(resp.rcode())
    step = TraceStep(
        zone=zone,
        server_name="",
        server_ip=ex.server,
        rtt_ms=ex.elapsed_ms,
        rcode=rcode,
        kind="error",
        authoritative=bool(resp.flags & dns.flags.AA),
    )
    for rr in resp.authority:
        if rr.rdtype == dns.rdatatype.SOA:
            step.authority_soa = str(rr.name)

    if resp.rcode() == dns.rcode.NXDOMAIN:
        step.kind = "nxdomain"
        return step
    if resp.rcode() != dns.rcode.NOERROR:
        return None

    if resp.answer:
        step.answer = [rr.to_text() for rr in resp.answer]
        want = dns.rdatatype.from_text(rdtype)
        has_type = any(rr.rdtype == want for rr in resp.answer)
        step.kind = "answer" if has_type else "cname"
        return step

    qn = dns.name.from_text(qname)
    zn = dns.name.from_text(zone)
    for rr in resp.authority:
        if rr.rdtype != dns.rdatatype.NS:
            continue
        # A usable referral moves strictly downward, towards the query name.
        if rr.name == zn or not rr.name.is_subdomain(zn) or not qn.is_subdomain(rr.name):
            continue
        step.kind = "referral"
        step.referral_zone = str(rr.name)
        step.referral_ns = sorted(str(rd.target).lower() for rd in rr)
        glue: dict[str, list[str]] = {}
        for add in resp.additional:
            if add.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
                glue.setdefault(str(add.name).lower(), []).extend(rd.address for rd in add)
        step.glue = {k: v for k, v in glue.items() if k in step.referral_ns}
        step.ds_present = any(
            a.rdtype == dns.rdatatype.DS and a.name == rr.name for a in resp.authority
        )
        return step

    if step.authoritative:
        step.kind = "nodata"
        return step
    return None  # upward referral or other lame response


async def _addresses_for(
    names: list[str], glue: dict[str, list[str]], resolver: Resolver, use_v6: bool
) -> list[tuple[str, str]]:
    """(ns name, ip) pairs for the next hop: glue first, otherwise resolve."""
    out: list[tuple[str, str]] = []
    missing = [n for n in names if not glue.get(n)]
    resolved = await asyncio.gather(*(resolver.addresses(n) for n in missing))
    lookup = dict(zip(missing, resolved, strict=True))
    for n in names:
        for ip in glue.get(n) or lookup.get(n, []):
            if use_v6 or not _is_v6(ip):
                out.append((n, ip))
    return out


async def _trace_hop(
    name: str,
    rdtype: str,
    zone: str,
    servers: list[tuple[str, str]],
    timeout: float,
    dnssec: bool,
) -> tuple[TraceStep | None, list[str]]:
    """Ask the servers for ``zone`` (hedged); returns the usable step and failed attempts."""
    attempts: list[str] = []
    names = {ip: ns_name for ns_name, ip in servers}
    classified: dict[int, TraceStep] = {}

    async def send(ip: str) -> Exchange:
        return await exchange(name, rdtype, ip, timeout, recursion_desired=False, dnssec=dnssec)

    def usable(ex: Exchange) -> bool:
        if not ex.ok:
            attempts.append(f"{names[ex.server]} ({ex.server}): {ex.error}")
            return False
        step = _classify(ex, name, rdtype, zone)
        if step is None:
            attempts.append(
                f"{names[ex.server]} ({ex.server}): lame or unusable response ({ex.rcode_text})"
            )
            return False
        classified[id(ex)] = step
        return True

    winner = await hedged_exchange(
        [ip for _, ip in servers[:_SERVERS_PER_STEP]], send, usable, delay=0.4
    )
    step = classified.get(id(winner)) if winner is not None else None
    if step is not None and winner is not None:
        step.server_name = names[winner.server]
        step.attempts = attempts
    return step, attempts


async def trace(
    qname: str,
    rdtype: str,
    resolver: Resolver,
    *,
    timeout: float = 3.0,
    dnssec: bool = True,
) -> TraceResult:
    """Iteratively resolve ``qname``/``rdtype`` from the root servers."""
    name = str(validate_domain(qname))
    rdtype = rdtype.upper()
    result = TraceResult(qname=name, rdtype=rdtype)
    use_v6 = ipv6_available()

    zone = "."
    servers = list(ROOT_SERVERS.items())
    random.shuffle(servers)

    for _ in range(_MAX_TRACE_STEPS):
        step, attempts = await _trace_hop(name, rdtype, zone, servers, timeout, dnssec)

        if step is None:
            result.steps.append(
                TraceStep(
                    zone=zone,
                    server_name="",
                    server_ip="",
                    rtt_ms=0.0,
                    rcode="ERROR",
                    kind="error",
                    error="no server for this zone gave a usable answer",
                    attempts=attempts,
                )
            )
            result.error = f"resolution failed at zone {zone}"
            return result

        result.steps.append(step)
        if step.kind != "referral":
            return result

        assert step.referral_zone is not None
        servers = await _addresses_for(step.referral_ns, step.glue, resolver, use_v6)
        random.shuffle(servers)
        if not servers:
            result.error = f"no addresses for the nameservers of {step.referral_zone}"
            return result
        zone = step.referral_zone

    result.error = "too many referrals"
    return result


# --------------------------------------------------------------------------
# Delegation report
# --------------------------------------------------------------------------


@dataclass
class NameserverHost:
    name: str
    addresses: list[str] = field(default_factory=list)
    glue: list[str] = field(default_factory=list)
    in_parent: bool = False
    in_child: bool = False
    resolve_error: str | None = None
    #: A/AAAA records of the hostname itself (independent of glue).
    resolved: list[str] = field(default_factory=list)


@dataclass
class ServerProbe:
    """Direct, non-recursive interrogation of one authoritative address."""

    host: str
    ip: str
    reachable: bool = False
    authoritative: bool = False
    rcode: str = ""
    serial: int | None = None
    rtt_ms: float = 0.0
    ns_set: list[str] = field(default_factory=list)
    tcp_ok: bool | None = None
    edns_ok: bool | None = None
    open_recursion: bool | None = None
    axfr_allowed: bool | None = None
    error: str | None = None


@dataclass
class DelegationReport:
    domain: str
    zone: str | None = None
    parent_zone: str | None = None
    parent_ns: list[str] = field(default_factory=list)
    child_ns: list[str] = field(default_factory=list)
    hosts: list[NameserverHost] = field(default_factory=list)
    probes: list[ServerProbe] = field(default_factory=list)
    ds_at_parent: bool | None = None
    trace: TraceResult | None = None
    nxdomain: bool = False
    ipv6_tested: bool = False
    axfr_tested: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def is_apex(self) -> bool:
        return self.zone is not None and _fqdn(self.zone) == _fqdn(self.domain)

    @property
    def serials(self) -> dict[int, list[str]]:
        out: dict[int, list[str]] = {}
        for p in self.probes:
            if p.serial is not None:
                out.setdefault(p.serial, []).append(f"{p.host.rstrip('.')} ({p.ip})")
        return out

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["trace"] = self.trace.to_dict() if self.trace else None
        return d


def _soa_owner(step: TraceStep) -> str | None:
    for line in step.answer:
        parts = line.split()
        if len(parts) >= 4 and parts[3] == "SOA":
            return _fqdn(parts[0])
    return _fqdn(step.authority_soa) if step.authority_soa else None


async def discover_delegation(
    domain: str,
    resolver: Resolver,
    *,
    timeout: float = 3.0,
    probe: bool = False,
    axfr: bool = False,
) -> DelegationReport:
    """Find the zone containing ``domain`` and describe its delegation.

    Never raises for DNS failures; problems are collected in ``errors``.
    """
    report = DelegationReport(domain=_fqdn(domain))
    try:
        validate_domain(domain)
    except ValueError as exc:
        report.errors.append(str(exc))
        return report

    tr = await trace(domain, "SOA", resolver, timeout=timeout)
    report.trace = tr
    if tr.error:
        report.errors.append(tr.error)
    final = tr.final
    if final is None or final.kind == "error":
        return report

    referrals = [s for s in tr.steps if s.kind == "referral"]
    if final.kind == "nxdomain":
        report.nxdomain = True
        owner = _soa_owner(final)
        report.errors.append(
            f"{report.domain} does not exist (NXDOMAIN from {owner or 'its parent zone'})"
        )
        return report
    report.zone = _soa_owner(final) or (referrals[-1].referral_zone if referrals else None)
    if report.zone is None:
        report.errors.append("could not determine the zone apex")
        return report

    parent_step = next(
        (s for s in reversed(referrals) if _fqdn(s.referral_zone or "") == report.zone),
        None,
    )
    glue: dict[str, list[str]] = {}
    if parent_step is not None:
        report.parent_zone = parent_step.zone
        report.parent_ns = list(parent_step.referral_ns)
        report.ds_at_parent = parent_step.ds_present
        glue = parent_step.glue
    elif referrals:
        # Parent and child share servers, so no referral was handed out.
        report.parent_zone = referrals[-1].referral_zone
        report.errors.append(
            f"{report.zone} is served by the same servers as its parent; "
            "the parent delegation could not be observed separately"
        )

    # Child NS set, as published inside the zone by the server that answered.
    child_ex = await exchange(report.zone, "NS", final.server_ip, timeout, recursion_desired=False)
    if child_ex.ok:
        for rr in child_ex.answer_rrsets("NS"):
            if _fqdn(str(rr.name)) == report.zone:
                report.child_ns = sorted(_fqdn(str(rd.target)) for rd in rr)
    if not report.child_ns and not report.parent_ns:
        report.errors.append("no NS records found at parent or child")
        return report

    use_v6 = ipv6_available()
    report.ipv6_tested = use_v6
    names = sorted(set(report.parent_ns) | set(report.child_ns))
    resolved = await asyncio.gather(*(resolver.addresses(n) for n in names))
    for host_name, addrs in zip(names, resolved, strict=True):
        host = NameserverHost(
            name=host_name,
            glue=list(glue.get(host_name, [])),
            in_parent=host_name in report.parent_ns,
            in_child=host_name in report.child_ns,
        )
        host.resolved = list(addrs)
        all_addrs = list(dict.fromkeys([*addrs, *host.glue]))
        host.addresses = [a for a in all_addrs if use_v6 or not _is_v6(a)]
        if not all_addrs:
            host.resolve_error = "hostname does not resolve to any address"
        host.addresses.sort(key=lambda a: (_is_v6(a), a))
        report.hosts.append(host)

    if probe:
        report.axfr_tested = axfr
        tasks = [
            probe_server(report.zone, host.name, ip, timeout=timeout, axfr=axfr)
            for host in report.hosts
            for ip in host.addresses
        ]
        report.probes = list(await asyncio.gather(*tasks))
    return report


async def probe_server(
    zone: str, host: str, ip: str, *, timeout: float = 3.0, axfr: bool = False
) -> ServerProbe:
    """Interrogate one authoritative address directly."""
    p = ServerProbe(host=host, ip=ip)
    test_name = next(n for n in _RECURSION_TEST_NAMES if not _fqdn(zone).endswith(n))

    soa, ns, soa_tcp, rec = await asyncio.gather(
        exchange(zone, "SOA", ip, timeout, recursion_desired=False),
        exchange(zone, "NS", ip, timeout, recursion_desired=False),
        exchange(zone, "SOA", ip, timeout, recursion_desired=False, force_tcp=True),
        exchange(test_name, "A", ip, timeout, recursion_desired=True),
    )

    if not soa.ok:
        p.error = soa.error
        p.rcode = soa.rcode_text
        p.tcp_ok = soa_tcp.ok
        return p

    assert soa.response is not None
    p.reachable = True
    p.rcode = soa.rcode_text
    p.rtt_ms = soa.elapsed_ms
    p.authoritative = soa.authoritative
    p.edns_ok = soa.response.edns >= 0
    p.tcp_ok = soa_tcp.ok and soa_tcp.rcode == dns.rcode.NOERROR
    for rr in soa.answer_rrsets("SOA"):
        for rd in rr:
            p.serial = int(rd.serial)
    for rr in ns.answer_rrsets("NS"):
        p.ns_set = sorted(_fqdn(str(rd.target)) for rd in rr)
    if rec.ok and rec.response is not None:
        ra = bool(rec.response.flags & dns.flags.RA)
        p.open_recursion = ra and rec.rcode == dns.rcode.NOERROR and bool(rec.response.answer)
    else:
        p.open_recursion = False
    if not p.authoritative:
        p.error = "lame: server does not answer authoritatively for the zone"
    if axfr:
        p.axfr_allowed = await asyncio.to_thread(_try_axfr, zone, ip, timeout)
    return p


def _try_axfr(zone: str, ip: str, timeout: float) -> bool:
    """True if the server hands out the zone over AXFR."""
    try:
        z = dns.zone.Zone(dns.name.from_text(zone))
        dns.query.inbound_xfr(ip, z, timeout=timeout, lifetime=timeout * 2)
    except (dns.exception.DNSException, dns.xfr.TransferError, OSError, EOFError, ValueError):
        return False
    return len(z.nodes) > 0
