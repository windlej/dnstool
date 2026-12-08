"""Propagation checks and resolver benchmarking.

``check_propagation`` asks a name's authoritative servers for the truth and
compares what a set of public resolvers currently hand out from their caches.
Public resolvers are anycast, so each answer reflects the instance nearest to
this machine; the comparison shows whether caches have caught up with a
change, not worldwide coverage.

``benchmark`` measures latency and reliability of resolvers.
"""

from __future__ import annotations

import asyncio
import statistics
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import dns.rcode
import dns.rdatatype

from dnstool.authority import discover_delegation
from dnstool.dns_engine import Exchange, Resolver, exchange, validate_domain

#: Well-known public resolvers (label, IPv4).
PUBLIC_RESOLVERS: list[tuple[str, str]] = [
    ("Google", "8.8.8.8"),
    ("Google 2", "8.8.4.4"),
    ("Cloudflare", "1.1.1.1"),
    ("Cloudflare 2", "1.0.0.1"),
    ("Quad9", "9.9.9.9"),
    ("OpenDNS", "208.67.222.222"),
    ("Level3/Lumen", "4.2.2.1"),
    ("AdGuard", "94.140.14.140"),
    ("CleanBrowsing", "185.228.168.9"),
    ("Control D", "76.76.2.0"),
    ("Hurricane Electric", "74.82.42.42"),
    ("Yandex", "77.88.8.8"),
    ("Quad101 (TW)", "101.101.101.101"),
    ("AliDNS (CN)", "223.5.5.5"),
    ("DNSPod (CN)", "119.29.29.29"),
]

#: Names used by ``benchmark`` (popular, so mostly measuring cache hits).
BENCH_NAMES = [
    "google.com",
    "youtube.com",
    "facebook.com",
    "wikipedia.org",
    "amazon.com",
    "microsoft.com",
    "apple.com",
    "github.com",
    "cloudflare.com",
    "netflix.com",
]


@dataclass
class PropagationRow:
    label: str
    ip: str
    kind: str  # "authoritative" | "resolver"
    rcode: str
    answers: list[str] = field(default_factory=list)
    ttl: int | None = None
    rtt_ms: float = 0.0
    error: str | None = None
    matches: bool | None = None


@dataclass
class PropagationReport:
    name: str
    rdtype: str
    rows: list[PropagationRow] = field(default_factory=list)
    expected: list[str] | None = None
    expected_rcode: str | None = None
    #: Authoritative servers hand out varying answers (round-robin/GeoDNS), so
    #: only the response code and CNAME chain can be compared.
    dynamic: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def resolver_rows(self) -> list[PropagationRow]:
        return [r for r in self.rows if r.kind == "resolver"]

    @property
    def matching(self) -> int:
        return sum(1 for r in self.resolver_rows if r.matches)

    @property
    def consistent(self) -> bool:
        rows = [r for r in self.resolver_rows if r.error is None]
        return bool(rows) and all(r.matches for r in rows)

    def groups(self) -> list[tuple[str, list[str], list[PropagationRow]]]:
        """Distinct answers seen, most common first: (rcode, answers, rows)."""
        buckets: dict[tuple[str, tuple[str, ...]], list[PropagationRow]] = {}
        for row in self.rows:
            if row.error is None:
                buckets.setdefault((row.rcode, tuple(row.answers)), []).append(row)
        ordered = sorted(buckets.items(), key=lambda kv: -len(kv[1]))
        return [(rc, list(ans), rows) for (rc, ans), rows in ordered]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "rdtype": self.rdtype,
            "expected": self.expected,
            "expected_rcode": self.expected_rcode,
            "consistent": self.consistent,
            "dynamic": self.dynamic,
            "matching": self.matching,
            "resolvers": len(self.resolver_rows),
            "errors": self.errors,
            "rows": [r.__dict__ for r in self.rows],
        }


def normalize_answer(ex: Exchange, rdtype: str) -> tuple[list[str], int | None]:
    """Comparable answer set: records of ``rdtype`` plus the first CNAME hop."""
    if ex.response is None:
        return [], None
    qname = ex.qname.lower()
    out: set[str] = set()
    ttl: int | None = None
    for rr in ex.response.answer:
        rtype = dns.rdatatype.to_text(rr.rdtype)
        if rtype == rdtype:
            out.update(rd.to_text().lower() for rd in rr)
            ttl = int(rr.ttl) if ttl is None else min(ttl, int(rr.ttl))
        elif rtype == "CNAME" and str(rr.name).lower() == qname:
            out.update(f"cname {rd.to_text().lower()}" for rd in rr)
    return sorted(out), ttl


def _cnames(answers: list[str]) -> list[str]:
    return [a for a in answers if a.startswith("cname ")]


def _matches(
    answers: list[str], rcode: str, expected: list[str], expected_rcode: str, dynamic: bool
) -> bool:
    if rcode != expected_rcode:
        return False
    if dynamic:
        return _cnames(answers) == _cnames(expected)
    if any(a.startswith("cname ") for a in expected) and not any(
        not a.startswith("cname ") for a in expected
    ):
        # Out-of-zone alias: authoritative servers only know the CNAME.
        return [a for a in answers if a.startswith("cname ")] == expected
    return answers == expected


async def check_propagation(
    name: str,
    rdtype: str,
    resolver: Resolver,
    *,
    resolvers: list[tuple[str, str]] | None = None,
    timeout: float = 2.0,
    include_authoritative: bool = True,
) -> PropagationReport:
    qname = str(validate_domain(name))
    rdtype = rdtype.upper()
    report = PropagationReport(name=qname, rdtype=rdtype)
    pubs = resolvers or PUBLIC_RESOLVERS

    async def ask(label: str, ip: str, kind: str) -> PropagationRow:
        ex = await exchange(qname, rdtype, ip, timeout, recursion_desired=kind == "resolver")
        if not ex.ok:
            return PropagationRow(
                label, ip, kind, ex.rcode_text, rtt_ms=ex.elapsed_ms, error=ex.error
            )
        answers, ttl = normalize_answer(ex, rdtype)
        row = PropagationRow(label, ip, kind, ex.rcode_text, answers, ttl, ex.elapsed_ms)
        if kind == "authoritative" and not ex.authoritative:
            row.error = "not authoritative (lame)"
        if ex.rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            row.error = f"{ex.rcode_text} response"
        return row

    auth_task = None
    if include_authoritative:
        auth_task = asyncio.ensure_future(discover_delegation(qname, resolver, timeout=timeout))
    resolver_rows = await asyncio.gather(*(ask(label, ip, "resolver") for label, ip in pubs))

    auth_rows: list[PropagationRow] = []
    if auth_task is not None:
        deleg = await auth_task
        if deleg.nxdomain and deleg.zone is None:
            report.expected, report.expected_rcode = [], "NXDOMAIN"
        targets = [(f"{h.name.rstrip('.')}", ip) for h in deleg.hosts for ip in h.addresses]
        if not targets and not deleg.nxdomain:
            report.errors.extend(deleg.errors or ["no authoritative servers found"])
        auth_rows = list(
            await asyncio.gather(*(ask(label, ip, "authoritative") for label, ip in targets))
        )
        good = [r for r in auth_rows if r.error is None]
        if good:
            counts = Counter((r.rcode, tuple(r.answers)) for r in good)
            (rcode, answers), _ = counts.most_common(1)[0]
            report.expected, report.expected_rcode = list(answers), rcode
            if len(counts) > 1:
                rcodes = {rc for rc, _ in counts}
                if len(rcodes) == 1:
                    report.dynamic = True
                else:
                    report.errors.append(
                        "authoritative servers disagree on whether the name exists; "
                        "using the majority answer"
                    )

    report.rows = [*auth_rows, *resolver_rows]
    if report.expected is not None and report.expected_rcode is not None:
        for row in report.rows:
            if row.error is None:
                row.matches = _matches(
                    row.answers,
                    row.rcode,
                    report.expected,
                    report.expected_rcode,
                    report.dynamic,
                )
    return report


@dataclass
class BenchRow:
    label: str
    ip: str
    sent: int = 0
    answered: int = 0
    failures: int = 0
    samples_ms: list[float] = field(default_factory=list, repr=False)

    @property
    def success_rate(self) -> float:
        return self.answered / self.sent * 100 if self.sent else 0.0

    def pct(self, q: float) -> float | None:
        if not self.samples_ms:
            return None
        if len(self.samples_ms) == 1:
            return self.samples_ms[0]
        return statistics.quantiles(self.samples_ms, n=100, method="inclusive")[int(q) - 1]

    @property
    def mean(self) -> float | None:
        return statistics.fmean(self.samples_ms) if self.samples_ms else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "ip": self.ip,
            "sent": self.sent,
            "answered": self.answered,
            "failures": self.failures,
            "success_rate": round(self.success_rate, 1),
            "mean_ms": round(self.mean, 2) if self.mean is not None else None,
            "p50_ms": round(p, 2) if (p := self.pct(50)) is not None else None,
            "p90_ms": round(p, 2) if (p := self.pct(90)) is not None else None,
            "min_ms": round(min(self.samples_ms), 2) if self.samples_ms else None,
            "max_ms": round(max(self.samples_ms), 2) if self.samples_ms else None,
        }


async def benchmark(
    resolvers: list[tuple[str, str]],
    *,
    names: list[str] | None = None,
    rounds: int = 3,
    timeout: float = 2.0,
) -> list[BenchRow]:
    """Query each resolver ``rounds`` x ``names`` times; resolvers run in parallel,
    queries to one resolver run sequentially so they do not compete."""
    names = names or BENCH_NAMES

    async def run(label: str, ip: str) -> BenchRow:
        row = BenchRow(label, ip)
        for _ in range(rounds):
            for n in names:
                row.sent += 1
                ex = await exchange(n, "A", ip, timeout)
                if ex.ok and ex.rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                    row.answered += 1
                    row.samples_ms.append(ex.elapsed_ms)
                else:
                    row.failures += 1
        return row

    rows = await asyncio.gather(*(run(label, ip) for label, ip in resolvers))
    return sorted(rows, key=lambda r: (-(r.success_rate), r.pct(50) or 1e9))
