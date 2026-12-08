"""DNS query engine.

Every lookup is a coroutine built on dnspython's async transports, so a domain
query fans out across *all* nameservers and *all* record types at once instead
of walking record types one by one. Synchronous wrappers (``query_domain`` and
friends) drive the same coroutines for callers that are not async.

Layers, lowest first:

* :func:`exchange` sends one query to one server (UDP, TCP fallback on
  truncation, EDNS fallback on FORMERR) and never raises for network errors.
* :class:`Resolver` performs cached, de-duplicated recursive lookups against
  the configured resolvers; analysis modules (SPF, DNSSEC, mail, hygiene) use it.
* :class:`DNSClient` queries a domain across many servers and builds
  :class:`~dnstool.models.DomainResult` objects, optionally against the zone's
  authoritative servers instead of recursive resolvers.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, TypeVar

import dns.asyncquery
import dns.exception
import dns.flags
import dns.inet
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset

from dnstool.config import Config, NameserverConfig
from dnstool.models import DNSRecord, DNSServerStatus, DomainResult, RecordType, ServerResponse

T = TypeVar("T")

#: EDNS UDP payload size recommended by DNS Flag Day 2020 to avoid fragmentation.
EDNS_PAYLOAD = 1232

#: Upper bound on in-flight queries per event loop, so large fan-outs (many
#: domains x servers x types) do not exhaust sockets.
MAX_IN_FLIGHT = 128

# Internal signals returned alongside query records.
_SIG_TIMEOUT = "timeout"
_SIG_REFUSED = "refused"
_SIG_NXDOMAIN = "nxdomain"


class DNSEngineError(Exception):
    """Base exception for the DNS engine."""


class NoNameserversError(DNSEngineError):
    """Raised when a query is attempted with no nameservers to use."""


def validate_domain(domain: str) -> dns.name.Name:
    """Validate a domain name and return it as an absolute ``dns.name.Name``."""
    try:
        name = dns.name.from_text(domain)
    except dns.exception.DNSException as exc:
        raise ValueError(f"invalid domain name {domain!r}: {exc}") from exc
    if not name.is_absolute():
        name = name.concatenate(dns.name.root)
    return name


def coerce_record_types(record_types: Iterable[str | RecordType]) -> list[RecordType]:
    """Coerce strings or ``RecordType`` values into a list of ``RecordType``."""
    out: list[RecordType] = []
    for rt in record_types:
        if isinstance(rt, RecordType):
            out.append(rt)
            continue
        try:
            out.append(RecordType(str(rt).upper()))
        except ValueError as exc:
            valid = ", ".join(t.value for t in RecordType)
            raise ValueError(f"unknown record type {rt!r}; valid types: {valid}") from exc
    return out


def run_sync(coro: Awaitable[T]) -> T:
    """Run a coroutine to completion from synchronous code.

    Works whether or not the calling thread already has a running event loop
    (e.g. inside the Textual app), by moving to a worker thread when needed.
    """

    async def _wrap() -> T:
        return await coro

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(_wrap())
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="dnstool-sync") as pool:
        return pool.submit(asyncio.run, _wrap()).result()


_limiters: dict[int, asyncio.Semaphore] = {}


def _limiter() -> asyncio.Semaphore:
    """Per-event-loop semaphore bounding concurrent network operations."""
    loop = asyncio.get_running_loop()
    key = id(loop)
    sem = _limiters.get(key)
    if sem is None:
        if len(_limiters) > 32:
            _limiters.clear()
        sem = asyncio.Semaphore(MAX_IN_FLIGHT)
        _limiters[key] = sem
    return sem


def _as_nameserver_config(ns: str | NameserverConfig) -> NameserverConfig:
    """Normalize a nameserver into a ``NameserverConfig``."""
    if isinstance(ns, NameserverConfig):
        return ns
    return NameserverConfig(ip=ns, label=ns)


# --------------------------------------------------------------------------
# Transport seams (patched in tests)
# --------------------------------------------------------------------------


async def _query_udp(
    query: dns.message.Message, server: str, timeout: float
) -> dns.message.Message:
    return await dns.asyncquery.udp(query, server, timeout=timeout, ignore_unexpected=True)


async def _query_tcp(
    query: dns.message.Message, server: str, timeout: float
) -> dns.message.Message:
    return await dns.asyncquery.tcp(query, server, timeout=timeout)


# --------------------------------------------------------------------------
# Single exchange
# --------------------------------------------------------------------------


@dataclass
class Exchange:
    """Outcome of one query to one server. ``response`` is None on failure."""

    server: str
    qname: str
    rdtype: str
    response: dns.message.Message | None
    elapsed_ms: float
    error: str | None = None
    tcp: bool = False
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.response is not None

    @property
    def rcode(self) -> int | None:
        return self.response.rcode() if self.response is not None else None

    @property
    def rcode_text(self) -> str:
        if self.response is None:
            return "TIMEOUT" if self.timed_out else "ERROR"
        return dns.rcode.to_text(self.response.rcode())

    @property
    def authoritative(self) -> bool:
        return self.response is not None and bool(self.response.flags & dns.flags.AA)

    def answer_rrsets(self, rdtype: str | int) -> list[dns.rrset.RRset]:
        if self.response is None:
            return []
        want = dns.rdatatype.from_text(rdtype) if isinstance(rdtype, str) else rdtype
        return [rr for rr in self.response.answer if rr.rdtype == want]


def build_query(
    qname: str | dns.name.Name,
    rdtype: str | int,
    *,
    recursion_desired: bool = True,
    dnssec: bool = False,
    edns: bool = True,
    checking_disabled: bool = False,
) -> dns.message.Message:
    """Build a query message with sane EDNS defaults."""
    name = qname if isinstance(qname, dns.name.Name) else validate_domain(qname)
    rdt = dns.rdatatype.RdataType.make(rdtype)
    if edns:
        query = dns.message.make_query(
            name, rdt, dns.rdataclass.IN, use_edns=0, payload=EDNS_PAYLOAD, want_dnssec=dnssec
        )
    else:
        query = dns.message.make_query(name, rdt, dns.rdataclass.IN)
    if not recursion_desired:
        query.flags &= ~dns.flags.RD
    if checking_disabled:
        query.flags |= dns.flags.CD
    return query


async def exchange(
    qname: str | dns.name.Name,
    rdtype: str | int,
    server: str,
    timeout: float,
    *,
    recursion_desired: bool = True,
    dnssec: bool = False,
    edns: bool = True,
    force_tcp: bool = False,
    checking_disabled: bool = False,
) -> Exchange:
    """Send one query to ``server``; never raises for network-level failures.

    UDP is tried first (unless ``force_tcp``); a truncated reply is retried
    over TCP, and a FORMERR to an EDNS query is retried once without EDNS for
    old servers.
    """
    query = build_query(
        qname,
        rdtype,
        recursion_desired=recursion_desired,
        dnssec=dnssec,
        edns=edns,
        checking_disabled=checking_disabled,
    )
    qtext = str(query.question[0].name)
    rdtext = dns.rdatatype.to_text(query.question[0].rdtype)
    timeout = max(0.05, timeout)
    start = time.perf_counter()

    def done(
        resp: dns.message.Message | None,
        *,
        error: str | None = None,
        tcp: bool = False,
        timed_out: bool = False,
    ) -> Exchange:
        return Exchange(
            server=server,
            qname=qtext,
            rdtype=rdtext,
            response=resp,
            elapsed_ms=round((time.perf_counter() - start) * 1000.0, 3),
            error=error,
            tcp=tcp,
            timed_out=timed_out,
        )

    async with _limiter():
        used_tcp = force_tcp
        try:
            if force_tcp:
                response = await _query_tcp(query, server, timeout)
            else:
                response = await _query_udp(query, server, timeout)
                if response is not None and response.flags & dns.flags.TC:
                    used_tcp = True
                    remaining = timeout - (time.perf_counter() - start)
                    response = await _query_tcp(query, server, max(0.05, remaining))
        except dns.exception.Timeout:
            return done(None, error="no response within timeout", tcp=used_tcp, timed_out=True)
        except (OSError, EOFError) as exc:
            return done(None, error=f"connection error: {exc}", tcp=used_tcp)
        except dns.exception.DNSException as exc:
            return done(None, error=f"malformed response: {exc}", tcp=used_tcp)

    if response is None:
        return done(None, error="empty response", tcp=used_tcp)
    if edns and response.rcode() == dns.rcode.FORMERR:
        retry = await exchange(
            qname,
            rdtype,
            server,
            timeout - (time.perf_counter() - start),
            recursion_desired=recursion_desired,
            dnssec=False,
            edns=False,
            force_tcp=force_tcp,
        )
        if retry.ok:
            return retry
    return done(response, tcp=used_tcp)


#: Delay before a hedged request is sent to the next server (seconds).
HEDGE_DELAY = 0.25
#: Recursive lookups give up after this many resolvers have failed.
HEDGE_MAX_SERVERS = 3


async def hedged_exchange(
    servers: Sequence[str],
    send: Callable[[str], Awaitable[Exchange]],
    accept: Callable[[Exchange], bool],
    *,
    delay: float = HEDGE_DELAY,
) -> Exchange | None:
    """Ask ``servers`` in order, starting the next one if the current is slow.

    Each server gets ``delay`` seconds head start before the next is tried in
    parallel; the first exchange that satisfies ``accept`` wins and the rest are
    cancelled. Returns the last exchange seen if none is accepted.
    """
    pending: set[asyncio.Task[Exchange]] = set()
    remaining = list(servers)
    last: Exchange | None = None
    try:
        while remaining or pending:
            if remaining:
                pending.add(asyncio.ensure_future(send(remaining.pop(0))))
            done, pending = await asyncio.wait(
                pending,
                timeout=delay if remaining else None,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in done:
                ex = task.result()
                last = ex
                if accept(ex):
                    return ex
    finally:
        for task in pending:
            task.cancel()
    return last


# --------------------------------------------------------------------------
# Record conversion
# --------------------------------------------------------------------------


def _rdata_to_record(rtype: RecordType, owner: str, ttl: int, rdata: Any) -> DNSRecord:
    """Convert dnspython rdata into a ``DNSRecord``, mapping type-specific fields."""
    kwargs: dict[str, Any] = {}
    if rtype is RecordType.MX:
        kwargs["priority"] = int(rdata.preference)
    elif rtype is RecordType.SRV:
        kwargs["priority"] = int(rdata.priority)
        kwargs["weight"] = int(rdata.weight)
        kwargs["port"] = int(rdata.port)
        kwargs["target"] = str(rdata.target)
    elif rtype is RecordType.SOA:
        kwargs["mname"] = str(rdata.mname)
        kwargs["rname"] = str(rdata.rname)
        kwargs["serial"] = int(rdata.serial)
        kwargs["refresh"] = int(rdata.refresh)
        kwargs["retry"] = int(rdata.retry)
        kwargs["expire"] = int(rdata.expire)
        kwargs["minimum"] = int(rdata.minimum)
    elif rtype is RecordType.CAA:
        kwargs["flags"] = int(rdata.flags)
        kwargs["tag"] = rdata.tag.decode("utf-8")
    elif rtype is RecordType.TXT:
        kwargs["txt_strings"] = [s.decode("utf-8", errors="replace") for s in rdata.strings]
    elif rtype in (RecordType.HTTPS, RecordType.SVCB):
        kwargs["priority"] = int(rdata.priority)
        kwargs["target"] = str(rdata.target)
    return DNSRecord(type=rtype, name=owner, ttl=int(ttl), value=rdata.to_text(), **kwargs)


def records_from_rrsets(rrsets: Iterable[dns.rrset.RRset], rtype: RecordType) -> list[DNSRecord]:
    """Convert answer RRsets of ``rtype`` into ``DNSRecord`` objects."""
    want = dns.rdatatype.from_text(rtype.value)
    out: list[DNSRecord] = []
    for rrset in rrsets:
        if rrset.rdtype != want:
            continue
        owner = str(rrset.name)
        for rdata in rrset:
            out.append(_rdata_to_record(rtype, owner, int(rrset.ttl), rdata))
    return out


# --------------------------------------------------------------------------
# Recursive resolver with caching
# --------------------------------------------------------------------------


@dataclass
class Answer:
    """Result of a recursive lookup."""

    name: str
    rdtype: str
    rcode: str  # NOERROR, NXDOMAIN, SERVFAIL, TIMEOUT, ERROR, ...
    records: list[DNSRecord]
    exchange: Exchange | None = None
    #: CNAME records the resolver followed to reach ``records``.
    cnames: list[DNSRecord] = field(default_factory=list)

    @property
    def nxdomain(self) -> bool:
        return self.rcode == "NXDOMAIN"

    @property
    def failed(self) -> bool:
        return self.rcode not in ("NOERROR", "NXDOMAIN")

    @property
    def void(self) -> bool:
        """NXDOMAIN or NODATA (RFC 7208 "void lookup")."""
        return self.rcode == "NXDOMAIN" or (self.rcode == "NOERROR" and not self.records)

    @property
    def cname_target(self) -> str | None:
        """First CNAME target for the queried name, if it is an alias."""
        for rec in self.cnames:
            if rec.name.lower() == self.name.lower():
                return rec.value
        return None

    @property
    def names(self) -> set[str]:
        """The queried name plus every alias target reached through CNAMEs."""
        out = {self.name.lower()}
        frontier = {self.name.lower()}
        while frontier:
            nxt = {
                c.value.lower()
                for c in self.cnames
                if c.name.lower() in frontier and c.value.lower() not in out
            }
            out |= nxt
            frontier = nxt
        return out

    @property
    def authenticated(self) -> bool:
        """AD flag: the resolver validated this answer with DNSSEC."""
        resp = self.exchange.response if self.exchange else None
        return resp is not None and bool(resp.flags & dns.flags.AD)


class Resolver:
    """Cached recursive lookups against an ordered list of resolvers.

    The first resolver that gives a definitive answer (NOERROR/NXDOMAIN) wins;
    SERVFAIL or timeouts move on to the next. Identical concurrent lookups
    share a single in-flight query.
    """

    def __init__(self, servers: Sequence[str], timeout: float = 3.0) -> None:
        if not servers:
            raise NoNameserversError("no recursive resolvers configured")
        self.servers = list(servers)
        self.timeout = timeout
        self._cache: dict[tuple[str, str, bool], asyncio.Task[Answer]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    async def query(
        self,
        name: str,
        rdtype: str | RecordType,
        *,
        dnssec: bool = False,
        timeout: float | None = None,
    ) -> Answer:
        """Look up ``name``/``rdtype``; ``timeout`` overrides the per-server timeout."""
        loop = asyncio.get_running_loop()
        if loop is not self._loop:
            self._cache.clear()
            self._loop = loop
        rdt = str(rdtype).upper()
        key = (name.lower().rstrip(".") + ".", rdt, dnssec)
        task = self._cache.get(key)
        if task is None:
            task = asyncio.ensure_future(self._lookup(key[0], rdt, dnssec, timeout or self.timeout))
            self._cache[key] = task
        return await asyncio.shield(task)

    async def _lookup(self, name: str, rdtype: str, dnssec: bool, timeout: float) -> Answer:
        try:
            validate_domain(name)
        except ValueError:
            return Answer(name, rdtype, "FORMERR", [])

        def definitive(ex: Exchange) -> bool:
            return ex.ok and ex.rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN)

        ex = await hedged_exchange(
            self.servers[:HEDGE_MAX_SERVERS],
            lambda server: exchange(name, rdtype, server, timeout, dnssec=dnssec),
            definitive,
        )
        if ex is None or not definitive(ex) or ex.response is None:
            return Answer(name, rdtype, ex.rcode_text if ex else "ERROR", [], ex)
        cnames = (
            records_from_rrsets(ex.response.answer, RecordType.CNAME) if rdtype != "CNAME" else []
        )
        return Answer(name, rdtype, ex.rcode_text, self._records(ex, rdtype), ex, cnames)

    @staticmethod
    def _records(ex: Exchange, rdtype: str) -> list[DNSRecord]:
        try:
            rtype = RecordType(rdtype)
        except ValueError:
            return []
        assert ex.response is not None
        return records_from_rrsets(ex.response.answer, rtype)

    async def records(self, name: str, rdtype: str | RecordType) -> list[DNSRecord]:
        return (await self.query(name, rdtype)).records

    async def txt(self, name: str) -> list[str]:
        return [r.text for r in await self.records(name, RecordType.TXT)]

    async def addresses(self, host: str) -> list[str]:
        v4, v6 = await asyncio.gather(
            self.records(host, RecordType.A), self.records(host, RecordType.AAAA)
        )
        return [r.value for r in v4 + v6]


# --------------------------------------------------------------------------
# Client
# --------------------------------------------------------------------------


class DNSClient:
    """Query DNS records across many nameservers, fully concurrently."""

    def __init__(
        self,
        config: Config | None = None,
        *,
        nameservers: Sequence[str | NameserverConfig] | None = None,
        timeout: float | None = None,
        authoritative: bool = False,
    ) -> None:
        self.config = config or Config()
        self.timeout = timeout if timeout is not None else self.config.timeout
        self.authoritative = authoritative
        self._nameserver_override: list[NameserverConfig] | None = None
        if nameservers is not None:
            self._nameserver_override = [_as_nameserver_config(ns) for ns in nameservers]
        self._resolver: Resolver | None = None

    # -- server selection ---------------------------------------------------

    def nameservers_for(self, domain: str) -> list[NameserverConfig]:
        """Recursive nameservers for a domain, honoring per-domain config and overrides."""
        if self._nameserver_override is not None:
            servers: list[NameserverConfig] = self._nameserver_override
        else:
            domain_cfg = self.config.domains.get(domain)
            if domain_cfg and domain_cfg.nameservers:
                servers = domain_cfg.nameservers
            else:
                servers = self.config.nameservers

        merged: list[NameserverConfig] = []
        seen: set[str] = set()
        for ns in servers:
            cfg = _as_nameserver_config(ns)
            if cfg.ip not in seen:
                seen.add(cfg.ip)
                merged.append(cfg)

        if self.config.use_system_resolver:
            for ip in self._system_nameserver_ips():
                if ip not in seen:
                    seen.add(ip)
                    merged.append(
                        NameserverConfig(ip=ip, label="System resolver", timeout=self.timeout)
                    )
        return merged

    @staticmethod
    def _system_nameserver_ips() -> list[str]:
        """IPs of the platform's system nameservers, if any."""
        try:
            resolver = dns.resolver.Resolver()
        except dns.resolver.NoResolverConfiguration:
            return []
        out: list[str] = []
        for ns in resolver.nameservers:
            ip = str(ns)
            if dns.inet.is_address(ip):
                out.append(ip)
        return out

    def record_types_for(self, domain: str | None = None) -> list[RecordType]:
        """Record types to query for a domain, falling back to global config."""
        domain_cfg = self.config.domains.get(domain) if domain else None
        if domain_cfg and domain_cfg.record_types:
            return list(domain_cfg.record_types)
        return list(self.config.record_types)

    @property
    def resolver(self) -> Resolver:
        """Shared cached recursive resolver over this client's nameservers."""
        if self._resolver is None:
            servers = [ns.ip for ns in self.nameservers_for("")]
            self._resolver = Resolver(servers, timeout=min(self.timeout, 3.0))
        return self._resolver

    async def authoritative_servers(self, domain: str) -> list[NameserverConfig]:
        """The zone's authoritative nameservers (one entry per server address)."""
        from dnstool.authority import discover_delegation

        report = await discover_delegation(domain, self.resolver, timeout=self.timeout)
        servers = [
            NameserverConfig(ip=ip, label=f"{host.name.rstrip('.')} ({ip})", timeout=self.timeout)
            for host in report.hosts
            for ip in host.addresses
        ]
        if not servers:
            raise DNSEngineError(
                f"could not find authoritative nameservers for {domain}: "
                + ("; ".join(report.errors) or "no addresses")
            )
        return servers

    # -- queries --------------------------------------------------------------

    def query_domain(
        self,
        domain: str,
        record_types: Iterable[RecordType] | None = None,
    ) -> DomainResult:
        """Query every nameserver for a domain concurrently (sync API)."""
        return run_sync(self.query_domain_async(domain, record_types))

    async def query_domain_async(
        self,
        domain: str,
        record_types: Iterable[RecordType] | None = None,
    ) -> DomainResult:
        """Query every nameserver for a domain concurrently (async API)."""
        validate_domain(domain)
        types = self.record_types_for(domain) if record_types is None else list(record_types)
        if self.authoritative:
            servers = await self.authoritative_servers(domain)
        else:
            servers = self.nameservers_for(domain)
        if not servers:
            raise NoNameserversError(f"no nameservers configured for {domain}")

        responses = await asyncio.gather(
            *(
                self.query_nameserver_async(
                    domain, ns, types, recursion_desired=not self.authoritative
                )
                for ns in servers
            )
        )
        return DomainResult(
            domain=domain,
            queried_at=datetime.now(timezone.utc),
            server_responses=list(responses),
            source="authoritative" if self.authoritative else "recursive",
        )

    async def query_domains_async(
        self,
        domains: Iterable[str],
        record_types: Iterable[RecordType] | None = None,
        max_concurrency: int = 16,
    ) -> list[DomainResult]:
        """Query multiple domains concurrently."""
        semaphore = asyncio.Semaphore(max_concurrency)
        types = list(record_types) if record_types is not None else None

        async def _query(domain: str) -> DomainResult:
            async with semaphore:
                return await self.query_domain_async(domain, types)

        return list(await asyncio.gather(*(_query(domain) for domain in domains)))

    def query_nameserver(
        self,
        domain: str,
        ns: NameserverConfig,
        record_types: Iterable[RecordType],
    ) -> ServerResponse:
        """Query one nameserver for several record types (sync API)."""
        return run_sync(self.query_nameserver_async(domain, ns, record_types))

    async def query_nameserver_async(
        self,
        domain: str,
        ns: NameserverConfig,
        record_types: Iterable[RecordType],
        *,
        recursion_desired: bool = True,
    ) -> ServerResponse:
        """Query one nameserver for all record types concurrently."""
        qname = validate_domain(domain)
        timeout = max(0.05, ns.timeout or self.timeout)
        start = time.perf_counter()
        types = list(record_types)

        outcomes = await asyncio.gather(
            *(
                self._query_one_type(qname, rtype, ns.ip, timeout, recursion_desired)
                for rtype in types
            )
        )
        response_time_ms = round((time.perf_counter() - start) * 1000.0, 3)

        records: list[DNSRecord] = []
        failures: list[str] = []
        timed_out = refused = nxdomain = False
        aa_flags: list[bool] = []
        for new_records, signal, aa in outcomes:
            records.extend(new_records)
            if aa is not None:
                aa_flags.append(aa)
            if signal == _SIG_TIMEOUT:
                timed_out = True
            elif signal == _SIG_REFUSED:
                refused = True
                failures.append(dns.rcode.to_text(dns.rcode.REFUSED))
            elif signal == _SIG_NXDOMAIN:
                nxdomain = True
            elif signal:
                failures.append(signal)

        server = ns.label or ns.ip
        authoritative = all(aa_flags) if aa_flags else None
        if nxdomain and not records:
            return ServerResponse(
                server=server,
                status=DNSServerStatus.ERROR,
                response_time_ms=response_time_ms,
                error=f"NXDOMAIN: {domain} does not exist",
                authoritative=authoritative,
            )
        if records:
            status, error = DNSServerStatus.OK, None
        elif timed_out:
            status, error = DNSServerStatus.TIMEOUT, "no response within timeout"
        elif refused:
            status = DNSServerStatus.REFUSED
            error = "; ".join(dict.fromkeys(failures)) or "query refused by server"
        else:
            status = DNSServerStatus.ERROR
            error = "; ".join(dict.fromkeys(failures)) or "no records returned"

        return ServerResponse(
            server=server,
            status=status,
            records=records,
            response_time_ms=response_time_ms,
            error=error,
            authoritative=authoritative,
        )

    async def _query_one_type(
        self,
        qname: dns.name.Name,
        rtype: RecordType,
        server: str,
        timeout: float,
        recursion_desired: bool = True,
    ) -> tuple[list[DNSRecord], str | None, bool | None]:
        """Query a single record type; returns (records, signal, AA flag)."""
        ex = await exchange(
            qname, rtype.value, server, timeout, recursion_desired=recursion_desired
        )
        if ex.timed_out:
            return [], _SIG_TIMEOUT, None
        if ex.response is None:
            return [], ex.error or "empty response", None

        aa = ex.authoritative
        rcode = ex.response.rcode()
        if rcode == dns.rcode.NXDOMAIN:
            return [], _SIG_NXDOMAIN, aa
        if rcode == dns.rcode.REFUSED:
            return [], _SIG_REFUSED, aa
        if rcode != dns.rcode.NOERROR:
            return [], f"server returned {dns.rcode.to_text(rcode)}", aa
        return records_from_rrsets(ex.response.answer, rtype), None, aa


def query_domain(
    domain: str,
    record_types: Iterable[str | RecordType] | None = None,
    nameservers: Sequence[str | NameserverConfig] | None = None,
    timeout: float | None = None,
    config: Config | None = None,
    authoritative: bool = False,
) -> DomainResult:
    """Convenience wrapper for one-shot domain queries against multiple nameservers."""
    types = coerce_record_types(record_types) if record_types is not None else None
    client = DNSClient(
        config, nameservers=nameservers, timeout=timeout, authoritative=authoritative
    )
    return client.query_domain(domain, types)
