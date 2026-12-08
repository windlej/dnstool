"""Tests for the async engine primitives: exchange, hedging, resolver caching."""

from __future__ import annotations

import asyncio

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rrset
import pytest

from dnstool import dns_engine
from dnstool.config import Config
from dnstool.dns_engine import DNSClient, Exchange, Resolver, exchange, hedged_exchange, run_sync
from dnstool.models import RecordType

Message = dns.message.Message


def _answer(query: Message, *rrs: str, rcode: int = dns.rcode.NOERROR) -> Message:
    resp = dns.message.make_response(query)
    resp.set_rcode(rcode)
    name = query.question[0].name
    for value in rrs:
        resp.answer.append(dns.rrset.from_text(name, 60, "IN", "A", value))
    return resp


class TestExchange:
    def test_formerr_retries_without_edns(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list[int] = []

        async def udp(query: Message, server: str, timeout: float) -> Message:
            seen.append(query.edns)
            if query.edns >= 0:
                return _answer(query, rcode=dns.rcode.FORMERR)
            return _answer(query, "192.0.2.1")

        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        ex = asyncio.run(exchange("example.com", "A", "192.0.2.53", 1.0))
        assert seen == [0, -1]
        assert ex.ok and ex.rcode == dns.rcode.NOERROR

    def test_no_recursion_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        flags: list[int] = []

        async def udp(query: Message, server: str, timeout: float) -> Message:
            flags.append(query.flags)
            return _answer(query)

        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        asyncio.run(exchange("example.com", "A", "192.0.2.53", 1.0, recursion_desired=False))
        assert not flags[0] & dns.flags.RD

    def test_timeout_is_reported_not_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def udp(query: Message, server: str, timeout: float) -> Message:
            raise dns.exception.Timeout

        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        ex = asyncio.run(exchange("example.com", "A", "192.0.2.53", 1.0))
        assert ex.timed_out and not ex.ok and ex.rcode_text == "TIMEOUT"


class TestHedging:
    def test_slow_first_server_is_overtaken(self) -> None:
        async def send(server: str) -> Exchange:
            await asyncio.sleep(1.0 if server == "slow" else 0.0)
            return Exchange(server, "x.", "A", Message(), 1.0)

        async def run() -> tuple[Exchange | None, float]:
            loop = asyncio.get_running_loop()
            start = loop.time()
            ex = await hedged_exchange(["slow", "fast"], send, lambda e: True, delay=0.05)
            return ex, loop.time() - start

        ex, elapsed = asyncio.run(run())
        assert ex is not None and ex.server == "fast"
        assert elapsed < 0.5

    def test_returns_last_when_none_accepted(self) -> None:
        async def send(server: str) -> Exchange:
            return Exchange(server, "x.", "A", None, 1.0, error="boom")

        ex = asyncio.run(hedged_exchange(["a", "b"], send, lambda e: e.ok, delay=0.01))
        assert ex is not None and ex.error == "boom"


class TestResolver:
    def test_caches_and_dedupes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[str] = []

        async def udp(query: Message, server: str, timeout: float) -> Message:
            calls.append(server)
            await asyncio.sleep(0.01)
            return _answer(query, "192.0.2.7")

        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        resolver = Resolver(["192.0.2.53"])

        async def run() -> list[list[str]]:
            answers = await asyncio.gather(*(resolver.addresses("example.com") for _ in range(5)))
            return answers

        answers = asyncio.run(run())
        assert all(a == ["192.0.2.7"] for a in answers)
        assert len(calls) == 2  # one A + one AAAA, shared by all five callers

    def test_falls_back_on_servfail(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def udp(query: Message, server: str, timeout: float) -> Message:
            if server == "192.0.2.1":
                return _answer(query, rcode=dns.rcode.SERVFAIL)
            return _answer(query, "192.0.2.9")

        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        resolver = Resolver(["192.0.2.1", "192.0.2.2"])
        ans = asyncio.run(resolver.query("example.com", RecordType.A))
        assert [r.value for r in ans.records] == ["192.0.2.9"]


class TestRunSync:
    def test_works_inside_a_running_loop(self) -> None:
        async def inner() -> int:
            return 42

        async def outer() -> int:
            return run_sync(inner())

        assert asyncio.run(outer()) == 42


class TestAuthoritativeClient:
    def test_queries_authoritative_servers_without_recursion(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dnstool.config import NameserverConfig

        async def auth_servers(self: DNSClient, domain: str) -> list[NameserverConfig]:
            return [NameserverConfig(ip="192.0.2.11", label="ns1")]

        flags: list[int] = []

        async def udp(query: Message, server: str, timeout: float) -> Message:
            flags.append(query.flags)
            resp = _answer(query, "192.0.2.80")
            resp.flags |= dns.flags.AA
            return resp

        monkeypatch.setattr(DNSClient, "authoritative_servers", auth_servers)
        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        client = DNSClient(Config(use_system_resolver=False), authoritative=True)
        result = client.query_domain("example.com", [RecordType.A])
        assert result.source == "authoritative"
        assert result.server_responses[0].authoritative is True
        assert not flags[0] & dns.flags.RD
