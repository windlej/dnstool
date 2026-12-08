"""Tests for propagation comparison and benchmarking."""

from __future__ import annotations

import asyncio

import dns.flags
import dns.message
import dns.rrset
import pytest

from dnstool import dns_engine
from dnstool.propagation import benchmark, check_propagation
from tests.conftest import FakeResolver
from tests.fakedns import standard_network

Message = dns.message.Message


@pytest.fixture
def resolvers_answer(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Resolver IP -> A value it returns; authoritative traffic goes to the fake hierarchy."""
    net = standard_network()
    answers: dict[str, str] = {}

    async def udp(query: Message, server: str, timeout: float) -> Message:
        if server in answers:
            resp = dns.message.make_response(query)
            resp.flags |= dns.flags.RA
            resp.answer.append(
                dns.rrset.from_text(query.question[0].name, 120, "IN", "A", answers[server])
            )
            return resp
        return await net.udp(query, server, timeout)

    monkeypatch.setattr(dns_engine, "_query_udp", udp)
    monkeypatch.setattr(dns_engine, "_query_tcp", net.tcp)
    return answers


def _fake_resolver() -> FakeResolver:
    from dnstool.models import RecordType
    from tests.conftest import rec

    fake = FakeResolver()
    fake.add("ns1.example.com", "A", [rec(RecordType.A, "ns1.example.com.", "192.0.2.11")])
    fake.add("ns2.example.com", "A", [rec(RecordType.A, "ns2.example.com.", "192.0.2.12")])
    return fake


def test_detects_stale_resolver(resolvers_answer: dict[str, str]) -> None:
    resolvers_answer.update({"198.51.100.1": "192.0.2.80", "198.51.100.2": "192.0.2.99"})
    rep = asyncio.run(
        check_propagation(
            "www.example.com",
            "A",
            _fake_resolver(),
            resolvers=[("fresh", "198.51.100.1"), ("stale", "198.51.100.2")],
        )
    )
    assert rep.expected == ["192.0.2.80"]
    assert not rep.consistent
    matches = {r.label: r.matches for r in rep.resolver_rows}
    assert matches == {"fresh": True, "stale": False}
    assert len(rep.groups()) == 2


def test_consistent_when_all_match(resolvers_answer: dict[str, str]) -> None:
    resolvers_answer.update({"198.51.100.1": "192.0.2.80"})
    rep = asyncio.run(
        check_propagation(
            "www.example.com", "A", _fake_resolver(), resolvers=[("r", "198.51.100.1")]
        )
    )
    assert rep.consistent and rep.matching == 1


def test_unreachable_resolver_is_error_not_mismatch(resolvers_answer: dict[str, str]) -> None:
    resolvers_answer.update({"198.51.100.1": "192.0.2.80"})
    rep = asyncio.run(
        check_propagation(
            "www.example.com",
            "A",
            _fake_resolver(),
            resolvers=[("ok", "198.51.100.1"), ("dead", "198.51.100.9")],
            timeout=0.2,
        )
    )
    dead = next(r for r in rep.rows if r.label == "dead")
    assert dead.matches is None
    assert rep.consistent  # errors are excluded from the verdict


def test_benchmark_orders_by_success_then_latency(monkeypatch: pytest.MonkeyPatch) -> None:
    async def udp(query: Message, server: str, timeout: float) -> Message:
        if server == "198.51.100.9":
            raise OSError("down")
        await asyncio.sleep(0.02 if server == "198.51.100.2" else 0.0)
        return dns.message.make_response(query)

    monkeypatch.setattr(dns_engine, "_query_udp", udp)
    rows = asyncio.run(
        benchmark(
            [("slow", "198.51.100.2"), ("down", "198.51.100.9"), ("fast", "198.51.100.1")],
            names=["a.test", "b.test"],
            rounds=1,
        )
    )
    assert [r.label for r in rows] == ["fast", "slow", "down"]
    assert rows[2].success_rate == 0 and rows[0].to_dict()["p50_ms"] is not None
