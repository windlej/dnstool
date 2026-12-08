"""Tests for iterative tracing, delegation discovery and delegation checks."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

from dnstool import dns_engine
from dnstool.authority import discover_delegation, trace
from dnstool.checks import run_checks
from dnstool.models import DomainResult, ProbeData
from tests.conftest import FakeResolver, rec
from tests.fakedns import AuthServer, FakeNetwork, standard_network


@pytest.fixture
def net(monkeypatch: pytest.MonkeyPatch) -> FakeNetwork:
    network = standard_network()
    monkeypatch.setattr(dns_engine, "_query_udp", network.udp)
    monkeypatch.setattr(dns_engine, "_query_tcp", network.tcp)
    return network


def _resolver() -> FakeResolver:
    fake = FakeResolver()
    from dnstool.models import RecordType

    fake.add("ns1.example.com", "A", [rec(RecordType.A, "ns1.example.com.", "192.0.2.11")])
    fake.add("ns2.example.com", "A", [rec(RecordType.A, "ns2.example.com.", "192.0.2.12")])
    return fake


def _checks(report) -> dict[str, str]:  # type: ignore[no-untyped-def]
    result = DomainResult(
        "example.com", datetime.now(timezone.utc), probes=ProbeData(delegation=report)
    )
    return {c.name: c.severity.value for c in run_checks(result, ["delegation"]).checks}


class TestTrace:
    def test_follows_referrals_to_answer(self, net: FakeNetwork) -> None:
        tr = asyncio.run(trace("www.example.com", "A", _resolver()))
        assert [s.kind for s in tr.steps] == ["referral", "referral", "answer"]
        assert tr.steps[0].referral_zone == "com."
        assert tr.steps[1].referral_zone == "example.com."
        assert tr.steps[1].glue == {
            "ns1.example.com.": ["192.0.2.11"],
            "ns2.example.com.": ["192.0.2.12"],
        }
        assert "192.0.2.80" in tr.steps[2].answer[0]
        assert tr.error is None

    def test_nxdomain(self, net: FakeNetwork) -> None:
        tr = asyncio.run(trace("nope.example.com", "A", _resolver()))
        assert tr.final is not None and tr.final.kind == "nxdomain"

    def test_dead_zone_reports_error(self, net: FakeNetwork) -> None:
        net.down |= {"192.0.2.11", "192.0.2.12"}
        tr = asyncio.run(trace("www.example.com", "A", _resolver(), timeout=0.2))
        assert tr.error is not None
        assert tr.final is not None and tr.final.kind == "error"
        assert len(tr.final.attempts) == 2


class TestDiscover:
    def test_healthy_delegation(self, net: FakeNetwork) -> None:
        rep = asyncio.run(discover_delegation("example.com", _resolver(), probe=True))
        assert rep.zone == "example.com."
        assert rep.parent_zone == "com."
        assert rep.is_apex
        assert rep.parent_ns == rep.child_ns == ["ns1.example.com.", "ns2.example.com."]
        assert len(rep.probes) == 2
        assert all(p.authoritative and p.tcp_ok and not p.open_recursion for p in rep.probes)
        checks = _checks(rep)
        assert checks["delegation_lame"] == "pass"
        assert checks["delegation_serials"] == "pass"
        assert checks["delegation_glue"] == "pass"

    def test_subdomain_maps_to_zone(self, net: FakeNetwork) -> None:
        rep = asyncio.run(discover_delegation("www.example.com", _resolver()))
        assert rep.zone == "example.com."
        assert not rep.is_apex

    def test_serial_mismatch_lame_and_open_recursion(self, net: FakeNetwork) -> None:
        net.auth["192.0.2.12"] = AuthServer(
            "example.com.", serial=1, authoritative=False, open_recursion=True, tcp=False
        )
        rep = asyncio.run(discover_delegation("example.com", _resolver(), probe=True))
        checks = _checks(rep)
        assert checks["delegation_serials"] == "warning"
        assert checks["delegation_lame"] == "critical"
        assert checks["delegation_open_recursion"] == "warning"
        assert checks["delegation_protocols"] == "warning"

    def test_unreachable_server(self, net: FakeNetwork) -> None:
        net.down.add("192.0.2.12")
        rep = asyncio.run(discover_delegation("example.com", _resolver(), probe=True, timeout=0.2))
        assert _checks(rep)["delegation_reachability"] == "warning"

    def test_missing_in_bailiwick_glue_is_critical(self, net: FakeNetwork) -> None:
        net.glue = {"ns1.example.com.": ["192.0.2.11"]}
        rep = asyncio.run(discover_delegation("example.com", _resolver(), probe=True))
        assert _checks(rep)["delegation_glue"] == "critical"

    def test_single_ns_and_same_subnet(self, net: FakeNetwork) -> None:
        net.delegation_ns = ["ns1.example.com."]
        net.glue = {"ns1.example.com.": ["192.0.2.11"]}
        rep = asyncio.run(discover_delegation("example.com", _resolver(), probe=True))
        checks = _checks(rep)
        assert checks["delegation_ns_count"] == "critical"

    def test_nxdomain_domain(self, net: FakeNetwork) -> None:
        rep = asyncio.run(discover_delegation("nothere.com", _resolver()))
        assert rep.nxdomain
        assert rep.zone is None
