"""DNSSEC validation against an in-memory zone signed with a real key."""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from dnstool import dns_engine
from dnstool.checks import run_checks
from dnstool.dnssec import analyze_dnssec
from dnstool.models import DomainResult, ProbeData, RecordType
from tests.conftest import FakeResolver, rec

ZONE = dns.name.from_text("example.com.")
AUTH_IP = "192.0.2.11"


class SignedZone:
    def __init__(self, *, expires_in: int = 14 * 86400, valid_for: int = 30 * 86400) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.dnskey = dns.dnssec.make_dnskey(self.key.public_key(), 13, flags=257)
        self.keys = dns.rrset.from_rdata(ZONE, 3600, self.dnskey)
        now = int(time.time())
        self.expiration = now + expires_in
        self.inception = self.expiration - valid_for
        self.soa = dns.rrset.from_text(
            ZONE, 3600, "IN", "SOA", "ns1.example.com. h.example.com. 1 7200 3600 1209600 300"
        )
        self.signed = True
        self.tamper_soa = False

    def sig(self, rrset: dns.rrset.RRset) -> dns.rrset.RRset:
        rd = dns.dnssec.sign(
            rrset,
            self.key,
            ZONE,
            self.dnskey,
            inception=self.inception,
            expiration=self.expiration,
        )
        return dns.rrset.from_rdata(rrset.name, rrset.ttl, rd)

    def ds_text(self) -> str:
        return dns.dnssec.make_ds(ZONE, self.dnskey, "SHA256").to_text()

    async def udp(
        self, query: dns.message.Message, server: str, timeout: float
    ) -> dns.message.Message:
        resp = dns.message.make_response(query)
        resp.flags |= dns.flags.AA
        rdtype = dns.rdatatype.to_text(query.question[0].rdtype)
        if rdtype == "DNSKEY" and self.signed:
            resp.answer += [self.keys, self.sig(self.keys)]
        elif rdtype == "SOA":
            resp.answer.append(self.soa)
            if self.signed:
                sig = self.sig(self.soa)
                if self.tamper_soa:
                    sig = self.sig(dns.rrset.from_text(ZONE, 3600, "IN", "SOA", "x. y. 2 1 1 1 1"))
                resp.answer.append(sig)
        return resp


def _resolver(ds: list[str]) -> FakeResolver:
    fake = FakeResolver()
    fake.add("example.com", "DS", [rec(RecordType.DS, "example.com.", d) for d in ds])
    fake.add("example.com", "SOA", [rec(RecordType.SOA, "example.com.", "x")])
    return fake


def _analyze(monkeypatch: pytest.MonkeyPatch, zone: SignedZone, ds: list[str]):  # type: ignore[no-untyped-def]
    monkeypatch.setattr(dns_engine, "_query_udp", zone.udp)
    return asyncio.run(analyze_dnssec("example.com.", _resolver(ds), servers=[AUTH_IP]))


def _check(analysis) -> dict[str, str]:  # type: ignore[no-untyped-def]
    result = DomainResult(
        "example.com", datetime.now(timezone.utc), probes=ProbeData(dnssec=analysis)
    )
    return {c.name: c.severity.value for c in run_checks(result, ["dnssec"]).checks}


def test_secure_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = SignedZone()
    a = _analyze(monkeypatch, zone, [zone.ds_text()])
    assert a.status == "secure", a.problems
    assert a.dnskey_signature_valid and a.soa_signature_valid
    assert a.ds[0].matched
    assert a.keys[0].role == "KSK" and a.keys[0].algorithm_name == "ECDSAP256SHA256"
    assert _check(a) == {"dnssec": "pass", "dnssec_hygiene": "pass"}


def test_unsigned_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = SignedZone()
    zone.signed = False
    a = _analyze(monkeypatch, zone, [])
    assert a.status == "unsigned"
    assert _check(a) == {"dnssec": "warning"}


def test_signed_without_ds_is_island(monkeypatch: pytest.MonkeyPatch) -> None:
    a = _analyze(monkeypatch, SignedZone(), [])
    assert a.status == "insecure-island"


def test_ds_mismatch_is_bogus(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = SignedZone()
    other = SignedZone()
    a = _analyze(monkeypatch, zone, [other.ds_text()])
    assert a.status == "bogus"
    assert _check(a) == {"dnssec": "critical"}


def test_ds_without_dnskey_is_bogus(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = SignedZone()
    ds = zone.ds_text()
    zone.signed = False
    assert _analyze(monkeypatch, zone, [ds]).status == "bogus"


def test_bad_signature_is_bogus(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = SignedZone()
    zone.tamper_soa = True
    a = _analyze(monkeypatch, zone, [zone.ds_text()])
    assert a.status == "bogus"
    assert a.soa_signature_valid is False


def test_expired_signatures_are_bogus(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = SignedZone(expires_in=-3600)
    a = _analyze(monkeypatch, zone, [zone.ds_text()])
    assert a.status == "bogus"
    assert any("expired" in p for p in a.problems)


def test_expiry_warning_respects_short_online_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    # Online signers: 2-day window, 1.9 days left -> no warning.
    fresh = SignedZone(expires_in=int(1.9 * 86400), valid_for=2 * 86400)
    assert not _analyze(monkeypatch, fresh, [fresh.ds_text()]).warnings
    # Traditional 30-day window with 1 day left -> warning.
    stale = SignedZone(expires_in=86400, valid_for=30 * 86400)
    a = _analyze(monkeypatch, stale, [stale.ds_text()])
    assert any("expire soon" in w for w in a.warnings)
    assert _check(a)["dnssec_hygiene"] == "warning"


def test_sha1_only_ds_warns(monkeypatch: pytest.MonkeyPatch) -> None:
    zone = SignedZone()
    sha1 = dns.dnssec.make_ds(ZONE, zone.dnskey, "SHA1", validating=True).to_text()
    a = _analyze(monkeypatch, zone, [sha1])
    assert a.status == "secure"
    assert any("SHA-1" in w for w in a.warnings)
