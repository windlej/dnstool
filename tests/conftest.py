"""Shared fixtures: no test may touch the real network."""

from __future__ import annotations

import base64
from collections.abc import Iterable

import dns.message
import pytest

from dnstool import authority, dns_engine, mail
from dnstool.dns_engine import Answer, Resolver
from dnstool.models import DNSRecord, RecordType


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    async def blocked(
        query: dns.message.Message, server: str, timeout: float
    ) -> dns.message.Message:
        raise OSError(f"network disabled in tests (query to {server})")

    def blocked_fetch(url: str, timeout: float) -> tuple[int, str, str]:
        raise OSError(f"network disabled in tests ({url})")

    monkeypatch.setattr(dns_engine, "_query_udp", blocked)
    monkeypatch.setattr(dns_engine, "_query_tcp", blocked)
    monkeypatch.setattr(mail, "_fetch_policy", blocked_fetch)
    monkeypatch.setattr(authority, "ipv6_available", lambda: False)
    monkeypatch.setattr(dns_engine.DNSClient, "_system_nameserver_ips", staticmethod(lambda: []))


def rec(rtype: RecordType, name: str, value: str, **kwargs: object) -> DNSRecord:
    if rtype is RecordType.TXT and "txt_strings" not in kwargs:
        kwargs["txt_strings"] = [value.strip('"')]
    return DNSRecord(type=rtype, name=name, ttl=300, value=value, **kwargs)  # type: ignore[arg-type]


def txt(name: str, *values: str) -> list[DNSRecord]:
    return [rec(RecordType.TXT, name, f'"{v}"') for v in values]


class FakeResolver(Resolver):
    """Resolver answering from a table: (name, TYPE) -> records / rcode / CNAMEs."""

    def __init__(self) -> None:
        super().__init__(["192.0.2.53"])
        self.records_by: dict[tuple[str, str], list[DNSRecord]] = {}
        self.rcodes: dict[tuple[str, str], str] = {}
        self.cnames: dict[str, str] = {}
        self.queries: list[tuple[str, str]] = []

    @staticmethod
    def _key(name: str, rdtype: str | RecordType) -> tuple[str, str]:
        return name.lower().rstrip(".") + ".", str(rdtype).upper()

    def add(self, name: str, rdtype: str | RecordType, records: Iterable[DNSRecord]) -> None:
        self.records_by.setdefault(self._key(name, rdtype), []).extend(records)

    def add_txt(self, name: str, *values: str) -> None:
        self.add(name, "TXT", txt(name.rstrip(".") + ".", *values))

    def set_rcode(self, name: str, rdtype: str | RecordType, rcode: str) -> None:
        self.rcodes[self._key(name, rdtype)] = rcode

    def alias(self, name: str, target: str) -> None:
        self.cnames[name.lower().rstrip(".") + "."] = target.lower().rstrip(".") + "."

    async def query(
        self,
        name: str,
        rdtype: str | RecordType,
        *,
        dnssec: bool = False,
        timeout: float | None = None,
    ) -> Answer:
        qname, rdt = self._key(name, rdtype)
        self.queries.append((qname, rdt))
        chain: list[DNSRecord] = []
        current = qname
        while current in self.cnames and rdt != "CNAME":
            target = self.cnames[current]
            chain.append(rec(RecordType.CNAME, current, target))
            current = target
        if rdt == "CNAME" and qname in self.cnames:
            return Answer(qname, rdt, "NOERROR", [rec(RecordType.CNAME, qname, self.cnames[qname])])
        key = (current, rdt)
        if key in self.rcodes:
            return Answer(qname, rdt, self.rcodes[key], [], None, chain)
        if key in self.records_by:
            return Answer(qname, rdt, "NOERROR", list(self.records_by[key]), None, chain)
        exists = any(k[0] == current for k in self.records_by) or current in self.cnames
        return Answer(qname, rdt, "NOERROR" if exists else "NXDOMAIN", [], None, chain)


def rsa_dkim_key(bits: int = 2048) -> str:
    """Base64 SubjectPublicKeyInfo for a fresh RSA key (as published in DKIM p=)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(der).decode()


@pytest.fixture(scope="session")
def dkim_2048() -> str:
    return rsa_dkim_key(2048)


@pytest.fixture(scope="session")
def dkim_1024() -> str:
    return rsa_dkim_key(1024)
