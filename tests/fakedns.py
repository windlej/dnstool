"""A tiny in-memory DNS hierarchy for exercising iterative resolution.

``FakeNetwork`` answers queries per server IP the way real root, TLD and
authoritative servers do (referrals with glue, AA answers, NXDOMAIN with SOA),
and can be patched in as the engine's UDP/TCP transport.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from dnstool import authority

ROOT_IPS = set(authority.ROOT_SERVERS.values())
TLD_IP = "192.0.2.1"


@dataclass
class AuthServer:
    """An authoritative server for one zone."""

    zone: str
    records: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    serial: int = 2026010101
    authoritative: bool = True
    open_recursion: bool = False
    tcp: bool = True

    def soa(self) -> str:
        return f"ns1.{self.zone} hostmaster.{self.zone} {self.serial} 7200 3600 1209600 3600"


class FakeNetwork:
    def __init__(self) -> None:
        self.auth: dict[str, AuthServer] = {}
        #: TLD-level delegation for example.com: NS names and glue.
        self.delegation_ns = ["ns1.example.com.", "ns2.example.com."]
        self.glue = {"ns1.example.com.": ["192.0.2.11"], "ns2.example.com.": ["192.0.2.12"]}
        self.ds = False
        self.down: set[str] = set()
        self.queries: list[tuple[str, str, str]] = []

    def add_auth(self, ip: str, server: AuthServer) -> None:
        self.auth[ip] = server

    # -- transport ------------------------------------------------------------

    async def udp(
        self, query: dns.message.Message, server: str, timeout: float
    ) -> dns.message.Message:
        return self._answer(query, server, tcp=False)

    async def tcp(
        self, query: dns.message.Message, server: str, timeout: float
    ) -> dns.message.Message:
        return self._answer(query, server, tcp=True)

    def _answer(self, query: dns.message.Message, server: str, *, tcp: bool) -> dns.message.Message:
        import dns.exception

        q = query.question[0]
        qname, qtype = str(q.name).lower(), dns.rdatatype.to_text(q.rdtype)
        self.queries.append((server, qname, qtype))
        if server in self.down:
            raise dns.exception.Timeout
        resp = dns.message.make_response(query)
        if server in ROOT_IPS:
            return self._referral(resp, "com.", ["a.tld.test."], {"a.tld.test.": [TLD_IP]}, ds=True)
        if server == TLD_IP:
            if qname.endswith("example.com."):
                return self._referral(
                    resp, "example.com.", self.delegation_ns, self.glue, ds=self.ds
                )
            resp.set_rcode(dns.rcode.NXDOMAIN)
            resp.flags |= dns.flags.AA
            return resp
        auth = self.auth.get(server)
        if auth is None:
            resp.set_rcode(dns.rcode.REFUSED)
            return resp
        if tcp and not auth.tcp:
            raise ConnectionRefusedError("tcp closed")
        if not qname.endswith(auth.zone):
            if auth.open_recursion and query.flags & dns.flags.RD:
                resp.flags |= dns.flags.RA
                resp.answer.append(dns.rrset.from_text(qname, 60, "IN", "A", "203.0.113.1"))
            else:
                resp.set_rcode(dns.rcode.REFUSED)
            return resp
        if auth.authoritative:
            resp.flags |= dns.flags.AA
        if qname == auth.zone and qtype == "SOA":
            resp.answer.append(dns.rrset.from_text(qname, 3600, "IN", "SOA", auth.soa()))
            return resp
        if qname == auth.zone and qtype == "NS":
            resp.answer.append(dns.rrset.from_text(qname, 3600, "IN", "NS", *self.delegation_ns))
            return resp
        values = auth.records.get((qname, qtype))
        if values:
            resp.answer.append(dns.rrset.from_text(qname, 300, "IN", qtype, *values))
        elif not any(k[0] == qname for k in auth.records):
            resp.set_rcode(dns.rcode.NXDOMAIN)
            resp.authority.append(dns.rrset.from_text(auth.zone, 3600, "IN", "SOA", auth.soa()))
        else:
            resp.authority.append(dns.rrset.from_text(auth.zone, 3600, "IN", "SOA", auth.soa()))
        return resp

    @staticmethod
    def _referral(
        resp: dns.message.Message,
        zone: str,
        ns: list[str],
        glue: dict[str, list[str]],
        *,
        ds: bool,
    ) -> dns.message.Message:
        resp.authority.append(dns.rrset.from_text(zone, 172800, "IN", "NS", *ns))
        if ds:
            resp.authority.append(
                dns.rrset.from_text(zone, 86400, "IN", "DS", "12345 13 2 " + "ab" * 32)
            )
        for name, addrs in glue.items():
            if addrs:
                resp.additional.append(dns.rrset.from_text(name, 172800, "IN", "A", *addrs))
        return resp


def standard_network() -> FakeNetwork:
    net = FakeNetwork()
    records = {("www.example.com.", "A"): ["192.0.2.80"]}
    net.add_auth("192.0.2.11", AuthServer("example.com.", dict(records)))
    net.add_auth("192.0.2.12", AuthServer("example.com.", dict(records)))
    return net
