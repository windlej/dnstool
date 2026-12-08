"""DNSSEC validation of a zone's apex.

Goes beyond "is there a DNSKEY": fetches the parent's DS set and the zone's
DNSKEY/SOA RRsets with signatures directly from an authoritative server, then

* verifies that a DS record matches a published DNSKEY (the chain of trust),
* cryptographically validates the DNSKEY and SOA signatures,
* reports signature expiry, algorithm and digest strength (RFC 8624/9904),
* inspects authenticated denial (NSEC vs NSEC3 parameters, RFC 9276),
* notes CDS/CDNSKEY automation, and
* cross-checks the AD bit from a validating public resolver.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

import dns.dnssec
import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from dnstool.dns_engine import Exchange, Resolver, exchange, hedged_exchange

#: Algorithms that must not be used for signing (RFC 8624 §3.1, RFC 9904).
DEPRECATED_ALGORITHMS = {1, 3, 5, 6, 7, 12}
#: Digest types that must not be used for DS (SHA-1, GOST).
DEPRECATED_DIGESTS = {1, 3}

EXPIRY_WARNING_SECONDS = 3 * 86400
EXPIRY_WARNING_FRACTION = 0.25


@dataclass
class KeyInfo:
    key_tag: int
    algorithm: int
    algorithm_name: str
    flags: int
    sep: bool
    key_bits: int | None = None

    @property
    def role(self) -> str:
        return "KSK" if self.sep else "ZSK"


@dataclass
class DsInfo:
    key_tag: int
    algorithm: int
    digest_type: int
    matched: bool = False


@dataclass
class DnssecAnalysis:
    zone: str
    #: unsigned | secure | insecure-island | bogus | indeterminate
    status: str = "indeterminate"
    server: str | None = None
    ds: list[DsInfo] = field(default_factory=list)
    keys: list[KeyInfo] = field(default_factory=list)
    dnskey_signature_valid: bool | None = None
    soa_signature_valid: bool | None = None
    earliest_expiry: datetime | None = None
    denial: str | None = None  # nsec | nsec3
    nsec3_iterations: int | None = None
    nsec3_salt_length: int | None = None
    cds_published: bool = False
    resolver_validated: bool | None = None
    problems: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["earliest_expiry"] = self.earliest_expiry.isoformat() if self.earliest_expiry else None
        return d


def _rsa_bits(key: bytes) -> int | None:
    """Modulus size of an RFC 3110 RSA public key."""
    if not key:
        return None
    if key[0] == 0:
        if len(key) < 3:
            return None
        exp_len = int.from_bytes(key[1:3], "big")
        offset = 3
    else:
        exp_len = key[0]
        offset = 1
    modulus = key[offset + exp_len :].lstrip(b"\x00")
    return len(modulus) * 8 if modulus else None


_FIXED_BITS = {13: 256, 14: 384, 15: 256, 16: 456}


def _key_info(rd: Any) -> KeyInfo:
    alg = int(rd.algorithm)
    bits = _rsa_bits(rd.key) if alg in (1, 5, 7, 8, 10) else _FIXED_BITS.get(alg)
    return KeyInfo(
        key_tag=dns.dnssec.key_id(rd),
        algorithm=alg,
        algorithm_name=dns.dnssec.algorithm_to_text(alg),
        flags=int(rd.flags),
        sep=bool(rd.flags & 0x0001),
        key_bits=bits,
    )


def _split(ex: Exchange, rdtype: str) -> tuple[dns.rrset.RRset | None, dns.rrset.RRset | None]:
    """(rrset, covering RRSIG rrset) for ``rdtype`` in the answer section."""
    if ex.response is None:
        return None, None
    want = dns.rdatatype.from_text(rdtype)
    data = sig = None
    for rr in ex.response.answer:
        if rr.rdtype == want:
            data = rr
        elif rr.rdtype == dns.rdatatype.RRSIG and rr.covers == want:
            sig = rr
    return data, sig


def _validate(
    rrset: dns.rrset.RRset, sigs: dns.rrset.RRset, zone: dns.name.Name, keys: dns.rrset.RRset
) -> tuple[bool, str | None]:
    try:
        dns.dnssec.validate(rrset, sigs, {zone: keys})
    except dns.dnssec.ValidationFailure as exc:
        return False, str(exc)
    except (dns.exception.DNSException, ValueError, TypeError) as exc:
        return False, f"could not validate: {exc}"
    return True, None


async def analyze_dnssec(
    zone: str,
    resolver: Resolver,
    *,
    servers: list[str] | None = None,
    timeout: float = 3.0,
) -> DnssecAnalysis:
    """Analyze DNSSEC for ``zone`` (must be a zone apex).

    ``servers`` should be the zone's authoritative addresses; when omitted, the
    first recursive resolver is asked with the CD bit so a broken zone still
    returns its data for inspection.
    """
    zone_name = dns.name.from_text(zone)
    out = DnssecAnalysis(zone=str(zone_name))
    authoritative = bool(servers)
    targets = list(servers) if servers else resolver.servers[:1]

    async def ask(rdtype: str) -> Exchange:
        ex = await hedged_exchange(
            targets[:3],
            lambda server: exchange(
                zone_name,
                rdtype,
                server,
                timeout,
                recursion_desired=not authoritative,
                dnssec=True,
                checking_disabled=not authoritative,
            ),
            lambda e: e.ok and e.rcode == 0,
        )
        assert ex is not None
        return ex

    ds_ans, dnskey_ex, soa_ex, n3p_ex, cds_ex, ad_ans = await asyncio.gather(
        resolver.query(zone, "DS", dnssec=True),
        ask("DNSKEY"),
        ask("SOA"),
        ask("NSEC3PARAM"),
        ask("CDS"),
        resolver.query(zone, "SOA", dnssec=True),
    )
    out.server = dnskey_ex.server

    # Parent side: DS records (parsed from the resolver's answer).
    ds_rdatas: list[Any] = []
    for rec in ds_ans.records:
        try:
            rd: Any = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, rec.value)
        except (dns.exception.DNSException, ValueError):
            continue
        ds_rdatas.append(rd)
        out.ds.append(DsInfo(int(rd.key_tag), int(rd.algorithm), int(rd.digest_type)))

    keys_rrset, keys_sig = _split(dnskey_ex, "DNSKEY")
    soa_rrset, soa_sig = _split(soa_ex, "SOA")
    if keys_rrset is not None:
        out.keys = [_key_info(rd) for rd in keys_rrset]
    out.cds_published = bool(_split(cds_ex, "CDS")[0])
    n3p, _ = _split(n3p_ex, "NSEC3PARAM")
    if n3p is not None:
        out.denial = "nsec3"
        for rd in n3p:
            out.nsec3_iterations = int(rd.iterations)
            out.nsec3_salt_length = len(rd.salt)
    elif keys_rrset is not None:
        out.denial = "nsec"
    out.resolver_validated = (
        ad_ans.authenticated if not ad_ans.failed and ad_ans.exchange is not None else None
    )

    if not dnskey_ex.ok:
        out.status = "indeterminate"
        out.problems.append(f"could not fetch DNSKEY: {dnskey_ex.error or dnskey_ex.rcode_text}")
        return out

    if not out.ds and keys_rrset is None:
        out.status = "unsigned"
        return out
    if out.ds and keys_rrset is None:
        out.status = "bogus"
        out.problems.append(
            "parent publishes DS but the zone has no DNSKEY; validating resolvers "
            "will fail to resolve this zone (SERVFAIL)"
        )
        return out

    assert keys_rrset is not None
    # Chain of trust: DS -> DNSKEY.
    for ds in out.ds:
        for rd in keys_rrset:
            if dns.dnssec.key_id(rd) != ds.key_tag or int(rd.algorithm) != ds.algorithm:
                continue
            try:
                # validating=True: SHA-1 DS may be *checked* even though
                # dnspython's policy forbids creating new ones.
                made = dns.dnssec.make_ds(
                    zone_name, rd, dns.dnssec.DSDigest.make(ds.digest_type), validating=True
                )
            except (dns.dnssec.UnsupportedAlgorithm, dns.exception.DeniedByPolicy, ValueError):
                continue
            if any(made == d for d in ds_rdatas):
                ds.matched = True

    # Signatures.
    if keys_sig is None:
        out.dnskey_signature_valid = False
        out.problems.append("DNSKEY RRset is not signed")
    else:
        ok, err = _validate(keys_rrset, keys_sig, zone_name, keys_rrset)
        out.dnskey_signature_valid = ok
        if not ok:
            out.problems.append(f"DNSKEY signature does not validate: {err}")
    if soa_rrset is not None:
        if soa_sig is None:
            out.soa_signature_valid = False
            out.problems.append("SOA RRset is not signed")
        else:
            ok, err = _validate(soa_rrset, soa_sig, zone_name, keys_rrset)
            out.soa_signature_valid = ok
            if not ok:
                out.problems.append(f"SOA signature does not validate: {err}")

    now = time.time()
    windows: list[tuple[int, int]] = []  # (expiration, validity period)
    for sigset in (keys_sig, soa_sig):
        for rd in sigset or []:
            windows.append((int(rd.expiration), int(rd.expiration) - int(rd.inception)))
            if int(rd.inception) > now + 300:
                out.problems.append(
                    f"RRSIG ({dns.rdatatype.to_text(rd.type_covered)}) inception is in the future"
                )
    if windows:
        earliest, period = min(windows)
        remaining = earliest - now
        out.earliest_expiry = datetime.fromtimestamp(earliest, timezone.utc)
        if remaining < 0:
            out.problems.append(f"signatures expired at {out.earliest_expiry.isoformat()}")
        elif remaining < EXPIRY_WARNING_SECONDS and remaining < period * EXPIRY_WARNING_FRACTION:
            # Online signers (e.g. Cloudflare) use short windows that always look
            # "close" to expiry; only warn once most of the window has elapsed.
            out.warnings.append(
                f"signatures expire soon ({out.earliest_expiry.isoformat()}); "
                "check that re-signing is running"
            )

    # Algorithm and digest hygiene.
    for key in out.keys:
        if key.algorithm in DEPRECATED_ALGORITHMS:
            out.warnings.append(
                f"{key.role} {key.key_tag} uses deprecated algorithm {key.algorithm_name}"
            )
        elif key.algorithm in (8, 10) and key.key_bits and key.key_bits < 2048 and key.sep:
            out.warnings.append(f"KSK {key.key_tag} is RSA {key.key_bits}-bit; use 2048+ or ECDSA")
    if out.ds and all(d.digest_type in DEPRECATED_DIGESTS for d in out.ds):
        out.warnings.append("DS records use only SHA-1/GOST digests; publish a SHA-256 DS")
    if out.nsec3_iterations:
        out.warnings.append(
            f"NSEC3 uses {out.nsec3_iterations} extra iterations; RFC 9276 recommends 0"
        )

    if not out.ds:
        out.status = "insecure-island"
        return out
    if not any(d.matched for d in out.ds):
        out.status = "bogus"
        out.problems.append(
            "no DS record at the parent matches a DNSKEY in the zone; the chain of "
            "trust is broken and validating resolvers will SERVFAIL"
        )
        return out
    if out.problems:
        out.status = "bogus"
        return out
    out.status = "secure"
    if out.resolver_validated is False:
        out.warnings.append(
            "the zone validates locally but the public resolver did not set the AD flag"
        )
    return out
