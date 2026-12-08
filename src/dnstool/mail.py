"""Email-authentication and mail-transport analysis.

Gathers, concurrently, everything the mail checks need beyond the base query:

* DMARC at ``_dmarc.<domain>`` (falling back to the organizational domain),
  plus external report-destination authorization (RFC 7489 §7.1);
* DKIM keys across a broad selector list, with key type/size, revocation and
  testing flags;
* MX hosts: address resolution, CNAME targets (RFC 2181 §10.3), null MX
  (RFC 7505) and forward-confirmed reverse DNS for deliverability;
* MTA-STS (RFC 8461): the TXT record *and* the HTTPS policy file, including
  whether the policy covers every MX host;
* TLS-RPT (RFC 8460) and BIMI.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any

import dns.exception
import dns.reversename

from dnstool.dns_engine import Answer, Resolver
from dnstool.models import DNSRecord, RecordType

#: Selectors probed for DKIM keys. Covers the defaults of the major mailbox
#: providers and ESPs; extend per domain with ``dkim_selectors`` in config.
DEFAULT_DKIM_SELECTORS = [
    "default",
    "selector1",  # Microsoft 365
    "selector2",  # Microsoft 365
    "selector3",
    "google",  # Google Workspace
    "k1",  # Mailchimp/Mandrill, Klaviyo
    "k2",
    "k3",
    "s1",  # SendGrid
    "s2",
    "dkim",
    "mail",
    "smtp",
    "email",
    "key1",
    "key2",
    "mandrill",
    "mailjet",
    "mxvault",
    "zoho",
    "zmail",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "fm1",  # Fastmail
    "fm2",
    "fm3",
    "pm",  # Postmark
    "cm",  # Campaign Monitor
    "sig1",  # iCloud
    "everlytickey1",
    "everlytickey2",
    "mailo",
    "turbo-smtp",
    "hs1",  # HubSpot
    "hs2",
]

MTA_STS_MAX_BYTES = 64 * 1024
FCRDNS_MAX_ADDRESSES = 8


@dataclass
class DkimKey:
    selector: str
    name: str
    record: str
    alias_of: str | None = None
    key_type: str = "rsa"
    key_bits: int | None = None
    revoked: bool = False
    testing: bool = False
    error: str | None = None


@dataclass
class MxHost:
    host: str
    priority: int
    addresses: list[str] = field(default_factory=list)
    cname_target: str | None = None
    error: str | None = None
    #: ip -> True if forward-confirmed reverse DNS, False if not, None if no PTR.
    fcrdns: dict[str, bool | None] = field(default_factory=dict)
    ptr: dict[str, list[str]] = field(default_factory=dict)


@dataclass
class MtaSts:
    txt_records: list[str] = field(default_factory=list)
    policy_url: str = ""
    fetched: bool = False
    fetch_error: str | None = None
    version: str | None = None
    mode: str | None = None
    max_age: int | None = None
    mx_patterns: list[str] = field(default_factory=list)
    uncovered_mx: list[str] = field(default_factory=list)
    policy_errors: list[str] = field(default_factory=list)


@dataclass
class MailAnalysis:
    domain: str
    dmarc_records: list[str] = field(default_factory=list)
    dmarc_org_domain: str | None = None
    dmarc_org_records: list[str] = field(default_factory=list)
    #: external report domain -> authorized?
    dmarc_report_auth: dict[str, bool] = field(default_factory=dict)
    selectors_tried: list[str] = field(default_factory=list)
    dkim: list[DkimKey] = field(default_factory=list)
    mx: list[MxHost] = field(default_factory=list)
    null_mx: bool = False
    mta_sts: MtaSts | None = None
    tls_rpt: list[str] = field(default_factory=list)
    bimi: list[str] = field(default_factory=list)
    #: TXT records found by probes, owned by the name that was queried.
    txt_records: list[DNSRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("txt_records")
        return d


def parse_tags(value: str) -> dict[str, str]:
    """Parse ``k=v; k2=v2`` tag lists (DMARC, DKIM, BIMI, TLS-RPT, MTA-STS)."""
    tags: dict[str, str] = {}
    for part in value.split(";"):
        key, sep, val = part.partition("=")
        if sep and key.strip():
            tags[key.strip().lower()] = val.strip()
    return tags


def _owned(answer: Answer, owner: str) -> list[DNSRecord]:
    """TXT records reachable from ``owner``, re-owned to the queried name."""
    names = answer.names
    out: list[DNSRecord] = []
    for rec in answer.records:
        if rec.name.lower() not in names:
            continue
        if rec.name.lower() != owner.lower():
            rec = DNSRecord(
                type=rec.type, name=owner, ttl=rec.ttl, value=rec.value, txt_strings=rec.txt_strings
            )
        out.append(rec)
    return out


def dkim_key_details(record: str) -> tuple[str, int | None, bool, bool, str | None]:
    """(key type, bits, revoked, testing, error) for a DKIM TXT record."""
    tags = parse_tags(record)
    key_type = tags.get("k", "rsa").lower()
    testing = "y" in [f.strip() for f in tags.get("t", "").lower().split(":")]
    p = "".join(tags.get("p", "").split())
    if "p" not in tags:
        return key_type, None, False, testing, "no p= public key tag"
    if not p:
        return key_type, None, True, testing, None
    try:
        der = base64.b64decode(p + "=" * (-len(p) % 4), validate=False)
    except (binascii.Error, ValueError):
        return key_type, None, False, testing, "p= is not valid base64"
    if key_type == "ed25519":
        return key_type, 256 if len(der) == 32 else None, False, testing, None
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.serialization import (
            load_der_public_key,
        )

        key = load_der_public_key(der)
        if isinstance(key, rsa.RSAPublicKey):
            return key_type, key.key_size, False, testing, None
        return key_type, None, False, testing, None
    except (ValueError, TypeError, ImportError):
        # Some signers publish a bare PKCS#1 key; estimate from its length.
        approx = max(0, (len(der) - 12) * 8)
        for size in (4096, 3072, 2048, 1024, 768, 512):
            if approx >= size * 0.9:
                return key_type, size, False, testing, None
        return key_type, None, False, testing, "public key could not be parsed"


def _mx_pattern_matches(pattern: str, host: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    host = host.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and "." not in host[: -len(suffix)]
    return pattern == host


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # RFC 8461 §3.3: redirects MUST NOT be followed


def _fetch_policy(url: str, timeout: float) -> tuple[int, str, str]:
    """(status, content-type, body) for an MTA-STS policy URL."""
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "dnstool-mta-sts-check"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MTA_STS_MAX_BYTES).decode("utf-8", errors="replace")
            return resp.status, resp.headers.get("Content-Type", ""), body
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", "") if exc.headers else "", ""


def parse_mta_sts_policy(body: str, sts: MtaSts) -> None:
    for line in body.splitlines():
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip().lower(), value.strip()
        if key == "version":
            sts.version = value
        elif key == "mode":
            sts.mode = value.lower()
        elif key == "max_age":
            try:
                sts.max_age = int(value)
            except ValueError:
                sts.policy_errors.append(f"max_age {value!r} is not a number")
        elif key == "mx":
            sts.mx_patterns.append(value)
    if sts.version != "STSv1":
        sts.policy_errors.append("policy is missing 'version: STSv1'")
    if sts.mode not in ("enforce", "testing", "none"):
        sts.policy_errors.append(f"invalid or missing mode ({sts.mode!r})")
    if sts.max_age is None:
        sts.policy_errors.append("policy is missing max_age")
    elif sts.max_age > 31557600:
        sts.policy_errors.append("max_age exceeds the one-year maximum")
    if sts.mode in ("enforce", "testing") and not sts.mx_patterns:
        sts.policy_errors.append("policy lists no mx: patterns")


async def _mta_sts(domain: str, resolver: Resolver, mx_hosts: list[str], timeout: float) -> MtaSts:
    sts = MtaSts(policy_url=f"https://mta-sts.{domain}/.well-known/mta-sts.txt")
    sts.txt_records = [
        t for t in await resolver.txt(f"_mta-sts.{domain}") if t.startswith("v=STSv1")
    ]
    if not sts.txt_records:
        return sts
    host = f"mta-sts.{domain}"
    if not await resolver.addresses(host):
        sts.fetch_error = f"{host} does not resolve (no A/AAAA records)"
        return sts
    try:
        status, ctype, body = await asyncio.to_thread(_fetch_policy, sts.policy_url, timeout)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        sts.fetch_error = f"could not fetch policy: {reason}"
        return sts
    if status != 200:
        sts.fetch_error = f"policy URL returned HTTP {status}"
        return sts
    sts.fetched = True
    if not ctype.lower().startswith("text/plain"):
        sts.policy_errors.append(f"policy Content-Type is {ctype or 'missing'}, must be text/plain")
    parse_mta_sts_policy(body, sts)
    if sts.mode in ("enforce", "testing") and sts.mx_patterns:
        sts.uncovered_mx = [
            h for h in mx_hosts if not any(_mx_pattern_matches(p, h) for p in sts.mx_patterns)
        ]
    return sts


async def _mx_host(host: str, priority: int, resolver: Resolver) -> MxHost:
    mx = MxHost(host=host, priority=priority)
    a, aaaa = await asyncio.gather(resolver.query(host, "A"), resolver.query(host, "AAAA"))
    mx.cname_target = a.cname_target or aaaa.cname_target
    mx.addresses = [r.value for r in a.records + aaaa.records]
    if a.nxdomain:
        mx.error = "host does not exist (NXDOMAIN)"
    elif not mx.addresses:
        mx.error = "host has no A/AAAA records"
    return mx


async def _fcrdns(mx: MxHost, resolver: Resolver, budget: list[int]) -> None:
    async def one(ip: str) -> None:
        try:
            rev = dns.reversename.from_address(ip).to_text()
        except (dns.exception.SyntaxError, ValueError):
            return
        ptr = await resolver.records(rev, RecordType.PTR)
        names = [p.value for p in ptr]
        mx.ptr[ip] = names
        if not names:
            mx.fcrdns[ip] = None
            return
        forward = await asyncio.gather(*(resolver.addresses(n) for n in names))
        mx.fcrdns[ip] = any(ip in addrs for addrs in forward)

    ips: list[str] = []
    for ip in mx.addresses:
        if budget[0] <= 0:
            break
        budget[0] -= 1
        ips.append(ip)
    await asyncio.gather(*(one(ip) for ip in ips))


def _rua_domains(dmarc: str) -> list[str]:
    out: list[str] = []
    for key in ("rua", "ruf"):
        for uri in parse_tags(dmarc).get(key, "").split(","):
            uri = uri.strip()
            if uri.lower().startswith("mailto:") and "@" in uri:
                dom = uri.split("@", 1)[1].split("!", 1)[0].strip().rstrip(".").lower()
                if dom and dom not in out:
                    out.append(dom)
    return out


async def analyze_mail(
    domain: str,
    resolver: Resolver,
    *,
    mx_records: list[DNSRecord] | None = None,
    org_domain: str | None = None,
    selectors: list[str] | None = None,
    timeout: float = 5.0,
    fetch_mta_sts: bool = True,
) -> MailAnalysis:
    """Gather email-related DNS (and the MTA-STS policy) for ``domain``."""
    domain = domain.rstrip(".").lower()
    out = MailAnalysis(domain=domain)
    sels = list(dict.fromkeys(selectors or DEFAULT_DKIM_SELECTORS))
    out.selectors_tried = sels

    dmarc_name = f"_dmarc.{domain}."
    dkim_names = [f"{s}._domainkey.{domain}." for s in sels]

    async def mx_list() -> list[DNSRecord]:
        if mx_records is not None:
            return mx_records
        return await resolver.records(domain, RecordType.MX)

    (dmarc_ans, tls_ans, bimi_ans), mxs, dkim_answers = await asyncio.gather(
        asyncio.gather(
            resolver.query(dmarc_name, "TXT"),
            resolver.query(f"_smtp._tls.{domain}.", "TXT"),
            resolver.query(f"default._bimi.{domain}.", "TXT"),
        ),
        mx_list(),
        asyncio.gather(*(resolver.query(n, "TXT") for n in dkim_names)),
    )

    dmarc_recs = _owned(dmarc_ans, dmarc_name)
    out.txt_records.extend(dmarc_recs)
    out.dmarc_records = [r.text for r in dmarc_recs if r.text.lower().startswith("v=dmarc1")]
    out.tls_rpt = [r.text for r in tls_ans.records if r.text.lower().startswith("v=tlsrptv1")]
    out.bimi = [r.text for r in bimi_ans.records if r.text.lower().startswith("v=bimi1")]

    for sel, name, ans in zip(sels, dkim_names, dkim_answers, strict=True):
        recs = _owned(ans, name)
        out.txt_records.extend(recs)
        for rec in recs:
            text = rec.text
            low = text.lower()
            if "v=dkim1" not in low and "p=" not in low:
                continue
            ktype, bits, revoked, testing, err = dkim_key_details(text)
            out.dkim.append(
                DkimKey(
                    selector=sel,
                    name=name,
                    record=text,
                    alias_of=ans.cname_target,
                    key_type=ktype,
                    key_bits=bits,
                    revoked=revoked,
                    testing=testing,
                    error=err,
                )
            )

    # Organizational-domain DMARC applies when the domain has none of its own.
    if not out.dmarc_records and org_domain and org_domain.rstrip(".").lower() != domain:
        out.dmarc_org_domain = org_domain.rstrip(".").lower()
        org_ans = await resolver.query(f"_dmarc.{out.dmarc_org_domain}.", "TXT")
        out.dmarc_org_records = [
            r.text for r in org_ans.records if r.text.lower().startswith("v=dmarc1")
        ]

    # MX hosts, null MX, FCrDNS.
    sorted_mx = sorted(mxs, key=lambda r: (r.priority or 0, r.value))
    hosts: list[tuple[str, int]] = []
    for rec in sorted_mx:
        target = rec.value.split()[-1]
        if target == "." and (rec.priority or 0) == 0:
            out.null_mx = True
            continue
        hosts.append((target, rec.priority or 0))
    out.mx = list(await asyncio.gather(*(_mx_host(h, p, resolver) for h, p in hosts)))
    budget = [FCRDNS_MAX_ADDRESSES]

    external = (
        [d for d in _rua_domains(out.dmarc_records[0]) if not d.endswith(domain)]
        if (len(out.dmarc_records) == 1)
        else []
    )

    async def report_auth(rua_domain: str) -> None:
        texts = await resolver.txt(f"{domain}._report._dmarc.{rua_domain}.")
        out.dmarc_report_auth[rua_domain] = any(t.lower().startswith("v=dmarc1") for t in texts)

    mx_names = [m.host for m in out.mx]
    tasks: list[Any] = [_fcrdns(m, resolver, budget) for m in out.mx]
    tasks += [report_auth(d) for d in external]
    if fetch_mta_sts:
        sts_task = _mta_sts(domain, resolver, mx_names, timeout)
        results = await asyncio.gather(sts_task, *tasks)
        out.mta_sts = results[0]
    else:
        await asyncio.gather(*tasks)
    return out
