"""Email authentication and transport checks: DMARC, DKIM, SPF, MX, MTA-STS, TLS-RPT, BIMI."""

from __future__ import annotations

import re

from dnstool.checks._base import (
    fqdn,
    is_ip_address,
    make,
    mx_host,
    records,
    register,
    semicolon_tags,
    txt_records,
    worst,
)
from dnstool.mail import MailAnalysis, dkim_key_details
from dnstool.models import CheckCategory, CheckResult, CheckSeverity, DomainResult, RecordType
from dnstool.spf import LOOKUP_LIMIT, is_spf, parse_terms

EMAIL = CheckCategory.EMAIL
CRIT, WARN, INFO, PASS = (
    CheckSeverity.CRITICAL,
    CheckSeverity.WARNING,
    CheckSeverity.INFO,
    CheckSeverity.PASS,
)

_VALID_POLICIES = {"none", "quarantine", "reject"}


# --------------------------------------------------------------------------
# DMARC
# --------------------------------------------------------------------------


def _dmarc_texts(result: DomainResult) -> list[str]:
    mail = result.probes.mail
    if mail is not None:
        return list(mail.dmarc_records)
    target = f"_dmarc.{fqdn(result.domain)}"
    return [
        r.text
        for r in txt_records(result)
        if fqdn(r.name) == target and r.text.strip().lower().startswith("v=dmarc1")
    ]


def dmarc_enforced(result: DomainResult) -> bool:
    """True when a single DMARC record applies quarantine/reject to all mail."""
    texts = _dmarc_texts(result)
    mail = result.probes.mail
    tags: dict[str, str]
    if len(texts) == 1:
        tags = semicolon_tags(texts[0])
        policy = tags.get("p")
    elif not texts and mail is not None and len(mail.dmarc_org_records) == 1:
        tags = semicolon_tags(mail.dmarc_org_records[0])
        policy = tags.get("sp") or tags.get("p")
    else:
        return False
    return policy in ("quarantine", "reject") and tags.get("pct", "100") == "100"


@register("dmarc", category=EMAIL, needs={"mail"})
def check_dmarc(result: DomainResult) -> CheckResult:
    """DMARC: one valid record, an enforcing policy, and working reporting."""
    texts = _dmarc_texts(result)
    mail = result.probes.mail
    fix = 'Publish e.g. _dmarc TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@<domain>"'

    if len(texts) > 1:
        return make(
            "dmarc",
            CRIT,
            f"{len(texts)} DMARC records published; receivers ignore DMARC entirely.",
            category=EMAIL,
            details=" | ".join(texts),
            record_type=RecordType.TXT,
            remediation="Merge them into a single _dmarc TXT record.",
        )

    inherited_from: str | None = None
    if not texts:
        if mail is not None and len(mail.dmarc_org_records) == 1 and mail.dmarc_org_domain:
            inherited_from = mail.dmarc_org_domain
            texts = mail.dmarc_org_records
        else:
            return make(
                "dmarc",
                CRIT,
                "No DMARC record found; domain is vulnerable to email spoofing.",
                category=EMAIL,
                record_type=RecordType.TXT,
                remediation=fix,
            )

    record = texts[0]
    tags = semicolon_tags(record)
    details = f"Record: {record}"
    if inherited_from:
        details = f"Inherited from {inherited_from} (organizational domain). {details}"
    issues: list[str] = []
    severity = PASS

    if not re.match(r"^\s*v\s*=\s*dmarc1\s*(;|$)", record, re.IGNORECASE):
        issues.append("v=DMARC1 must be the first tag")
        severity = worst(severity, WARN)

    policy = tags.get("sp") if inherited_from and tags.get("sp") else tags.get("p")
    if policy is None:
        return make(
            "dmarc",
            WARN,
            "DMARC record is missing a p= policy tag.",
            category=EMAIL,
            details=details,
            record_type=RecordType.TXT,
            remediation="Add p=quarantine or p=reject.",
        )
    if policy not in _VALID_POLICIES:
        return make(
            "dmarc",
            CRIT,
            f"DMARC policy {policy!r} is invalid.",
            category=EMAIL,
            details=details,
            record_type=RecordType.TXT,
            remediation="Use p=none, p=quarantine or p=reject.",
        )

    if policy == "none":
        message = "DMARC policy is 'none' (monitoring only); consider quarantine or reject."
        severity = worst(severity, WARN)
    else:
        pct = tags.get("pct", "100")
        if pct != "100":
            message = f"DMARC policy '{policy}' only applies to {pct}% of messages."
            severity = worst(severity, WARN)
        else:
            message = f"DMARC policy '{policy}' found and enforced."
            if inherited_from:
                message = f"DMARC policy '{policy}' inherited from {inherited_from} and enforced."

    sp = tags.get("sp")
    if not inherited_from and policy != "none" and sp == "none":
        issues.append("sp=none leaves subdomains unprotected")
        severity = worst(severity, WARN)
    if "rua" not in tags:
        issues.append("no rua= aggregate reporting address; you will not see who sends as you")
    if mail is not None:
        for dom, ok in sorted(mail.dmarc_report_auth.items()):
            if not ok:
                issues.append(
                    f"reports to {dom} are not authorized "
                    f"({result.domain}._report._dmarc.{dom} is missing), so they are dropped"
                )
                severity = worst(severity, WARN)

    if issues:
        details = f"{details}; " + "; ".join(issues)
    return make(
        "dmarc",
        severity,
        message,
        category=EMAIL,
        details=details,
        record_type=RecordType.TXT,
        remediation="Move to p=quarantine then p=reject once reports show only legitimate senders."
        if policy == "none"
        else "See details.",
    )


# --------------------------------------------------------------------------
# DKIM
# --------------------------------------------------------------------------


@register("dkim", category=EMAIL, needs={"mail"})
def check_dkim(result: DomainResult) -> CheckResult:
    """DKIM: keys published under the domain's own ``_domainkey`` and their strength."""
    mail = result.probes.mail
    suffix = f"._domainkey.{fqdn(result.domain)}"
    if mail is not None:
        keys = [(k.selector, k.record) for k in mail.dkim]
        tried = len(mail.selectors_tried)
    else:
        matching = [r for r in txt_records(result) if r.name.lower().endswith(suffix)]
        keys = [
            (r.name.lower().split("._domainkey.", 1)[0], r.text)
            for r in matching
            if "v=dkim1" in r.text.lower() or "p=" in r.text.lower()
        ]
        if matching and not keys:
            return make(
                "dkim",
                WARN,
                f"Found DKIM-looking record(s) for {result.domain} "
                "but none contain a valid public key.",
                category=EMAIL,
                record_type=RecordType.TXT,
                remediation="Republish the selector with v=DKIM1; k=rsa; p=<base64 key>.",
            )
        tried = 0

    if not keys:
        hint = f" at {tried} common selectors" if tried else ""
        return make(
            "dkim",
            WARN,
            f"No DKIM records found for {result.domain}{hint}; signed email cannot be verified.",
            category=EMAIL,
            record_type=RecordType.TXT,
            details="DKIM selectors cannot be listed via DNS; if you use a custom selector, "
            "add it under dkim_selectors in config.toml.",
            remediation="Enable DKIM signing with your mail provider and publish its key.",
        )

    severity = PASS
    notes: list[str] = []
    usable = 0
    for selector, record in keys:
        ktype, bits, revoked, testing, err = dkim_key_details(record)
        if revoked:
            notes.append(f"{selector}: revoked (empty p=)")
            continue
        if err:
            notes.append(f"{selector}: {err}")
            severity = worst(severity, WARN)
            continue
        usable += 1
        if testing:
            notes.append(f"{selector}: t=y testing mode (receivers may ignore failures)")
            severity = worst(severity, WARN)
        if ktype == "rsa" and bits is not None:
            if bits < 1024:
                notes.append(
                    f"{selector}: RSA {bits}-bit key is breakable and rejected by receivers"
                )
                severity = worst(severity, CRIT)
            elif bits < 2048:
                notes.append(f"{selector}: RSA {bits}-bit; rotate to 2048-bit")
                severity = worst(severity, WARN)
            else:
                notes.append(f"{selector}: RSA {bits}-bit")
        elif ktype == "ed25519":
            notes.append(f"{selector}: Ed25519")

    selectors = sorted({s for s, _ in keys})
    if usable == 0 and severity == PASS:
        severity = WARN
    message = f"DKIM configured ({len(keys)} key(s)); selectors: {', '.join(selectors)}."
    return make(
        "dkim",
        severity,
        message,
        category=EMAIL,
        details="; ".join(notes) or None,
        record_type=RecordType.TXT,
        remediation="Rotate weak or test-mode keys with your mail provider.",
    )


# --------------------------------------------------------------------------
# SPF
# --------------------------------------------------------------------------


def _spf_all_qualifier(value: str) -> str | None:
    match = re.search(r"(?:\s|^)([+\-~?]?)all\s*$", value, re.IGNORECASE)
    if not match:
        return None
    return match.group(1) or "+"


@register("spf", category=EMAIL, needs={"spf", "mail"}, record_types={RecordType.TXT})
def check_spf(result: DomainResult) -> CheckResult:
    """SPF: one valid record, within RFC 7208 lookup limits, with a strict ``all``."""
    spf = result.probes.spf
    fix_missing = (
        'Publish TXT "v=spf1 include:<your provider> -all" (or "v=spf1 -all" if you send no mail).'
    )
    if spf is not None:
        spf_texts = spf.records
        errors = list(spf.errors)
        warnings = list(spf.warnings)
        qualifier = spf.all_qualifier
        lookups: int | None = spf.total_lookups
    else:
        apex = fqdn(result.domain)
        spf_texts = [r.text for r in txt_records(result) if fqdn(r.name) == apex and is_spf(r.text)]
        errors = []
        warnings = []
        if len(spf_texts) > 1:
            errors.append(f"{result.domain} publishes {len(spf_texts)} SPF records")
        elif spf_texts:
            errors.extend(parse_terms(spf_texts[0])[1])
        qualifier = _spf_all_qualifier(spf_texts[0]) if spf_texts else None
        lookups = None

    if not spf_texts:
        return make(
            "spf",
            CRIT,
            "No SPF record found; mail from this domain can be spoofed.",
            category=EMAIL,
            record_type=RecordType.TXT,
            remediation=fix_missing,
        )

    details = f"Record: {spf_texts[0]}" if len(spf_texts) == 1 else " | ".join(spf_texts)
    if lookups is not None:
        details += f"; {lookups}/{LOOKUP_LIMIT} DNS lookups"
    if warnings:
        details += "; " + "; ".join(warnings)

    if errors:
        return make(
            "spf",
            CRIT,
            "SPF record is invalid (permerror): " + "; ".join(errors[:3]) + ".",
            category=EMAIL,
            details=details,
            record_type=RecordType.TXT,
            remediation=(
                "Flatten or remove includes to stay within 10 lookups, and keep one record."
            ),
        )

    near_limit = lookups is not None and lookups >= LOOKUP_LIMIT - 1
    if qualifier == "-":
        sev, msg = PASS, "SPF record uses '-all' (hard fail)."
    elif qualifier == "~":
        if dmarc_enforced(result):
            sev, msg = (
                PASS,
                "SPF record uses '~all' (soft fail), backed by an enforcing DMARC policy.",
            )
        else:
            sev, msg = WARN, "SPF record uses '~all' (soft fail); consider hardening to '-all'."
    elif qualifier == "?":
        sev, msg = WARN, "SPF record uses '?all' (neutral); consider hardening to '-all'."
    elif qualifier == "+":
        return make(
            "spf",
            CRIT,
            "SPF record uses '+all' — anyone may send mail as this domain.",
            category=EMAIL,
            details=details,
            record_type=RecordType.TXT,
            remediation="Replace +all with -all.",
        )
    else:
        return make(
            "spf",
            CRIT,
            "SPF record has no 'all' mechanism; it cannot reject unauthorized senders.",
            category=EMAIL,
            details=details,
            record_type=RecordType.TXT,
            remediation="End the record with -all (or ~all with DMARC enforcement).",
        )
    if near_limit:
        sev = worst(sev, WARN)
        msg += f" It needs {lookups} of the 10 allowed DNS lookups; one more include breaks SPF."
    if warnings:
        sev = worst(sev, WARN)
    return make(
        "spf",
        sev,
        msg,
        category=EMAIL,
        details=details,
        record_type=RecordType.TXT,
        remediation="Harden the all qualifier and trim includes.",
    )


# --------------------------------------------------------------------------
# MX
# --------------------------------------------------------------------------


@register("mx_best_practices", category=EMAIL, needs={"mail"}, record_types={RecordType.MX})
def check_mx_best_practices(result: DomainResult) -> list[CheckResult]:
    """MX: canonical, non-redundant targets that resolve; reverse DNS for mail hosts.

    Equal preferences across distinct hosts are the standard load-balancing
    pattern (RFC 5321); only exact (priority, host) duplicates are redundant.
    """
    mxs = sorted(records(result, RecordType.MX), key=lambda r: r.priority or 0)
    mail: MailAnalysis | None = result.probes.mail

    if mail is not None and mail.null_mx:
        others = [m for m in mxs if mx_host(m) != "."]
        if others:
            return [
                make(
                    "mx_best_practices",
                    CRIT,
                    "Null MX (RFC 7505) is mixed with other MX records.",
                    category=EMAIL,
                    record_type=RecordType.MX,
                    remediation="A null MX must be the only MX record.",
                )
            ]
        return [
            make(
                "mx_best_practices",
                PASS,
                "Null MX published: the domain explicitly accepts no email (RFC 7505).",
                category=EMAIL,
                record_type=RecordType.MX,
            )
        ]

    if not mxs:
        return [
            make(
                "mx_best_practices",
                INFO,
                "No MX records found; the domain does not receive email.",
                category=EMAIL,
                record_type=RecordType.MX,
                details='Publish a null MX ("0 .") to make this explicit and stop '
                "senders retrying.",
            )
        ]

    issues: dict[str, str] = {}
    critical = False
    for record in mxs:
        host = mx_host(record)
        if is_ip_address(host):
            issues[record.value] = f"MX target {host!r} is an IP literal; a hostname is required"
        elif not host.endswith("."):
            issues[record.value] = f"MX target {host!r} is not canonical (missing trailing dot)"

    seen: set[tuple[int, str]] = set()
    for record in mxs:
        key = (record.priority or 0, mx_host(record).lower())
        if key in seen:
            issues[record.value] = f"duplicate MX record: {record.value}"
        seen.add(key)

    if mail is not None:
        for mx in mail.mx:
            if mx.error:
                issues[mx.host] = f"{mx.host.rstrip('.')}: {mx.error}"
                critical = True
            elif mx.cname_target:
                issues[mx.host] = (
                    f"{mx.host.rstrip('.')} is a CNAME to {mx.cname_target.rstrip('.')} "
                    "(RFC 2181 §10.3 forbids MX targets that are aliases)"
                )
        if mail.mx and all(h.error for h in mail.mx):
            critical = True

    out: list[CheckResult] = []
    if issues:
        out.append(
            make(
                "mx_best_practices",
                CRIT if critical else WARN,
                f"{len(issues)} MX record(s) with issues.",
                category=EMAIL,
                details="; ".join(issues.values()),
                record_type=RecordType.MX,
                remediation="Point MX records at canonical hostnames that resolve to A/AAAA.",
            )
        )
    else:
        out.append(
            make(
                "mx_best_practices",
                PASS,
                f"{len(mxs)} canonical MX record(s); distinct targets provide "
                "load balancing and failover.",
                category=EMAIL,
                record_type=RecordType.MX,
            )
        )

    if mail is not None and any(h.fcrdns for h in mail.mx):  # noqa: SIM102
        bad = [
            f"{ip} ({h.host.rstrip('.')}): "
            + (
                "no PTR record"
                if ok is None
                else f"PTR {', '.join(h.ptr.get(ip, []))} does not resolve back"
            )
            for h in mail.mx
            for ip, ok in h.fcrdns.items()
            if not ok
        ]
        checked = sum(len(h.fcrdns) for h in mail.mx)
        if bad:
            # Receiving-only MX hosts (e.g. anycast filtering services) do not
            # need PTRs; it matters when the same addresses also send mail.
            out.append(
                make(
                    "mx_reverse_dns",
                    INFO,
                    f"{len(bad)} of {checked} mail server address(es) lack forward-confirmed "
                    "reverse DNS (only matters if these hosts also send mail).",
                    category=EMAIL,
                    details="; ".join(bad),
                )
            )
        else:
            out.append(
                make(
                    "mx_reverse_dns",
                    PASS,
                    f"All {checked} checked mail server address(es) have forward-confirmed "
                    "reverse DNS.",
                    category=EMAIL,
                )
            )
    return out


# --------------------------------------------------------------------------
# MTA-STS, TLS-RPT, BIMI
# --------------------------------------------------------------------------


def _not_analyzed(name: str) -> CheckResult:
    return make(name, INFO, "Not analyzed (no probe data).", category=EMAIL)


@register("mta_sts", category=EMAIL, needs={"mail"})
def check_mta_sts(result: DomainResult) -> CheckResult:
    """MTA-STS (RFC 8461): TXT record, reachable policy, enforce mode, MX coverage."""
    mail = result.probes.mail
    if mail is None or mail.mta_sts is None:
        return _not_analyzed("mta_sts")
    sts = mail.mta_sts
    if not sts.txt_records:
        if not mail.mx:
            return make("mta_sts", INFO, "MTA-STS not applicable (no MX hosts).", category=EMAIL)
        return make(
            "mta_sts",
            INFO,
            "MTA-STS not deployed; inbound SMTP TLS can be downgraded by an attacker.",
            category=EMAIL,
            details=f'Publish _mta-sts TXT "v=STSv1; id=<n>" and a policy at {sts.policy_url}',
        )
    if len(sts.txt_records) > 1:
        return make(
            "mta_sts",
            WARN,
            "Multiple _mta-sts TXT records; senders treat this as no policy.",
            category=EMAIL,
            details=" | ".join(sts.txt_records),
            remediation="Keep exactly one v=STSv1 record.",
        )
    if not sts.fetched:
        return make(
            "mta_sts",
            WARN,
            "MTA-STS TXT record exists but the policy file is unavailable.",
            category=EMAIL,
            details=f"{sts.policy_url}: {sts.fetch_error}",
            remediation=(
                "Serve the policy over HTTPS with a valid certificate for mta-sts.<domain>."
            ),
        )
    details = f"mode={sts.mode} max_age={sts.max_age} mx={', '.join(sts.mx_patterns)}"
    if sts.uncovered_mx:
        sev = CRIT if sts.mode == "enforce" else WARN
        return make(
            "mta_sts",
            sev,
            "MTA-STS policy does not cover MX host(s): "
            f"{', '.join(h.rstrip('.') for h in sts.uncovered_mx)}.",
            category=EMAIL,
            details=details + " (senders enforcing the policy will refuse to deliver to them)",
            remediation="Add matching mx: lines to the policy and bump the TXT id.",
        )
    if sts.policy_errors:
        return make(
            "mta_sts",
            WARN,
            "MTA-STS policy has problems: " + "; ".join(sts.policy_errors) + ".",
            category=EMAIL,
            details=details,
            remediation="Fix the policy file and bump the TXT id.",
        )
    if sts.mode == "enforce":
        return make("mta_sts", PASS, "MTA-STS policy is enforced.", category=EMAIL, details=details)
    if sts.mode == "testing":
        return make(
            "mta_sts",
            WARN,
            "MTA-STS is in testing mode; TLS failures are reported but not blocked.",
            category=EMAIL,
            details=details,
            remediation="Switch to mode: enforce once TLS-RPT reports are clean.",
        )
    return make(
        "mta_sts",
        INFO,
        "MTA-STS policy mode is 'none' (disabled).",
        category=EMAIL,
        details=details,
    )


@register("tls_rpt", category=EMAIL, needs={"mail"})
def check_tls_rpt(result: DomainResult) -> CheckResult:
    """TLS-RPT (RFC 8460): where SMTP TLS failure reports are sent."""
    mail = result.probes.mail
    if mail is None:
        return _not_analyzed("tls_rpt")
    if not mail.tls_rpt:
        return make(
            "tls_rpt",
            INFO,
            "TLS-RPT not configured; you will not hear about inbound TLS failures.",
            category=EMAIL,
            details='Publish _smtp._tls TXT "v=TLSRPTv1; rua=mailto:tlsrpt@<domain>"',
        )
    if len(mail.tls_rpt) > 1:
        return make(
            "tls_rpt",
            WARN,
            "Multiple TLS-RPT records; reporters may ignore them.",
            category=EMAIL,
            details=" | ".join(mail.tls_rpt),
            remediation="Keep exactly one v=TLSRPTv1 record.",
        )
    rua = semicolon_tags(mail.tls_rpt[0]).get("rua", "")
    if not any(u.strip().startswith(("mailto:", "https:")) for u in rua.split(",")):
        return make(
            "tls_rpt",
            WARN,
            "TLS-RPT record has no valid rua= destination.",
            category=EMAIL,
            details=mail.tls_rpt[0],
            remediation="Add rua=mailto:<address> or rua=https://<endpoint>.",
        )
    return make(
        "tls_rpt", PASS, "TLS-RPT reporting is configured.", category=EMAIL, details=mail.tls_rpt[0]
    )


@register("bimi", category=EMAIL, needs={"mail"})
def check_bimi(result: DomainResult) -> CheckResult:
    """BIMI: brand logo record; only honored with an enforcing DMARC policy."""
    mail = result.probes.mail
    if mail is None:
        return _not_analyzed("bimi")
    if not mail.bimi:
        return make(
            "bimi", INFO, "No BIMI record (optional brand logo in inboxes).", category=EMAIL
        )
    tags = semicolon_tags(mail.bimi[0])
    logo = tags.get("l", "")
    if not dmarc_enforced(result):
        return make(
            "bimi",
            WARN,
            "BIMI is published but DMARC is not enforced, so mailbox providers ignore it.",
            category=EMAIL,
            details=mail.bimi[0],
            remediation="Enforce DMARC (quarantine/reject at pct=100).",
        )
    if logo and not logo.startswith("https://"):
        return make(
            "bimi",
            WARN,
            "BIMI logo location must be an https:// URL to an SVG Tiny PS file.",
            category=EMAIL,
            details=mail.bimi[0],
            remediation="Host the SVG over HTTPS and reference it in l=.",
        )
    note = (
        ""
        if tags.get("a")
        else " No VMC/CMC certificate (a=), so Gmail and Apple Mail will not show the logo."
    )
    return make("bimi", PASS, "BIMI record published." + note, category=EMAIL, details=mail.bimi[0])
