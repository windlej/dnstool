"""Zone hygiene checks: dangling CNAMEs (subdomain takeover), apex CNAMEs, wildcards."""

from __future__ import annotations

from dnstool.checks._base import make, register
from dnstool.models import CheckCategory, CheckResult, CheckSeverity, DomainResult, RecordType

HYG = CheckCategory.HYGIENE
CRIT, WARN, INFO, PASS = (
    CheckSeverity.CRITICAL,
    CheckSeverity.WARNING,
    CheckSeverity.INFO,
    CheckSeverity.PASS,
)


@register("dangling_cnames", category=HYG, needs={"hygiene"})
def check_dangling_cnames(result: DomainResult) -> list[CheckResult]:
    """CNAMEs whose target no longer exists (subdomain-takeover risk)."""
    h = result.probes.hygiene
    if h is None:
        return [make("dangling_cnames", INFO, "Hostnames were not probed.", category=HYG)]
    out: list[CheckResult] = []
    if h.apex_cname:
        out.append(
            make(
                "apex_cname",
                CRIT,
                f"{result.domain} is a zone apex but has a CNAME (to {h.apex_cname.rstrip('.')}).",
                category=HYG,
                record_type=RecordType.CNAME,
                details=(
                    "A CNAME cannot coexist with the SOA/NS records every apex needs (RFC 1034)."
                ),
                remediation="Use A/AAAA records or your provider's ALIAS/flattening feature.",
            )
        )
    if h.failing:
        out.append(
            make(
                "unresolvable_hosts",
                WARN,
                f"{len(h.failing)} hostname(s) under {result.domain} fail to resolve.",
                category=HYG,
                details="; ".join(f"{n}: {rc}" for n, rc in sorted(h.failing.items()))
                + ". SERVFAIL/timeouts usually mean a sub-delegation to dead or lame nameservers.",
                remediation="Fix or remove the delegation/records for these names.",
            )
        )
    dangling = h.dangling
    if dangling:
        takeover = [d for d in dangling if d.service]
        lines = [
            f"{d.name} -> {' -> '.join(c.rstrip('.') for c in d.chain)} (NXDOMAIN"
            + (f"; {d.service} resources can be claimed by anyone)" if d.service else ")")
            for d in dangling
        ]
        out.append(
            make(
                "dangling_cnames",
                CRIT if takeover else WARN,
                f"{len(dangling)} CNAME(s) point at names that do not exist"
                + (
                    f"; {len(takeover)} on platforms vulnerable to subdomain takeover."
                    if takeover
                    else "."
                ),
                category=HYG,
                record_type=RecordType.CNAME,
                details="; ".join(lines),
                remediation="Delete the CNAMEs, or re-create the target resources you still own.",
            )
        )
    else:
        out.append(
            make(
                "dangling_cnames",
                PASS,
                f"No dangling CNAMEs among {len(h.checked)} common hostnames "
                f"({len(h.cnames)} alias(es) checked).",
                category=HYG,
                record_type=RecordType.CNAME,
            )
        )
    return out


@register("wildcard", category=HYG, needs={"hygiene"})
def check_wildcard(result: DomainResult) -> CheckResult:
    """Wildcard records: every unknown name under the domain resolves."""
    h = result.probes.hygiene
    if h is None:
        return make("wildcard", INFO, "Wildcards were not probed.", category=HYG)
    if not h.wildcard:
        return make("wildcard", INFO, f"No wildcard records under {result.domain}.", category=HYG)
    details = "; ".join(f"*.{result.domain} {t}: {', '.join(v[:3])}" for t, v in h.wildcard.items())
    return make(
        "wildcard",
        INFO,
        f"Wildcard records exist under {result.domain}; any hostname resolves.",
        category=HYG,
        details=details + ". Typos and retired hostnames will silently resolve; "
        "a wildcard for TXT also answers SPF/DMARC lookups on every subdomain.",
    )
