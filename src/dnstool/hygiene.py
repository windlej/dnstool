"""Zone hygiene: wildcards, apex CNAMEs and dangling CNAMEs.

A dangling CNAME points at a name that no longer exists. When the target sits
on a shared hosting platform (S3, Azure, Heroku, GitHub Pages, ...) anyone who
registers that resource can serve content on your hostname: a subdomain
takeover. dnstool checks the domain itself plus a list of commonly used
hostnames (extend it with ``hygiene_hosts`` in config).
"""

from __future__ import annotations

import asyncio
import secrets
from dataclasses import asdict, dataclass, field
from typing import Any

from dnstool.dns_engine import Answer, Resolver

COMMON_HOSTNAMES = [
    "www", "mail", "webmail", "smtp", "imap", "autodiscover", "blog", "shop", "store",
    "docs", "help", "support", "status", "cdn", "static", "assets", "media", "img",
    "api", "app", "portal", "login", "auth", "sso", "admin", "dev", "staging", "stage",
    "test", "qa", "beta", "demo", "vpn", "remote", "git", "ci", "jira", "wiki", "forum",
    "community", "news", "events", "careers", "jobs", "go", "links", "email", "marketing",
    "info", "m", "files", "download", "s3", "storage",
]  # fmt: skip

#: CNAME-target suffix -> hosting service known to allow takeover of
#: unclaimed resources.
TAKEOVER_SERVICES: dict[str, str] = {
    ".s3.amazonaws.com.": "AWS S3",
    ".amazonaws.com.": "AWS",
    ".elasticbeanstalk.com.": "AWS Elastic Beanstalk",
    ".cloudfront.net.": "AWS CloudFront",
    ".azurewebsites.net.": "Azure App Service",
    ".cloudapp.net.": "Azure Cloud Services",
    ".cloudapp.azure.com.": "Azure",
    ".trafficmanager.net.": "Azure Traffic Manager",
    ".blob.core.windows.net.": "Azure Blob Storage",
    ".azureedge.net.": "Azure CDN",
    ".azure-api.net.": "Azure API Management",
    ".azurefd.net.": "Azure Front Door",
    ".herokuapp.com.": "Heroku",
    ".herokudns.com.": "Heroku",
    ".github.io.": "GitHub Pages",
    ".netlify.app.": "Netlify",
    ".netlify.com.": "Netlify",
    ".vercel.app.": "Vercel",
    ".myshopify.com.": "Shopify",
    ".zendesk.com.": "Zendesk",
    ".ghost.io.": "Ghost",
    ".pantheonsite.io.": "Pantheon",
    ".wpengine.com.": "WP Engine",
    ".surge.sh.": "Surge",
    ".bitbucket.io.": "Bitbucket",
    ".readthedocs.io.": "Read the Docs",
    ".helpscoutdocs.com.": "Help Scout",
    ".statuspage.io.": "Statuspage",
    ".unbouncepages.com.": "Unbounce",
    ".webflow.io.": "Webflow",
    ".fly.dev.": "Fly.io",
    ".firebaseapp.com.": "Firebase",
    ".web.app.": "Firebase",
    ".googleapis.com.": "Google Cloud",
    ".fastly.net.": "Fastly",
}


#: Per-server timeout for hostname probes; a name that takes longer is
#: reported as failing rather than holding up the whole audit.
PROBE_TIMEOUT = 1.5


@dataclass
class CnameFinding:
    name: str
    chain: list[str]
    rcode: str
    service: str | None = None

    @property
    def dangling(self) -> bool:
        return self.rcode == "NXDOMAIN"


@dataclass
class HygieneAnalysis:
    domain: str
    is_apex: bool | None = None
    apex_cname: str | None = None
    wildcard: dict[str, list[str]] = field(default_factory=dict)
    checked: list[str] = field(default_factory=list)
    cnames: list[CnameFinding] = field(default_factory=list)
    #: name -> rcode for names that exist but fail to resolve (SERVFAIL/timeout).
    failing: dict[str, str] = field(default_factory=dict)

    @property
    def dangling(self) -> list[CnameFinding]:
        return [c for c in self.cnames if c.dangling]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["dangling"] = [asdict(c) for c in self.dangling]
        return d


def takeover_service(target: str) -> str | None:
    t = target.lower().rstrip(".") + "."
    for suffix, service in TAKEOVER_SERVICES.items():
        if t.endswith(suffix):
            return service
    return None


def _chain(ans: Answer) -> list[str]:
    chain: list[str] = []
    current = ans.name.lower()
    by_owner = {c.name.lower(): c.value.lower() for c in ans.cnames}
    while current in by_owner and len(chain) < 16:
        current = by_owner[current]
        chain.append(current)
    return chain


async def analyze_hygiene(
    domain: str,
    resolver: Resolver,
    *,
    is_apex: bool | None = None,
    hostnames: list[str] | None = None,
) -> HygieneAnalysis:
    domain = domain.rstrip(".").lower()
    out = HygieneAnalysis(domain=domain, is_apex=is_apex)
    label = f"dnstool-wc-{secrets.token_hex(5)}"
    probe = f"{label}.{domain}."
    names = [f"{domain}."] + [f"{h}.{domain}." for h in (hostnames or COMMON_HOSTNAMES)]
    out.checked = [n.rstrip(".") for n in names]

    wc_a, wc_txt, apex_cname, *answers = await asyncio.gather(
        resolver.query(probe, "A"),
        resolver.query(probe, "TXT"),
        resolver.query(f"{domain}.", "CNAME"),
        *(resolver.query(n, "A", timeout=PROBE_TIMEOUT) for n in names),
    )

    for ans, rtype in ((wc_a, "A"), (wc_txt, "TXT")):
        vals = [r.value for r in ans.records]
        if ans.cnames:
            vals = [f"CNAME {_chain(ans)[0]}"] + vals
        if vals:
            out.wildcard[rtype] = vals
    wildcard_chain = _chain(wc_a)

    if is_apex and apex_cname.records:
        out.apex_cname = apex_cname.records[0].value

    for ans in answers:
        if ans.failed:
            out.failing[ans.name.rstrip(".")] = ans.rcode
            continue
        chain = _chain(ans)
        if not chain:
            continue
        # Names that only resolve through the wildcard are not real records.
        if wildcard_chain and chain == wildcard_chain and ans.name != f"{domain}.":
            continue
        service = next((s for s in (takeover_service(t) for t in chain) if s), None)
        out.cnames.append(
            CnameFinding(name=ans.name.rstrip("."), chain=chain, rcode=ans.rcode, service=service)
        )
    return out
