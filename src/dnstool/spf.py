"""SPF evaluation (RFC 7208) beyond "is there a record".

Walks the full ``include:``/``redirect=`` tree concurrently and enforces the
limits that break real-world SPF:

* at most 10 DNS-querying terms (``include``, ``a``, ``mx``, ``ptr``,
  ``exists``, ``redirect``) across the whole evaluation (§4.6.4);
* at most 2 void lookups (NXDOMAIN/NODATA) (§4.6.4);
* exactly one ``v=spf1`` record per name (§4.5), no syntax errors, no loops.

Macros (``%{i}`` etc.) depend on the connecting client, so their targets are
counted but not followed.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from dnstool.dns_engine import Resolver

LOOKUP_LIMIT = 10
VOID_LIMIT = 2
MX_ADDRESS_LIMIT = 10

_MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
_LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}
_TERM_RE = re.compile(r"^([+\-~?]?)([a-z0-9]+)(?:([:/=])(.*))?$", re.IGNORECASE)


@dataclass
class SpfTerm:
    qualifier: str
    name: str
    value: str | None
    raw: str


@dataclass
class SpfNode:
    """One evaluated SPF record (the domain's own, or an include/redirect)."""

    domain: str
    via: str  # "root", "include", "redirect"
    record: str | None = None
    lookups: int = 0  # DNS-querying terms in *this* record
    terms: list[SpfTerm] = field(default_factory=list)
    children: list[SpfNode] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "via": self.via,
            "record": self.record,
            "lookups": self.lookups,
            "error": self.error,
            "children": [c.to_dict() for c in self.children],
        }


@dataclass
class SpfAnalysis:
    domain: str
    records: list[str] = field(default_factory=list)
    root: SpfNode | None = None
    total_lookups: int = 0
    void_lookups: int = 0
    all_qualifier: str | None = None
    errors: list[str] = field(default_factory=list)  # permerror-level
    warnings: list[str] = field(default_factory=list)

    @property
    def record(self) -> str | None:
        return self.records[0] if len(self.records) == 1 else None

    @property
    def permerror(self) -> bool:
        return bool(self.errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "records": self.records,
            "total_lookups": self.total_lookups,
            "void_lookups": self.void_lookups,
            "all_qualifier": self.all_qualifier,
            "errors": self.errors,
            "warnings": self.warnings,
            "tree": self.root.to_dict() if self.root else None,
        }


def is_spf(text: str) -> bool:
    t = text.strip().lower()
    return t == "v=spf1" or t.startswith("v=spf1 ")


def parse_terms(record: str) -> tuple[list[SpfTerm], list[str]]:
    """Split an SPF record into mechanisms/modifiers; returns (terms, syntax errors)."""
    terms: list[SpfTerm] = []
    errors: list[str] = []
    for raw in record.split()[1:]:
        m = _TERM_RE.match(raw)
        if not m:
            errors.append(f"unparseable term {raw!r}")
            continue
        qual, name, sep, value = m.groups()
        name = name.lower()
        if sep == "=":
            terms.append(SpfTerm("", name, value, raw))  # modifier
            continue
        if name not in _MECHANISMS:
            errors.append(f"unknown mechanism {raw!r}")
            continue
        if name in ("include", "exists") and not value:
            errors.append(f"{name} requires a domain: {raw!r}")
            continue
        if name == "all" and value:
            errors.append(f"'all' takes no argument: {raw!r}")
            continue
        if sep == ":":
            arg: str | None = value
        elif sep == "/":
            arg = f"/{value}"
        else:
            arg = None
        if name in ("ip4", "ip6"):
            try:
                net = ipaddress.ip_network(arg or "", strict=False)
            except ValueError:
                errors.append(f"invalid address in {raw!r}")
                continue
            if (name == "ip4") != (net.version == 4):
                errors.append(f"wrong address family in {raw!r}")
                continue
        terms.append(SpfTerm(qual or "+", name, arg, raw))
    return terms, errors


def _target(term: SpfTerm, current: str) -> str:
    """Domain a term queries (``a``/``mx`` default to the current domain)."""
    if term.value and not term.value.startswith("/"):
        return term.value.split("/", 1)[0]
    return current


def _has_macro(value: str) -> bool:
    return "%{" in value or "%%" in value or "%_" in value or "%-" in value


class _Walker:
    def __init__(self, resolver: Resolver, analysis: SpfAnalysis) -> None:
        self.resolver = resolver
        self.analysis = analysis

    async def fetch(self, domain: str) -> tuple[list[str], bool]:
        """SPF records at ``domain`` and whether the lookup was void."""
        ans = await self.resolver.query(domain, "TXT")
        if ans.failed:
            raise _TempError(f"TXT lookup for {domain} failed ({ans.rcode})")
        texts = [r.text for r in ans.records]
        return [t for t in texts if is_spf(t)], ans.void

    async def walk(self, node: SpfNode, path: frozenset[str] = frozenset()) -> None:
        a = self.analysis
        key = node.domain.lower().rstrip(".")
        if key in path:
            node.error = "include loop"
            a.errors.append(f"include loop via {node.domain}")
            return
        path = path | {key}
        if len(path) > 12:
            node.error = "nesting too deep"
            a.errors.append("include nesting too deep")
            return

        try:
            records, void = await self.fetch(node.domain)
        except _TempError as exc:
            node.error = str(exc)
            a.warnings.append(str(exc))
            return
        if node.via != "root" and void:
            a.void_lookups += 1
        if not records:
            node.error = "no SPF record"
            if node.via != "root":
                a.errors.append(f"{node.via} target {node.domain} has no SPF record")
            return
        if len(records) > 1:
            node.error = "multiple SPF records"
            a.errors.append(f"{node.domain} publishes {len(records)} SPF records")
            if node.via == "root":
                a.records = records
            return
        if node.via == "root":
            a.records = records

        record = records[0]
        node.record = record
        terms, syntax = parse_terms(record)
        node.terms = terms
        for err in syntax:
            a.errors.append(f"{node.domain}: {err}")

        redirect: SpfTerm | None = None
        has_all = False
        children: list[tuple[SpfNode, SpfTerm]] = []
        mx_terms: list[SpfTerm] = []
        mechanism_lookups = 0
        for term in terms:
            if term.name == "redirect":
                redirect = term
            elif term.name == "all":
                has_all = True
            elif term.name in _LOOKUP_MECHANISMS:
                mechanism_lookups += 1
                if term.name == "ptr":
                    a.warnings.append(f"{node.domain} uses the deprecated 'ptr' mechanism")
                if term.name == "include" and term.value:
                    if _has_macro(term.value):
                        continue
                    children.append((SpfNode(term.value, "include"), term))
                elif term.name == "mx" and not _has_macro(_target(term, node.domain)):
                    mx_terms.append(term)
        node.lookups = mechanism_lookups
        a.total_lookups += mechanism_lookups

        if redirect is not None and redirect.value:
            node.lookups += 1
            a.total_lookups += 1
            if has_all:
                a.warnings.append(
                    f"{node.domain}: 'redirect=' is ignored because the record has an 'all'"
                )
            elif not _has_macro(redirect.value):
                children.append((SpfNode(redirect.value, "redirect"), redirect))

        await asyncio.gather(
            *(self._check_mx(node.domain, t) for t in mx_terms),
            *(self.walk(child, path) for child, _ in children),
        )
        node.children = [c for c, _ in children]

    async def _check_mx(self, domain: str, term: SpfTerm) -> None:
        target = _target(term, domain)
        mx = await self.resolver.query(target, "MX")
        if mx.void:
            self.analysis.void_lookups += 1
            return
        if len(mx.records) > MX_ADDRESS_LIMIT:
            self.analysis.errors.append(
                f"'mx' for {target} returns {len(mx.records)} hosts (limit {MX_ADDRESS_LIMIT})"
            )


class _TempError(Exception):
    pass


def _effective_all(node: SpfNode | None) -> str | None:
    """The ``all`` qualifier that actually applies, following ``redirect=``."""
    while node is not None:
        for term in node.terms:
            if term.name == "all":
                return term.qualifier
        redirect = next((c for c in node.children if c.via == "redirect"), None)
        node = redirect
    return None


async def analyze_spf(domain: str, resolver: Resolver) -> SpfAnalysis:
    """Evaluate the SPF policy published for ``domain``."""
    analysis = SpfAnalysis(domain=domain.rstrip(".").lower())
    root = SpfNode(analysis.domain, "root")
    analysis.root = root
    await _Walker(resolver, analysis).walk(root)
    analysis.all_qualifier = _effective_all(root)

    if analysis.total_lookups > LOOKUP_LIMIT:
        analysis.errors.append(
            f"{analysis.total_lookups} DNS lookups needed; RFC 7208 allows {LOOKUP_LIMIT} "
            "(receivers return permerror and SPF fails)"
        )
    if analysis.void_lookups > VOID_LIMIT:
        analysis.errors.append(
            f"{analysis.void_lookups} void lookups; RFC 7208 allows {VOID_LIMIT}"
        )
    return analysis
