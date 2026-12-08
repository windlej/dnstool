"""Data models for dnstool."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from dnstool.authority import DelegationReport
    from dnstool.dnssec import DnssecAnalysis
    from dnstool.hygiene import HygieneAnalysis
    from dnstool.mail import MailAnalysis
    from dnstool.spf import SpfAnalysis


class _StrEnum(str, Enum):
    """``str`` enum whose ``str()``/format is the bare value on every Python."""

    def __str__(self) -> str:
        return str(self.value)

    def __format__(self, spec: str) -> str:
        return format(str(self.value), spec)


class RecordType(_StrEnum):
    """DNS record types we support."""

    A = "A"
    AAAA = "AAAA"
    CNAME = "CNAME"
    MX = "MX"
    NS = "NS"
    TXT = "TXT"
    SOA = "SOA"
    SRV = "SRV"
    CAA = "CAA"
    PTR = "PTR"
    DNSKEY = "DNSKEY"
    DS = "DS"
    RRSIG = "RRSIG"
    TLSA = "TLSA"
    HTTPS = "HTTPS"
    SVCB = "SVCB"
    NAPTR = "NAPTR"
    SSHFP = "SSHFP"
    DNAME = "DNAME"
    CDS = "CDS"
    CDNSKEY = "CDNSKEY"
    NSEC3PARAM = "NSEC3PARAM"


class CheckSeverity(_StrEnum):
    """Severity levels for compliance checks."""

    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"
    PASS = "pass"

    @property
    def rank(self) -> int:
        """Ordering from worst (0) to best, for sorting and "worst of" logic."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    CheckSeverity.CRITICAL: 0,
    CheckSeverity.WARNING: 1,
    CheckSeverity.INFO: 2,
    CheckSeverity.PASS: 3,
}


class CheckCategory(_StrEnum):
    """Grouping for checks in reports and the TUI."""

    EMAIL = "email"
    DNSSEC = "dnssec"
    DELEGATION = "delegation"
    RECORDS = "records"
    HYGIENE = "hygiene"


class DNSServerStatus(_StrEnum):
    """Status of a DNS server query."""

    OK = "ok"
    TIMEOUT = "timeout"
    ERROR = "error"
    REFUSED = "refused"


@dataclass
class DNSRecord:
    """A single DNS record."""

    type: RecordType
    name: str
    ttl: int
    value: str
    # TXT-specific: each individual character-string (RFC 1035 255-byte limit)
    txt_strings: list[str] | None = None
    # MX-specific
    priority: int | None = None
    # SRV-specific
    weight: int | None = None
    port: int | None = None
    target: str | None = None
    # SOA-specific
    mname: str | None = None
    rname: str | None = None
    serial: int | None = None
    refresh: int | None = None
    retry: int | None = None
    expire: int | None = None
    minimum: int | None = None
    # CAA-specific
    flags: int | None = None
    tag: str | None = None

    @property
    def text(self) -> str:
        """TXT payload with character-strings concatenated (RFC 7208 §3.3).

        Long TXT values are split into several <=255-byte strings on the wire;
        consumers such as SPF/DKIM/DMARC must join them with no separator.
        """
        if self.txt_strings is not None:
            return "".join(self.txt_strings)
        return _join_txt_presentation(self.value)

    @property
    def key(self) -> str:
        """Identity of a record across servers and snapshots (TTL excluded)."""
        return f"{self.type}:{self.name.lower()}:{self.value}"

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary, excluding None values."""
        d = asdict(self)
        d["type"] = self.type.value
        return {k: v for k, v in d.items() if v is not None}


def _join_txt_presentation(value: str) -> str:
    """Join a TXT presentation value like ``"abc" "def"`` into ``abcdef``."""
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    escaped = False
    saw_quote = False
    for ch in value:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            saw_quote = True
            if in_quotes:
                parts.append("".join(buf))
                buf = []
            in_quotes = not in_quotes
        elif in_quotes:
            buf.append(ch)
    if not saw_quote:
        return value.strip()
    if buf:
        parts.append("".join(buf))
    return "".join(parts)


@dataclass
class ServerResponse:
    """Response from a single DNS server."""

    server: str
    status: DNSServerStatus
    records: list[DNSRecord] = field(default_factory=list)
    response_time_ms: float = 0.0
    error: str | None = None
    #: Whether the server set the AA (authoritative answer) flag on its replies.
    authoritative: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["records"] = [r.to_dict() for r in self.records]
        return {k: v for k, v in d.items() if v is not None}


@dataclass
class ProbeData:
    """Extra analyses gathered before checks run (never serialized with records).

    Each field is filled only when a selected check needs it, so checks must
    tolerate ``None`` and fall back to record-only analysis.
    """

    delegation: DelegationReport | None = None
    dnssec: DnssecAnalysis | None = None
    spf: SpfAnalysis | None = None
    mail: MailAnalysis | None = None
    hygiene: HygieneAnalysis | None = None
    #: The domain does not exist (NXDOMAIN observed while tracing from the root).
    nxdomain: bool = False
    errors: list[str] = field(default_factory=list)


@dataclass
class DomainResult:
    """Combined results for a domain across all servers."""

    domain: str
    queried_at: datetime
    server_responses: list[ServerResponse] = field(default_factory=list)
    #: ``"recursive"`` (public/system resolvers) or ``"authoritative"``.
    source: str = "recursive"
    probes: ProbeData = field(default_factory=ProbeData, repr=False, compare=False)

    @property
    def unique_records(self) -> dict[RecordType, list[DNSRecord]]:
        """Deduplicated records by type across all servers.

        When servers report the same record with different TTLs (recursive
        caches count down), the highest TTL is kept as the best estimate of the
        configured value.
        """
        seen: dict[str, DNSRecord] = {}
        result: dict[RecordType, list[DNSRecord]] = {}

        for resp in self.server_responses:
            if resp.status != DNSServerStatus.OK:
                continue
            for record in resp.records:
                existing = seen.get(record.key)
                if existing is None:
                    seen[record.key] = record
                    result.setdefault(record.type, []).append(record)
                elif record.ttl > existing.ttl:
                    bucket = result[record.type]
                    bucket[bucket.index(existing)] = record
                    seen[record.key] = record

        return result

    @property
    def server_differences(self) -> list[DNSRecord]:
        """Records returned by some, but not all, successfully answering servers."""
        ok = [r for r in self.server_responses if r.status == DNSServerStatus.OK]
        if len(ok) < 2:
            return []

        record_sets = [{rec.key for rec in resp.records} for resp in ok]
        everywhere = set.intersection(*record_sets)
        differing: dict[str, DNSRecord] = {}
        for resp in ok:
            for rec in resp.records:
                if rec.key not in everywhere:
                    differing.setdefault(rec.key, rec)
        return list(differing.values())

    @property
    def average_response_time(self) -> float:
        """Average response time across all successful servers."""
        times = [
            r.response_time_ms
            for r in self.server_responses
            if r.status == DNSServerStatus.OK and r.response_time_ms > 0
        ]
        return sum(times) / len(times) if times else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "queried_at": self.queried_at.isoformat(),
            "source": self.source,
            "server_responses": [r.to_dict() for r in self.server_responses],
        }


@dataclass
class CheckResult:
    """Result of a single compliance/best-practice check."""

    name: str
    severity: CheckSeverity
    message: str
    details: str | None = None
    record_type: RecordType | None = None
    category: CheckCategory = CheckCategory.RECORDS
    #: Short, actionable fix suggestion shown alongside failing checks.
    remediation: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["category"] = self.category.value
        if self.record_type:
            d["record_type"] = self.record_type.value
        return {k: v for k, v in d.items() if v is not None}


@dataclass
class ComplianceReport:
    """Full compliance report for a domain."""

    domain: str
    checked_at: datetime
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def score(self) -> float:
        """Compliance score 0-100.

        Passes earn full credit, warnings half credit, criticals none.
        Informational results are neutral and excluded from the denominator.
        """
        return _score(self.checks)

    def category_scores(self) -> dict[CheckCategory, float]:
        """Score per category, for categories that have scored checks."""
        out: dict[CheckCategory, float] = {}
        for cat in CheckCategory:
            checks = [c for c in self.checks if c.category == cat]
            if any(c.severity != CheckSeverity.INFO for c in checks):
                out[cat] = _score(checks)
        return out

    @property
    def worst_severity(self) -> CheckSeverity | None:
        scored = [c.severity for c in self.checks]
        return min(scored, key=lambda s: s.rank) if scored else None

    @property
    def critical_issues(self) -> list[CheckResult]:
        return [c for c in self.checks if c.severity == CheckSeverity.CRITICAL]

    @property
    def warnings(self) -> list[CheckResult]:
        return [c for c in self.checks if c.severity == CheckSeverity.WARNING]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "checked_at": self.checked_at.isoformat(),
            "score": round(self.score, 1),
            "category_scores": {
                cat.value: round(val, 1) for cat, val in self.category_scores().items()
            },
            "checks": [c.to_dict() for c in self.checks],
        }


def _score(checks: list[CheckResult]) -> float:
    credit = {CheckSeverity.PASS: 1.0, CheckSeverity.WARNING: 0.5, CheckSeverity.CRITICAL: 0.0}
    scored = [credit[c.severity] for c in checks if c.severity in credit]
    if not scored:
        return 0.0
    return sum(scored) / len(scored) * 100


@dataclass
class DomainSnapshot:
    """Point-in-time backup of all records for a domain."""

    domain: str
    captured_at: datetime
    records: dict[RecordType, list[DNSRecord]] = field(default_factory=dict)
    raw_json: str | None = None
    #: Where records came from. Only authoritative snapshots carry the zone's
    #: configured TTLs; recursive caches report a remaining TTL that counts down.
    source: str = "recursive"

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "captured_at": self.captured_at.isoformat(),
            "source": self.source,
            "records": {
                rt.value: [r.to_dict() for r in recs]
                for rt, recs in self.records.items()
            },
        }

    def save(self, path: str) -> None:
        """Save snapshot to JSON file."""
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)

    @classmethod
    def load(cls, path: str) -> DomainSnapshot:
        """Load snapshot from JSON file."""
        with open(path) as f:
            data = json.load(f)

        records: dict[RecordType, list[DNSRecord]] = {}
        for rt_str, recs in data.get("records", {}).items():
            rt = RecordType(rt_str)
            records[rt] = [
                DNSRecord(type=RecordType(r["type"]), **{k: v for k, v in r.items() if k != "type"})
                for r in recs
            ]

        return cls(
            domain=data["domain"],
            captured_at=datetime.fromisoformat(data["captured_at"]),
            records=records,
            source=data.get("source", "recursive"),
        )


@dataclass
class DomainDiff:
    """Difference between two snapshots."""

    domain: str
    old_snapshot: DomainSnapshot
    new_snapshot: DomainSnapshot
    added: list[DNSRecord] = field(default_factory=list)
    removed: list[DNSRecord] = field(default_factory=list)
    changed: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def compare(cls, old: DomainSnapshot, new: DomainSnapshot) -> DomainDiff:
        """Compare two snapshots and compute diff.

        TTLs are compared only when both snapshots were taken from
        authoritative servers; recursive caches report a counting-down TTL,
        which would otherwise flag every record as changed on every run.
        """
        compare_ttl = old.source == "authoritative" and new.source == "authoritative"
        ignored = set() if compare_ttl else {"ttl"}

        old_records: dict[str, DNSRecord] = {}
        for recs in old.records.values():
            for r in recs:
                old_records[r.key] = r

        new_records: dict[str, DNSRecord] = {}
        for recs in new.records.values():
            for r in recs:
                new_records[r.key] = r

        old_keys = set(old_records.keys())
        new_keys = set(new_records.keys())

        added = [new_records[k] for k in new_keys - old_keys]
        removed = [old_records[k] for k in old_keys - new_keys]

        changed = []
        for key in old_keys & new_keys:
            old_r = old_records[key]
            new_r = new_records[key]
            diffs = {}
            old_d = old_r.to_dict()
            new_d = new_r.to_dict()
            for field_name in sorted((set(old_d) | set(new_d)) - ignored):
                if old_d.get(field_name) != new_d.get(field_name):
                    diffs[field_name] = {"old": old_d.get(field_name), "new": new_d.get(field_name)}
            if diffs:
                changed.append({"record_key": key, "changes": diffs})

        return cls(
            domain=old.domain,
            old_snapshot=old,
            new_snapshot=new,
            added=added,
            removed=removed,
            changed=changed,
        )

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "old_snapshot": self.old_snapshot.to_dict(),
            "new_snapshot": self.new_snapshot.to_dict(),
            "added": [r.to_dict() for r in self.added],
            "removed": [r.to_dict() for r in self.removed],
            "changed": self.changed,
            "has_changes": self.has_changes,
        }
