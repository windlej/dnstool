"""Tests for dangling-CNAME, wildcard and apex-CNAME detection."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from dnstool.checks import run_checks
from dnstool.hygiene import analyze_hygiene, takeover_service
from dnstool.models import DomainResult, ProbeData, RecordType
from tests.conftest import FakeResolver, rec


def _checks(h) -> dict[str, str]:  # type: ignore[no-untyped-def]
    result = DomainResult("example.com", datetime.now(timezone.utc), probes=ProbeData(hygiene=h))
    report = run_checks(result, ["dangling_cnames", "wildcard"])
    return {c.name: c.severity.value for c in report.checks}


def test_takeover_service_matching() -> None:
    assert takeover_service("old-bucket.s3.amazonaws.com.") == "AWS S3"
    assert takeover_service("myapp.herokuapp.com") == "Heroku"
    assert takeover_service("example.net.") is None


def test_dangling_cname_on_takeover_platform_is_critical() -> None:
    fake = FakeResolver()
    fake.add("example.com", "A", [rec(RecordType.A, "example.com.", "192.0.2.1")])
    fake.alias("blog.example.com", "gone.herokuapp.com")
    fake.alias("www.example.com", "example.com")
    h = asyncio.run(analyze_hygiene("example.com", fake, hostnames=["www", "blog"]))
    assert [c.name for c in h.dangling] == ["blog.example.com"]
    assert h.dangling[0].service == "Heroku"
    assert _checks(h)["dangling_cnames"] == "critical"


def test_dangling_cname_elsewhere_is_warning() -> None:
    fake = FakeResolver()
    fake.alias("old.example.com", "decommissioned.example.net")
    h = asyncio.run(analyze_hygiene("example.com", fake, hostnames=["old"]))
    assert _checks(h)["dangling_cnames"] == "warning"


def test_clean_zone_passes() -> None:
    fake = FakeResolver()
    fake.add("www.example.com", "A", [rec(RecordType.A, "www.example.com.", "192.0.2.1")])
    h = asyncio.run(analyze_hygiene("example.com", fake, hostnames=["www"]))
    assert _checks(h) == {"dangling_cnames": "pass", "wildcard": "info"}


def test_wildcard_detected_and_wildcard_aliases_not_reported() -> None:
    class WildcardResolver(FakeResolver):
        async def query(self, name, rdtype, *, dnssec=False, timeout=None):  # type: ignore[no-untyped-def]
            if name.lower().rstrip(".").endswith(".example.com"):
                self.alias(name, "lb.example.net")
            return await super().query(name, rdtype, dnssec=dnssec, timeout=timeout)

    fake = WildcardResolver()
    fake.add("lb.example.net", "A", [rec(RecordType.A, "lb.example.net.", "192.0.2.9")])
    h = asyncio.run(analyze_hygiene("example.com", fake, hostnames=["www", "shop"]))
    assert "A" in h.wildcard
    assert h.cnames == []  # every name only resolves through the wildcard


def test_apex_cname_flagged_only_for_zone_apex() -> None:
    fake = FakeResolver()
    fake.alias("example.com", "target.example.net")
    fake.add("target.example.net", "A", [rec(RecordType.A, "target.example.net.", "192.0.2.1")])
    h = asyncio.run(analyze_hygiene("example.com", fake, is_apex=True, hostnames=[]))
    assert h.apex_cname == "target.example.net."
    assert _checks(h)["apex_cname"] == "critical"
    h2 = asyncio.run(analyze_hygiene("example.com", fake, is_apex=False, hostnames=[]))
    assert h2.apex_cname is None


def test_servfail_names_reported() -> None:
    fake = FakeResolver()
    fake.set_rcode("wiki.example.com", "A", "SERVFAIL")
    h = asyncio.run(analyze_hygiene("example.com", fake, hostnames=["wiki"]))
    assert h.failing == {"wiki.example.com": "SERVFAIL"}
    assert _checks(h)["unresolvable_hosts"] == "warning"
