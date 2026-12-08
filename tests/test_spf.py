"""Tests for SPF evaluation: include walking, RFC 7208 limits and syntax."""

from __future__ import annotations

import asyncio

from dnstool.spf import analyze_spf, is_spf, parse_terms
from tests.conftest import FakeResolver


def _run(fake: FakeResolver, domain: str = "example.com"):  # type: ignore[no-untyped-def]
    return asyncio.run(analyze_spf(domain, fake))


class TestParse:
    def test_is_spf(self) -> None:
        assert is_spf("v=spf1 -all")
        assert is_spf("V=SPF1")
        assert not is_spf("v=spf10 -all")

    def test_terms_and_errors(self) -> None:
        terms, errors = parse_terms("v=spf1 ip4:192.0.2.0/24 a/24 include:x.com ~all bogus:1")
        assert [t.name for t in terms] == ["ip4", "a", "include", "all"]
        assert terms[1].value == "/24"
        assert errors == ["unknown mechanism 'bogus:1'"]

    def test_invalid_ip_literal(self) -> None:
        _, errors = parse_terms("v=spf1 ip4:300.1.1.1 ip6:192.0.2.1 -all")
        assert len(errors) == 2


class TestWalk:
    def test_counts_nested_lookups(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 include:a.test mx -all")
        fake.add_txt("a.test", "v=spf1 include:b.test a ~all")
        fake.add_txt("b.test", "v=spf1 ip4:192.0.2.1 -all")
        result = _run(fake)
        # include:a.test, mx, include:b.test, a
        assert result.total_lookups == 4
        assert result.all_qualifier == "-"
        assert not result.errors

    def test_more_than_ten_lookups_is_permerror(self) -> None:
        fake = FakeResolver()
        includes = " ".join(f"include:i{n}.test" for n in range(11))
        fake.add_txt("example.com", f"v=spf1 {includes} -all")
        for n in range(11):
            fake.add_txt(f"i{n}.test", "v=spf1 ip4:192.0.2.1 -all")
        result = _run(fake)
        assert result.total_lookups == 11
        assert result.permerror
        assert any("11 DNS lookups" in e for e in result.errors)

    def test_void_lookups(self) -> None:
        fake = FakeResolver()
        fake.add_txt(
            "example.com", "v=spf1 include:gone1.test include:gone2.test include:gone3.test -all"
        )
        result = _run(fake)
        assert result.void_lookups == 3
        assert any("void lookups" in e for e in result.errors)

    def test_include_loop_detected(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 include:a.test -all")
        fake.add_txt("a.test", "v=spf1 include:example.com -all")
        result = _run(fake)
        assert any("loop" in e for e in result.errors)

    def test_diamond_includes_are_not_a_loop(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 include:a.test include:b.test -all")
        fake.add_txt("a.test", "v=spf1 include:shared.test -all")
        fake.add_txt("b.test", "v=spf1 include:shared.test -all")
        fake.add_txt("shared.test", "v=spf1 ip4:192.0.2.1 -all")
        result = _run(fake)
        assert not result.errors
        assert result.total_lookups == 4

    def test_multiple_records(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 -all", "v=spf1 ~all")
        result = _run(fake)
        assert result.permerror
        assert len(result.records) == 2

    def test_redirect_supplies_all(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 redirect=_spf.example.com")
        fake.add_txt("_spf.example.com", "v=spf1 ip4:192.0.2.0/24 -all")
        result = _run(fake)
        assert result.all_qualifier == "-"
        assert result.total_lookups == 1

    def test_redirect_ignored_when_all_present(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 ~all redirect=other.test")
        result = _run(fake)
        assert any("ignored" in w for w in result.warnings)

    def test_macros_are_counted_not_followed(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 exists:%{i}._spf.example.com include:%{d}.x -all")
        result = _run(fake)
        assert result.total_lookups == 2
        assert ("%{d}.x.", "TXT") not in fake.queries

    def test_ptr_is_flagged(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 ptr -all")
        assert any("ptr" in w for w in _run(fake).warnings)

    def test_missing_include_target_is_error(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 include:nospf.test -all")
        fake.add_txt("nospf.test", "not spf")
        result = _run(fake)
        assert any("has no SPF record" in e for e in result.errors)

    def test_no_record(self) -> None:
        fake = FakeResolver()
        fake.add_txt("example.com", "google-site-verification=x")
        result = _run(fake)
        assert result.records == []
        assert result.all_qualifier is None
