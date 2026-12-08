"""Tests for data-model behavior: scoring, TXT joining, server diffs, snapshot diffs."""

from __future__ import annotations

from datetime import datetime, timezone

from dnstool.models import (
    CheckCategory,
    CheckResult,
    CheckSeverity,
    ComplianceReport,
    DNSRecord,
    DNSServerStatus,
    DomainDiff,
    DomainResult,
    DomainSnapshot,
    RecordType,
    ServerResponse,
)

A = RecordType.A
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _r(value: str, ttl: int = 300, rtype: RecordType = A, name: str = "example.com.") -> DNSRecord:
    return DNSRecord(type=rtype, name=name, ttl=ttl, value=value)


def _check(sev: CheckSeverity, cat: CheckCategory = CheckCategory.RECORDS) -> CheckResult:
    return CheckResult(name="x", severity=sev, message="", category=cat)


class TestEnums:
    def test_str_and_format_are_bare_values(self) -> None:
        assert str(RecordType.AAAA) == "AAAA"
        assert f"{RecordType.MX}" == "MX"
        assert f"{CheckSeverity.PASS:>6}" == "  pass"

    def test_record_key_excludes_ttl_and_lowercases_name(self) -> None:
        assert _r("1.2.3.4", ttl=1, name="Example.COM.").key == _r("1.2.3.4", ttl=99).key


class TestScore:
    def test_info_is_neutral(self) -> None:
        report = ComplianceReport(
            "d", NOW, [_check(CheckSeverity.PASS), _check(CheckSeverity.INFO)]
        )
        assert report.score == 100.0

    def test_warning_is_half_credit(self) -> None:
        report = ComplianceReport(
            "d", NOW, [_check(CheckSeverity.PASS), _check(CheckSeverity.WARNING)]
        )
        assert report.score == 75.0

    def test_only_info_scores_zero(self) -> None:
        assert ComplianceReport("d", NOW, [_check(CheckSeverity.INFO)]).score == 0.0

    def test_category_scores_skip_info_only_categories(self) -> None:
        report = ComplianceReport(
            "d",
            NOW,
            [
                _check(CheckSeverity.CRITICAL, CheckCategory.EMAIL),
                _check(CheckSeverity.PASS, CheckCategory.EMAIL),
                _check(CheckSeverity.INFO, CheckCategory.HYGIENE),
            ],
        )
        assert report.category_scores() == {CheckCategory.EMAIL: 50.0}

    def test_worst_severity(self) -> None:
        report = ComplianceReport(
            "d", NOW, [_check(CheckSeverity.INFO), _check(CheckSeverity.WARNING)]
        )
        assert report.worst_severity is CheckSeverity.WARNING


class TestTxtText:
    def test_joins_character_strings_without_separator(self) -> None:
        rec = DNSRecord(
            type=RecordType.TXT,
            name="x.",
            ttl=1,
            value='"v=spf1 include:servers." "mcsv.net -all"',
            txt_strings=["v=spf1 include:servers.", "mcsv.net -all"],
        )
        assert rec.text == "v=spf1 include:servers.mcsv.net -all"

    def test_parses_presentation_format_when_strings_missing(self) -> None:
        rec = DNSRecord(type=RecordType.TXT, name="x.", ttl=1, value='"ab\\"c" "def"')
        assert rec.text == 'ab"cdef'

    def test_unquoted_value(self) -> None:
        assert DNSRecord(type=RecordType.TXT, name="x.", ttl=1, value="plain").text == "plain"


class TestDomainResult:
    def _result(self, *sets: list[DNSRecord]) -> DomainResult:
        return DomainResult(
            "example.com",
            NOW,
            [ServerResponse(f"s{i}", DNSServerStatus.OK, list(s)) for i, s in enumerate(sets)],
        )

    def test_identical_servers_have_no_differences(self) -> None:
        rec = [_r("1.2.3.4")]
        assert self._result(rec, rec, rec).server_differences == []

    def test_records_missing_from_some_servers_are_reported(self) -> None:
        a, b = _r("1.1.1.1"), _r("2.2.2.2")
        diffs = self._result([a, b], [a], [a, b]).server_differences
        assert [r.value for r in diffs] == ["2.2.2.2"]

    def test_unique_records_keep_highest_ttl(self) -> None:
        res = self._result([_r("1.2.3.4", ttl=120)], [_r("1.2.3.4", ttl=300)])
        assert [r.ttl for r in res.unique_records[A]] == [300]

    def test_failed_servers_are_ignored(self) -> None:
        res = DomainResult(
            "example.com",
            NOW,
            [
                ServerResponse("ok", DNSServerStatus.OK, [_r("1.2.3.4")]),
                ServerResponse("bad", DNSServerStatus.TIMEOUT, []),
            ],
        )
        assert res.server_differences == []


class TestSnapshotDiff:
    def _snap(self, day: int, ttl: int, source: str) -> DomainSnapshot:
        return DomainSnapshot(
            "example.com",
            datetime(2026, 1, day, tzinfo=timezone.utc),
            {A: [_r("1.2.3.4", ttl=ttl)]},
            source=source,
        )

    def test_recursive_ttl_changes_are_ignored(self) -> None:
        diff = DomainDiff.compare(self._snap(1, 300, "recursive"), self._snap(2, 12, "recursive"))
        assert not diff.has_changes

    def test_authoritative_ttl_changes_are_reported(self) -> None:
        diff = DomainDiff.compare(
            self._snap(1, 300, "authoritative"), self._snap(2, 600, "authoritative")
        )
        assert diff.changed == [
            {"record_key": "A:example.com.:1.2.3.4", "changes": {"ttl": {"old": 300, "new": 600}}}
        ]

    def test_source_roundtrips_and_defaults_for_legacy_files(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        snap = self._snap(1, 300, "authoritative")
        path = tmp_path / "s.json"
        snap.save(str(path))
        assert DomainSnapshot.load(str(path)).source == "authoritative"
        legacy = path.read_text().replace('"source": "authoritative",', "")
        path.write_text(legacy)
        assert DomainSnapshot.load(str(path)).source == "recursive"
