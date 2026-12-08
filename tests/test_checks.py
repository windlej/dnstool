"""Tests for the compliance checks engine."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from dnstool.checks import (
    CHECK_REGISTRY,
    DEFAULT_DKIM_SELECTORS,
    ProbeOptions,
    UnknownCheckError,
    audit,
    run_checks,
    run_compliance,
    with_compliance_probes,
)
from dnstool.config import DEFAULT_CHECKS, Config
from dnstool.dns_engine import DNSClient
from dnstool.models import (
    CheckSeverity,
    DNSRecord,
    DNSServerStatus,
    DomainResult,
    RecordType,
    ServerResponse,
)
from tests.conftest import FakeResolver

TXT = RecordType.TXT


def _rec(
    rtype: RecordType,
    name: str,
    value: str,
    **kwargs: object,
) -> DNSRecord:
    return DNSRecord(type=rtype, name=name, ttl=300, value=value, **kwargs)  # type: ignore[arg-type]


def _split_txt(name: str, value: str) -> DNSRecord:
    """A TXT record split into <=255-byte character-strings, as on the wire."""
    chunks = [value[i : i + 255] for i in range(0, len(value), 255)]
    presentation = " ".join(f'"{c}"' for c in chunks)
    return _rec(TXT, name, presentation, txt_strings=chunks)


def make_result(domain: str, *records: DNSRecord) -> DomainResult:
    return DomainResult(
        domain=domain,
        queried_at=datetime.now(timezone.utc),
        server_responses=[
            ServerResponse(server="1.1.1.1", status=DNSServerStatus.OK, records=list(records))
        ],
    )


class TestDmarc:
    def test_missing_is_critical(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["dmarc"]).checks[0].severity.value == "critical"

    def test_policy_none_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "_dmarc.example.com.", '"v=DMARC1; p=none"'),
        )
        check = run_checks(result, ["dmarc"]).checks[0]
        assert check.severity.value == "warning"
        assert "none" in check.message

    def test_policy_reject_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "_dmarc.example.com.", '"v=DMARC1; p=reject"'),
        )
        check = run_checks(result, ["dmarc"]).checks[0]
        assert check.severity.value == "pass"

    def test_quarantine_with_partial_pct_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "_dmarc.example.com.", '"v=DMARC1; p=quarantine; pct=50"'),
        )
        check = run_checks(result, ["dmarc"]).checks[0]
        assert check.severity.value == "warning"
        assert "50%" in check.message

    def test_missing_policy_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "_dmarc.example.com.", '"v=DMARC1; rua=mailto:dmarc@example.com"'),
        )
        check = run_checks(result, ["dmarc"]).checks[0]
        assert check.severity.value == "warning"


class TestDkim:
    def test_missing_is_warning(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["dkim"]).checks[0].severity.value == "warning"

    def test_valid_key_is_pass(self, dkim_2048: str) -> None:
        result = make_result(
            "example.com",
            _rec(
                TXT,
                "google._domainkey.example.com.",
                f'"v=DKIM1; k=rsa; p={dkim_2048}"',
            ),
        )
        check = run_checks(result, ["dkim"]).checks[0]
        assert check.severity.value == "pass"
        assert "google" in check.message
        assert "2048-bit" in (check.details or "")

    def test_1024_bit_key_is_warning(self, dkim_1024: str) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "s1._domainkey.example.com.", f'"v=DKIM1; p={dkim_1024}"'),
        )
        check = run_checks(result, ["dkim"]).checks[0]
        assert check.severity.value == "warning"
        assert "1024" in (check.details or "")

    def test_truncated_key_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "s1._domainkey.example.com.", '"v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4"'),
        )
        assert run_checks(result, ["dkim"]).checks[0].severity.value == "warning"

    def test_record_without_key_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "google._domainkey.example.com.", '"k=rsa"'),
        )
        assert run_checks(result, ["dkim"]).checks[0].severity.value == "warning"

    def test_foreign_domainkey_not_counted(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "s1.domainkey.u24.w1201.sendgrid.net.", '"v=DKIM1; p=abc"'),
        )
        check = run_checks(result, ["dkim"]).checks[0]
        assert check.severity.value == "warning"
        assert "example.com" in check.message


class TestSpf:
    def test_missing_is_critical(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "example.com.", '"google-site-verification=abc123"'),
        )
        assert run_checks(result, ["spf"]).checks[0].severity.value == "critical"

    def test_hardfail_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "example.com.", '"v=spf1 -all"'),
        )
        assert run_checks(result, ["spf"]).checks[0].severity.value == "pass"

    def test_softfail_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "example.com.", '"v=spf1 include:_spf.example.com ~all"'),
        )
        check = run_checks(result, ["spf"]).checks[0]
        assert check.severity.value == "warning"

    def test_neutral_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "example.com.", '"v=spf1 ?all"'),
        )
        assert run_checks(result, ["spf"]).checks[0].severity.value == "warning"

    def test_plus_all_is_critical(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "example.com.", '"v=spf1 +all"'),
        )
        assert run_checks(result, ["spf"]).checks[0].severity.value == "critical"

    def test_no_all_mechanism_is_critical(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "example.com.", '"v=spf1 ip4:192.0.2.1"'),
        )
        assert run_checks(result, ["spf"]).checks[0].severity.value == "critical"


class TestDnssec:
    def test_dnskey_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.DNSKEY, "example.com.", "257 3 8 AwEAAaetbp6lk..."),
        )
        check = run_checks(result, ["dnssec"]).checks[0]
        assert check.severity.value == "pass"

    def test_ds_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.DS, "example.com.", "12345 8 2 4b984c967e6d..."),
        )
        assert run_checks(result, ["dnssec"]).checks[0].severity.value == "pass"

    def test_missing_is_warning(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["dnssec"]).checks[0].severity.value == "warning"


class TestMxBestPractices:
    def test_missing_is_info(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["mx_best_practices"]).checks[0].severity.value == "info"

    def test_canonical_distinct_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.MX, "example.com.", "10 mail.example.com.", priority=10),
            _rec(RecordType.MX, "example.com.", "20 mail2.example.com.", priority=20),
        )
        assert run_checks(result, ["mx_best_practices"]).checks[0].severity.value == "pass"

    def test_non_canonical_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.MX, "example.com.", "10 mail.example.com", priority=10),
        )
        check = run_checks(result, ["mx_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "not canonical" in check.details or "not canonical" in check.message

    def test_ip_literal_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.MX, "example.com.", "10 192.0.2.1.", priority=10),
        )
        check = run_checks(result, ["mx_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "IP literal" in check.details

    def test_equal_priority_distinct_hosts_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.MX, "example.com.", "10 mail.example.com.", priority=10),
            _rec(RecordType.MX, "example.com.", "10 mail2.example.com.", priority=10),
        )
        check = run_checks(result, ["mx_best_practices"]).checks[0]
        assert check.severity.value == "pass"

    def test_redundant_mx_target_is_warning(self) -> None:
        # Same (priority, host) written with different casing survives the
        # record dedup and must be flagged as redundant.
        result = make_result(
            "example.com",
            _rec(RecordType.MX, "example.com.", "10 mail.example.com.", priority=10),
            _rec(RecordType.MX, "example.com.", "10 MAIL.EXAMPLE.COM.", priority=10),
        )
        check = run_checks(result, ["mx_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "duplicate" in check.details


class TestSoaBestPractices:
    def _soa(self, **kwargs: object) -> DNSRecord:
        fields = {
            "mname": "ns1.example.com.",
            "rname": "hostmaster.example.com.",
            "serial": 2024090101,
            "refresh": 7200,
            "retry": 3600,
            "expire": 1209600,
            "minimum": 3600,
            "value": "ns1.example.com. hostmaster.example.com. "
            "2024090101 7200 3600 1209600 3600",
        }
        fields.update(kwargs)
        return DNSRecord(type=RecordType.SOA, name="example.com.", ttl=300, **fields)  # type: ignore[arg-type]

    def test_missing_is_warning(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["soa_best_practices"]).checks[0].severity.value == "warning"

    def test_good_soa_is_pass(self) -> None:
        result = make_result("example.com", self._soa())
        assert run_checks(result, ["soa_best_practices"]).checks[0].severity.value == "pass"

    def test_bad_timers_is_warning(self) -> None:
        result = make_result(
            "example.com",
            self._soa(refresh=90000, retry=95000, expire=3600, minimum=172800),
        )
        check = run_checks(result, ["soa_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert check.details is not None

    def test_non_canonical_mname_is_warning(self) -> None:
        result = make_result("example.com", self._soa(mname="ns1.local"))
        assert run_checks(result, ["soa_best_practices"]).checks[0].severity.value == "warning"


class TestNsBestPractices:
    def test_missing_is_critical(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["ns_best_practices"]).checks[0].severity.value == "critical"

    def test_canonical_redundant_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.NS, "example.com.", "ns1.example.com."),
            _rec(RecordType.NS, "example.com.", "ns2.example.com."),
        )
        assert run_checks(result, ["ns_best_practices"]).checks[0].severity.value == "pass"

    def test_single_ns_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.NS, "example.com.", "ns1.example.com."),
        )
        check = run_checks(result, ["ns_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "redundancy" in check.details

    def test_non_canonical_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.NS, "example.com.", "ns1.example.com"),
            _rec(RecordType.NS, "example.com.", "ns2.example.com."),
        )
        check = run_checks(result, ["ns_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "not canonical" in check.details

    def test_ip_literal_is_warning(self) -> None:
        result = make_result(
            "example.com",
            _rec(RecordType.NS, "example.com.", "192.0.2.1."),
            _rec(RecordType.NS, "example.com.", "192.0.2.2."),
        )
        check = run_checks(result, ["ns_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "IP literal" in check.details


class TestCaaBestPractices:
    def test_missing_is_info(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["caa_best_practices"]).checks[0].severity.value == "info"

    def test_issue_tag_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(
                RecordType.CAA,
                "example.com.",
                '0 issue "letsencrypt.org"',
                flags=0,
                tag="issue",
            ),
        )
        assert run_checks(result, ["caa_best_practices"]).checks[0].severity.value == "pass"

    def test_no_issue_tag_is_info(self) -> None:
        result = make_result(
            "example.com",
            _rec(
                RecordType.CAA,
                "example.com.",
                '0 iodef "mailto:security@example.com"',
                flags=0,
                tag="iodef",
            ),
        )
        assert run_checks(result, ["caa_best_practices"]).checks[0].severity.value == "info"


class TestTxtBestPractices:
    def test_missing_is_info(self) -> None:
        result = make_result("example.com")
        assert run_checks(result, ["txt_best_practices"]).checks[0].severity.value == "info"

    def test_within_limits_is_pass(self) -> None:
        result = make_result(
            "example.com",
            _rec(TXT, "example.com.", '"v=spf1 -all"'),
        )
        assert run_checks(result, ["txt_best_practices"]).checks[0].severity.value == "pass"

    def test_too_long_is_warning(self) -> None:
        long_value = '"' + "a" * 300 + '"'
        result = make_result("example.com", _rec(TXT, "example.com.", long_value))
        check = run_checks(result, ["txt_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "255" in check.message

    def test_split_into_strings_each_under_limit_is_pass(self) -> None:
        record = _rec(TXT, "example.com.", '"' + "a" * 200 + '" "' + "b" * 200 + '"')
        record.txt_strings = ["a" * 200, "b" * 200]
        result = make_result("example.com", record)
        check = run_checks(result, ["txt_best_practices"]).checks[0]
        assert check.severity.value == "pass"

    def test_one_string_over_limit_is_warning(self) -> None:
        record = _rec(TXT, "example.com.", '"' + "a" * 100 + '" "' + "b" * 300 + '"')
        record.txt_strings = ["a" * 100, "b" * 300]
        result = make_result("example.com", record)
        check = run_checks(result, ["txt_best_practices"]).checks[0]
        assert check.severity.value == "warning"
        assert "255" in check.message


class TestRegistry:
    def test_covers_all_default_checks(self) -> None:
        assert set(CHECK_REGISTRY) == set(DEFAULT_CHECKS)

    def test_unknown_check_raises(self) -> None:
        result = make_result("example.com")
        with pytest.raises(UnknownCheckError, match="unknown check"):
            run_checks(result, ["does_not_exist"])


class TestRunChecks:
    def test_default_checks_in_config_order(self) -> None:
        result = make_result("example.com")
        report = run_checks(result)
        assert [c.name for c in report.checks] == DEFAULT_CHECKS

    def test_report_metadata(self) -> None:
        result = make_result("example.com")
        report = run_checks(result)
        assert report.domain == "example.com"
        assert report.checked_at.tzinfo is not None
        assert report.critical_issues  # everything missing
        # dmarc/spf/ns critical (0), dkim/dnssec/soa warning (0.5); info is neutral.
        assert report.score == 25.0

    def test_score_counts_passes(self, dkim_2048: str) -> None:
        records = [
            _rec(TXT, "_dmarc.example.com.", '"v=DMARC1; p=reject; rua=mailto:d@example.com"'),
            _split_txt("google._domainkey.example.com.", f"v=DKIM1; k=rsa; p={dkim_2048}"),
            _rec(TXT, "example.com.", '"v=spf1 -all"'),
            _rec(RecordType.DNSKEY, "example.com.", "257 3 8 AwEAAaetbp6lk..."),
            _rec(RecordType.MX, "example.com.", "10 mail.example.com.", priority=10),
            self._soa(),
            _rec(RecordType.NS, "example.com.", "ns1.example.com."),
            _rec(RecordType.NS, "example.com.", "ns2.example.com."),
            _rec(RecordType.CAA, "example.com.", '0 issue "letsencrypt.org"', flags=0, tag="issue"),
            _rec(TXT, "example.com.", '"v=spf1 -all"'),
        ]
        result = make_result("example.com", *records)
        report = run_checks(result)
        assert report.score == 100.0

    @staticmethod
    def _soa() -> DNSRecord:
        return _rec(
            RecordType.SOA,
            "example.com.",
            "ns1.example.com. hostmaster.example.com. "
            "2024090101 7200 3600 1209600 3600",
            mname="ns1.example.com.",
            rname="hostmaster.example.com.",
            serial=2024090101,
            refresh=7200,
            retry=3600,
            expire=1209600,
            minimum=3600,
        )


def _client(fake: FakeResolver) -> DNSClient:
    client = DNSClient(Config(use_system_resolver=False), nameservers=["192.0.2.53"])
    client._resolver = fake
    return client


def _no_delegation(monkeypatch: pytest.MonkeyPatch) -> None:
    async def none(*args: object, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("dnstool.checks.discover_delegation", none)


class TestProbes:
    def test_probes_add_dmarc_dkim_and_root_txt(
        self, monkeypatch: pytest.MonkeyPatch, dkim_2048: str
    ) -> None:
        _no_delegation(monkeypatch)
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 -all")
        fake.add_txt("_dmarc.example.com", "v=DMARC1; p=reject")
        fake.add_txt("google._domainkey.example.com", f"v=DKIM1; k=rsa; p={dkim_2048}")
        base = make_result(
            "example.com",
            _rec(RecordType.MX, "example.com.", "10 mail.example.com.", priority=10),
        )

        augmented = with_compliance_probes(base, _client(fake))
        txt_names = {r.name for r in augmented.unique_records.get(TXT, [])}
        assert "_dmarc.example.com." in txt_names
        assert "google._domainkey.example.com." in txt_names
        assert "example.com." in txt_names
        assert augmented.probes.mail is not None
        assert augmented.probes.spf is not None
        assert augmented.probes.spf.records == ["v=spf1 -all"]

    def test_existing_types_are_not_refetched(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _no_delegation(monkeypatch)
        fake = FakeResolver()
        base = make_result("example.com", _rec(RecordType.SOA, "example.com.", "x"))
        with_compliance_probes(base, _client(fake), ["soa_best_practices", "caa_best_practices"])
        assert ("example.com.", "SOA") not in fake.queries
        assert ("example.com.", "CAA") in fake.queries

    def test_audit_fresh_query(self, monkeypatch: pytest.MonkeyPatch, dkim_2048: str) -> None:
        _no_delegation(monkeypatch)
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 -all")
        fake.add_txt("_dmarc.example.com", "v=DMARC1; p=reject")
        fake.add_txt("google._domainkey.example.com", f"v=DKIM1; k=rsa; p={dkim_2048}")

        async def fake_query(
            self: DNSClient, domain: str, record_types: object = None
        ) -> DomainResult:
            return make_result(domain)

        monkeypatch.setattr(DNSClient, "query_domain_async", fake_query)
        report = run_compliance("example.com", client=_client(fake))
        severities = {c.name: c.severity.value for c in report.checks}
        assert severities["dmarc"] == "pass"
        assert severities["dkim"] == "pass"
        assert severities["spf"] == "pass"

    def test_nxdomain_short_circuits(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from dnstool.authority import DelegationReport

        async def nx(domain: str, *args: object, **kwargs: object) -> DelegationReport:
            return DelegationReport(domain=domain + ".", nxdomain=True)

        monkeypatch.setattr("dnstool.checks.discover_delegation", nx)
        result = audit(make_result("nope.example"), _client(FakeResolver()))
        assert [c.name for c in result.report.checks] == ["domain_exists"]
        assert result.report.checks[0].severity is CheckSeverity.CRITICAL

    def test_probe_failure_is_recorded_not_raised(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _no_delegation(monkeypatch)

        async def boom(*args: object, **kwargs: object) -> None:
            raise RuntimeError("spf exploded")

        monkeypatch.setattr("dnstool.checks.analyze_spf", boom)
        fake = FakeResolver()
        fake.add_txt("example.com", "v=spf1 -all")
        augmented = with_compliance_probes(make_result("example.com"), _client(fake), ["spf"])
        assert any("spf exploded" in e for e in augmented.probes.errors)
        # Falls back to record-only analysis of the fetched TXT record.
        assert run_checks(augmented, ["spf"]).checks[0].severity.value == "pass"

    def test_dkim_selectors_include_major_providers(self) -> None:
        for selector in ("google", "selector1", "selector2", "k1", "s1", "default", "fm1"):
            assert selector in DEFAULT_DKIM_SELECTORS

    def test_probe_options_merge_config_selectors(self) -> None:
        cfg = Config(dkim_selectors=["corp2024"])
        opts = ProbeOptions.from_config(cfg, "example.com")
        assert "corp2024" in opts.dkim_selectors
        assert "google" in opts.dkim_selectors

    def test_probe_cname_dmarc_attributed_to_query_name(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _no_delegation(monkeypatch)
        fake = FakeResolver()
        fake.alias("_dmarc.example.com", "dmarc.alias.example.net")
        fake.add_txt("dmarc.alias.example.net", "v=DMARC1; p=reject")
        base = make_result("example.com", _rec(TXT, "example.com.", '"v=spf1 -all"'))

        augmented = with_compliance_probes(base, _client(fake))
        dmarc_records = [
            r for r in augmented.unique_records.get(TXT, []) if r.name == "_dmarc.example.com."
        ]
        assert len(dmarc_records) == 1
        report = run_checks(augmented, ["dmarc"])
        assert report.checks[0].severity.value == "pass"

    def test_probe_cname_dkim_attributed_to_query_name(
        self, monkeypatch: pytest.MonkeyPatch, dkim_2048: str
    ) -> None:
        _no_delegation(monkeypatch)
        fake = FakeResolver()
        target = "selector1-example-com._domainkey.example.onmicrosoft.com"
        fake.alias("selector1._domainkey.example.com", target)
        fake.add_txt(target, f"v=DKIM1; k=rsa; p={dkim_2048}")
        fake.add_txt("_dmarc.example.com", "v=DMARC1; p=reject")

        augmented = with_compliance_probes(make_result("example.com"), _client(fake))
        report = run_checks(augmented, ["dkim"])
        assert report.checks[0].severity.value == "pass"
        assert "selector1" in report.checks[0].message
        assert augmented.probes.mail is not None
        assert augmented.probes.mail.dkim[0].alias_of == target + "."

    def test_probe_foreign_txt_without_cname_link_is_dropped(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _no_delegation(monkeypatch)
        fake = FakeResolver()
        # A bare foreign TXT in the answer, with no CNAME tying it to the query name.
        fake.add(
            "s1._domainkey.example.com",
            "TXT",
            [_rec(TXT, "s1.domainkey.u24.w1201.sendgrid.net.", '"v=DKIM1; p=abc"')],
        )
        augmented = with_compliance_probes(make_result("example.com"), _client(fake))
        assert all(
            r.name != "s1._domainkey.example.com." for r in augmented.unique_records.get(TXT, [])
        )
