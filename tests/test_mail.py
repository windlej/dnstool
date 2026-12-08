"""Tests for mail analysis and the email checks built on it."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone

import pytest

from dnstool import mail
from dnstool.checks import run_checks
from dnstool.mail import MailAnalysis, MtaSts, analyze_mail, dkim_key_details, parse_mta_sts_policy
from dnstool.models import DNSServerStatus, DomainResult, ProbeData, RecordType, ServerResponse
from tests.conftest import FakeResolver, rec


def _result(probes: ProbeData, *records) -> DomainResult:  # type: ignore[no-untyped-def]
    return DomainResult(
        "example.com",
        datetime.now(timezone.utc),
        [ServerResponse("s", DNSServerStatus.OK, list(records))],
        probes=probes,
    )


class TestDkimKeys:
    def test_rsa_sizes(self, dkim_2048: str, dkim_1024: str) -> None:
        assert dkim_key_details(f"v=DKIM1; k=rsa; p={dkim_2048}")[1] == 2048
        assert dkim_key_details(f"v=DKIM1; p={dkim_1024}")[1] == 1024

    def test_revoked_and_testing(self, dkim_2048: str) -> None:
        _, _, revoked, _, _ = dkim_key_details("v=DKIM1; p=")
        assert revoked
        _, _, _, testing, _ = dkim_key_details(f"v=DKIM1; t=y:s; p={dkim_2048}")
        assert testing

    def test_ed25519(self) -> None:
        key = base64.b64encode(b"\x01" * 32).decode()
        assert dkim_key_details(f"v=DKIM1; k=ed25519; p={key}")[:2] == ("ed25519", 256)

    def test_missing_p_tag(self) -> None:
        assert dkim_key_details("v=DKIM1; k=rsa")[4] == "no p= public key tag"


class TestMtaStsPolicy:
    def test_valid_policy(self) -> None:
        sts = MtaSts()
        parse_mta_sts_policy(
            "version: STSv1\nmode: enforce\nmx: *.mail.example.com\nmax_age: 604800\n", sts
        )
        assert (sts.mode, sts.max_age, sts.mx_patterns, sts.policy_errors) == (
            "enforce",
            604800,
            ["*.mail.example.com"],
            [],
        )

    def test_bad_policy(self) -> None:
        sts = MtaSts()
        parse_mta_sts_policy("mode: strict\n", sts)
        assert len(sts.policy_errors) == 3

    @pytest.mark.parametrize(
        ("pattern", "host", "ok"),
        [
            ("*.example.com", "mx1.example.com.", True),
            ("*.example.com", "a.b.example.com", False),
            ("mx.example.com", "MX.example.com.", True),
            ("mx.example.com", "mx2.example.com", False),
        ],
    )
    def test_mx_pattern(self, pattern: str, host: str, ok: bool) -> None:
        assert mail._mx_pattern_matches(pattern, host) is ok


def _mail_fake(dkim_2048: str) -> FakeResolver:
    fake = FakeResolver()
    fake.add_txt("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:d@reports.example.net")
    fake.add_txt("google._domainkey.example.com", f"v=DKIM1; k=rsa; p={dkim_2048}")
    fake.add(
        "example.com", "MX", [rec(RecordType.MX, "example.com.", "10 mx.example.com.", priority=10)]
    )
    fake.add("mx.example.com", "A", [rec(RecordType.A, "mx.example.com.", "192.0.2.10")])
    fake.add(
        "10.2.0.192.in-addr.arpa",
        "PTR",
        [rec(RecordType.PTR, "10.2.0.192.in-addr.arpa.", "mx.example.com.")],
    )
    fake.add_txt("_mta-sts.example.com", "v=STSv1; id=1")
    fake.add("mta-sts.example.com", "A", [rec(RecordType.A, "mta-sts.example.com.", "192.0.2.20")])
    fake.add_txt("_smtp._tls.example.com", "v=TLSRPTv1; rua=mailto:tls@example.com")
    return fake


class TestAnalyzeMail:
    def test_full_collection(self, monkeypatch: pytest.MonkeyPatch, dkim_2048: str) -> None:
        monkeypatch.setattr(
            mail,
            "_fetch_policy",
            lambda url, t: (
                200,
                "text/plain",
                "version: STSv1\nmode: enforce\nmx: mx.example.com\nmax_age: 86400\n",
            ),
        )
        out = asyncio.run(analyze_mail("example.com", _mail_fake(dkim_2048)))
        assert out.dmarc_records == ["v=DMARC1; p=reject; rua=mailto:d@reports.example.net"]
        assert [k.selector for k in out.dkim] == ["google"]
        assert out.dkim[0].key_bits == 2048
        assert out.mx[0].addresses == ["192.0.2.10"]
        assert out.mx[0].fcrdns == {"192.0.2.10": True}
        assert out.mta_sts is not None and out.mta_sts.mode == "enforce"
        assert out.mta_sts.uncovered_mx == []
        assert out.dmarc_report_auth == {"reports.example.net": False}
        assert out.tls_rpt

    def test_null_mx(self) -> None:
        fake = FakeResolver()
        fake.add("example.com", "MX", [rec(RecordType.MX, "example.com.", "0 .", priority=0)])
        out = asyncio.run(analyze_mail("example.com", fake))
        assert out.null_mx and out.mx == []

    def test_org_domain_dmarc_inherited(self) -> None:
        fake = FakeResolver()
        fake.add_txt("_dmarc.example.com", "v=DMARC1; p=reject; sp=quarantine")
        out = asyncio.run(analyze_mail("shop.example.com", fake, org_domain="example.com"))
        assert out.dmarc_records == []
        assert out.dmarc_org_records == ["v=DMARC1; p=reject; sp=quarantine"]

    def test_mta_sts_host_missing(self) -> None:
        fake = FakeResolver()
        fake.add(
            "example.com",
            "MX",
            [rec(RecordType.MX, "example.com.", "10 mx.example.com.", priority=10)],
        )
        fake.add_txt("_mta-sts.example.com", "v=STSv1; id=1")
        out = asyncio.run(analyze_mail("example.com", fake))
        assert out.mta_sts is not None
        assert "does not resolve" in (out.mta_sts.fetch_error or "")


class TestEmailChecks:
    def _analysis(self, **kw: object) -> MailAnalysis:
        m = MailAnalysis(domain="example.com")
        for k, v in kw.items():
            setattr(m, k, v)
        return m

    def test_dmarc_inherited_uses_sp(self) -> None:
        m = self._analysis(
            dmarc_org_domain="example.org", dmarc_org_records=["v=DMARC1; p=reject; sp=none"]
        )
        check = run_checks(_result(ProbeData(mail=m)), ["dmarc"]).checks[0]
        assert check.severity.value == "warning"
        assert "inherited" in (check.details or "").lower() or "none" in check.message

    def test_dmarc_multiple_records_critical(self) -> None:
        m = self._analysis(dmarc_records=["v=DMARC1; p=reject", "v=DMARC1; p=none"])
        assert (
            run_checks(_result(ProbeData(mail=m)), ["dmarc"]).checks[0].severity.value == "critical"
        )

    def test_dmarc_unauthorized_reports_warn(self) -> None:
        m = self._analysis(
            dmarc_records=["v=DMARC1; p=reject; rua=mailto:x@vendor.test"],
            dmarc_report_auth={"vendor.test": False},
        )
        check = run_checks(_result(ProbeData(mail=m)), ["dmarc"]).checks[0]
        assert check.severity.value == "warning"
        assert "vendor.test" in (check.details or "")

    def test_softfail_passes_with_enforced_dmarc(self) -> None:
        m = self._analysis(dmarc_records=["v=DMARC1; p=reject"])
        result = _result(ProbeData(mail=m), rec(RecordType.TXT, "example.com.", '"v=spf1 ~all"'))
        assert run_checks(result, ["spf"]).checks[0].severity.value == "pass"

    def test_mta_sts_uncovered_mx_in_enforce_is_critical(self) -> None:
        from dnstool.mail import MxHost

        sts = MtaSts(
            txt_records=["v=STSv1; id=1"],
            fetched=True,
            version="STSv1",
            mode="enforce",
            max_age=86400,
            mx_patterns=["mx1.example.com"],
            uncovered_mx=["mx2.example.com."],
        )
        m = self._analysis(
            mta_sts=sts, mx=[MxHost("mx1.example.com.", 10), MxHost("mx2.example.com.", 20)]
        )
        assert (
            run_checks(_result(ProbeData(mail=m)), ["mta_sts"]).checks[0].severity.value
            == "critical"
        )

    def test_mx_host_without_address_is_critical(self) -> None:
        from dnstool.mail import MxHost

        m = self._analysis(
            mx=[MxHost("mx.example.com.", 10, error="host does not exist (NXDOMAIN)")]
        )
        result = _result(
            ProbeData(mail=m), rec(RecordType.MX, "example.com.", "10 mx.example.com.", priority=10)
        )
        assert run_checks(result, ["mx_best_practices"]).checks[0].severity.value == "critical"

    def test_null_mx_passes(self) -> None:
        m = self._analysis(null_mx=True)
        result = _result(ProbeData(mail=m), rec(RecordType.MX, "example.com.", "0 .", priority=0))
        check = run_checks(result, ["mx_best_practices"]).checks[0]
        assert check.severity.value == "pass" and "Null MX" in check.message

    def test_bimi_requires_enforced_dmarc(self) -> None:
        m = self._analysis(
            dmarc_records=["v=DMARC1; p=none"], bimi=["v=BIMI1; l=https://x/logo.svg"]
        )
        assert (
            run_checks(_result(ProbeData(mail=m)), ["bimi"]).checks[0].severity.value == "warning"
        )
