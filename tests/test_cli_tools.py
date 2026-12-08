"""CLI tests for check, lookup, propagation, checks and config handling."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import dns.message
import dns.rrset
import pytest
from typer.testing import CliRunner

import dnstool.__main__ as cli
from dnstool import dns_engine
from dnstool.checks import Audit
from dnstool.config import DEFAULT_CHECKS, load_config
from dnstool.models import (
    CheckCategory,
    CheckResult,
    CheckSeverity,
    ComplianceReport,
    DomainResult,
)
from dnstool.propagation import PropagationReport, PropagationRow

runner = CliRunner()
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _audit(*severities: CheckSeverity) -> Audit:
    checks = [
        CheckResult(
            name=f"check{i}",
            severity=sev,
            message=f"message {i}",
            details="some detail",
            category=CheckCategory.EMAIL if i % 2 else CheckCategory.DNSSEC,
            remediation="do the thing" if sev != CheckSeverity.PASS else None,
        )
        for i, sev in enumerate(severities)
    ]
    return Audit(
        result=DomainResult("example.com", NOW),
        report=ComplianceReport("example.com", NOW, checks),
    )


@pytest.fixture
def stub_audit(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> list[list[str]]:
    """Replace the network audit; records the check names each call asked for."""
    calls: list[list[str]] = []
    monkeypatch.setattr("dnstool.config.CONFIG_FILE", tmp_path / "none.toml")
    monkeypatch.setattr("dnstool.config.CONFIG_DIR", tmp_path)
    monkeypatch.setattr("dnstool.config.TRACKED_DIR", tmp_path / "t")
    monkeypatch.setattr("dnstool.config.BACKUPS_DIR", tmp_path / "b")
    monkeypatch.setattr("dnstool.config.HISTORY_DIR", tmp_path / "h")

    def fake(domain, client, names, options, types):  # type: ignore[no-untyped-def]
        calls.append(list(names))
        return _audit(CheckSeverity.PASS, CheckSeverity.WARNING, CheckSeverity.INFO)

    monkeypatch.setattr(cli, "audit", fake)
    return calls


class TestCheck:
    def test_text_output_groups_by_category(self, stub_audit: list[list[str]]) -> None:
        result = runner.invoke(cli.app, ["check", "example.com"])
        assert result.exit_code == 0, result.output
        assert "Email authentication & transport" in result.stdout
        assert "DNSSEC" in result.stdout
        assert "fix: do the thing" in result.stdout
        assert stub_audit[0] == DEFAULT_CHECKS

    def test_json_output(self, stub_audit: list[list[str]]) -> None:
        result = runner.invoke(cli.app, ["check", "example.com", "--json"])
        payload = json.loads(result.stdout)
        assert payload["compliance"]["domain"] == "example.com"
        assert {c["severity"] for c in payload["compliance"]["checks"]} == {
            "pass",
            "warning",
            "info",
        }

    def test_markdown_output(self, stub_audit: list[list[str]]) -> None:
        result = runner.invoke(cli.app, ["check", "example.com", "-f", "markdown"])
        assert result.stdout.startswith("# DNS report: example.com")
        assert "| Result | Check | Finding |" in result.stdout

    def test_fail_on_thresholds(self, stub_audit: list[list[str]]) -> None:
        assert (
            runner.invoke(cli.app, ["check", "example.com", "--fail-on", "critical"]).exit_code == 0
        )
        assert (
            runner.invoke(cli.app, ["check", "example.com", "--fail-on", "warning"]).exit_code == 1
        )

    def test_only_and_skip(self, stub_audit: list[list[str]]) -> None:
        runner.invoke(cli.app, ["check", "example.com", "--only", "email", "--skip", "bimi"])
        assert "bimi" not in stub_audit[0]
        assert set(stub_audit[0]) == {
            "dmarc", "dkim", "spf", "mx_best_practices", "mta_sts", "tls_rpt"
        }  # fmt: skip
        runner.invoke(cli.app, ["check", "example.com", "--only", "spf,dnssec"])
        assert set(stub_audit[1]) == {"spf", "dnssec"}

    def test_bad_arguments_exit_2(self, stub_audit: list[list[str]]) -> None:
        assert runner.invoke(cli.app, ["check", "example.com", "--only", "nope"]).exit_code == 2
        assert runner.invoke(cli.app, ["check", "example.com", "-f", "xml"]).exit_code == 2
        assert runner.invoke(cli.app, ["check", "bad..name"]).exit_code == 2


class TestLookup:
    def test_json_against_explicit_server(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def udp(
            query: dns.message.Message, server: str, timeout: float
        ) -> dns.message.Message:
            resp = dns.message.make_response(query)
            resp.answer.append(
                dns.rrset.from_text(query.question[0].name, 60, "IN", "A", "192.0.2.5")
            )
            return resp

        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        result = runner.invoke(
            cli.app, ["lookup", "example.com", "A", "-s", "192.0.2.53", "--json"]
        )
        assert result.exit_code == 0, result.output
        data = json.loads(result.stdout)
        assert data[0]["server"] == "192.0.2.53"
        assert data[0]["rcode"] == "NOERROR"
        assert "192.0.2.5" in data[0]["answer"][0]

    def test_ip_becomes_ptr(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: list[str] = []

        async def udp(
            query: dns.message.Message, server: str, timeout: float
        ) -> dns.message.Message:
            seen.append(query.question[0].to_text())
            return dns.message.make_response(query)

        monkeypatch.setattr(dns_engine, "_query_udp", udp)
        runner.invoke(cli.app, ["lookup", "192.0.2.1", "-s", "192.0.2.53", "--short"])
        assert seen == ["1.2.0.192.in-addr.arpa. IN PTR"]

    def test_all_servers_failing_exits_2(self) -> None:
        result = runner.invoke(cli.app, ["lookup", "example.com", "-s", "192.0.2.53"])
        assert result.exit_code == 2

    def test_invalid_type(self) -> None:
        assert runner.invoke(cli.app, ["lookup", "example.com", "NOTATYPE"]).exit_code == 2


class TestPropagation:
    def test_exit_code_reflects_consistency(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def report(consistent: bool) -> PropagationReport:
            rep = PropagationReport(
                "example.com.", "A", expected=["192.0.2.1"], expected_rcode="NOERROR"
            )
            rep.rows = [
                PropagationRow(
                    "r", "192.0.2.53", "resolver", "NOERROR", ["192.0.2.1"], matches=True
                ),
                PropagationRow("s", "192.0.2.54", "resolver", "NOERROR", ["x"], matches=consistent),
            ]
            return rep

        state = {"consistent": False}

        async def fake(*args: object, **kwargs: object) -> PropagationReport:
            return report(state["consistent"])

        monkeypatch.setattr(cli, "check_propagation", fake)
        assert runner.invoke(cli.app, ["propagation", "example.com"]).exit_code == 1
        state["consistent"] = True
        result = runner.invoke(cli.app, ["propagation", "example.com", "--json"])
        assert result.exit_code == 0
        assert json.loads(result.stdout)["consistent"] is True


def test_checks_listing() -> None:
    result = runner.invoke(cli.app, ["checks"])
    assert result.exit_code == 0
    for name in DEFAULT_CHECKS:
        assert name in result.stdout


def test_backup_rejects_unknown_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("dnstool.config.CONFIG_DIR", tmp_path)
    for attr in ("TRACKED_DIR", "BACKUPS_DIR", "HISTORY_DIR"):
        monkeypatch.setattr(f"dnstool.config.{attr}", tmp_path / attr)
    result = runner.invoke(cli.app, ["backup", "example.com", "--source", "cache"])
    assert result.exit_code == 2


class TestConfig:
    def test_legacy_default_checks_are_upgraded(self, tmp_path: Path) -> None:
        path = tmp_path / "c.toml"
        path.write_text(
            'checks = ["dmarc", "dkim", "spf", "dnssec", "mx_best_practices", '
            '"soa_best_practices", "ns_best_practices", "caa_best_practices", '
            '"txt_best_practices"]\n'
        )
        assert load_config(path).checks == DEFAULT_CHECKS

    def test_custom_checks_are_kept(self, tmp_path: Path) -> None:
        path = tmp_path / "c.toml"
        path.write_text('checks = ["spf", "dmarc"]\ndkim_selectors = ["s2024"]\ntest_axfr = true\n')
        cfg = load_config(path)
        assert cfg.checks == ["spf", "dmarc"]
        assert cfg.dkim_selectors == ["s2024"]
        assert cfg.test_axfr is True

    def test_invalid_backup_source(self, tmp_path: Path) -> None:
        path = tmp_path / "c.toml"
        path.write_text('backup_source = "cache"\n')
        with pytest.raises(ValueError):
            load_config(path)

    def test_default_config_file_loads(self, tmp_path: Path) -> None:
        from dnstool.config import save_default_config

        path = save_default_config(tmp_path / "c.toml")
        cfg = load_config(path)
        assert cfg.checks == DEFAULT_CHECKS
        assert cfg.backup_source == "authoritative"
