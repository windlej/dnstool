"""Headless TUI tests (Textual pilot) with the network stubbed out."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
from textual.widgets import DataTable, Static

import dnstool.config as config_module
import dnstool.history as history_module
import dnstool.snapshots as snapshots_module
import dnstool.tracking as tracking_module
from dnstool.checks import Audit
from dnstool.config import Config
from dnstool.models import (
    CheckCategory,
    CheckResult,
    CheckSeverity,
    ComplianceReport,
    DNSRecord,
    DNSServerStatus,
    DomainResult,
    DomainSnapshot,
    RecordType,
    ServerResponse,
)
from dnstool.snapshots import SnapshotStore
from dnstool.tui.app import DnstoolApp
from dnstool.tui.screens.check import CheckScreen
from dnstool.tui.screens.dashboard import Dashboard
from dnstool.tui.screens.diff import DiffScreen
from dnstool.tui.widgets import DomainPrompt

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    for mod in (config_module,):
        monkeypatch.setattr(mod, "CONFIG_DIR", tmp_path)
        monkeypatch.setattr(mod, "CONFIG_FILE", tmp_path / "config.toml")
    monkeypatch.setattr(tracking_module, "TRACKED_DIR", tmp_path / "tracked")
    monkeypatch.setattr(snapshots_module, "BACKUPS_DIR", tmp_path / "backups")
    monkeypatch.setattr(history_module, "HISTORY_DIR", tmp_path / "history")

    async def fake_audit(domain, client=None, names=None, options=None, types=None):  # type: ignore[no-untyped-def]
        rec = DNSRecord(type=RecordType.A, name=f"{domain}.", ttl=300, value="192.0.2.1")
        result = DomainResult(domain, NOW, [ServerResponse("1.1.1.1", DNSServerStatus.OK, [rec])])
        checks = [
            CheckResult(
                "spf",
                CheckSeverity.CRITICAL,
                "No SPF",
                category=CheckCategory.EMAIL,
                remediation="Publish SPF",
            ),
            CheckResult("dnssec", CheckSeverity.PASS, "Signed", category=CheckCategory.DNSSEC),
        ]
        return Audit(result=result, report=ComplianceReport(domain, NOW, checks))

    monkeypatch.setattr("dnstool.checks.audit_async", fake_audit)
    return tmp_path


def _app() -> DnstoolApp:
    return DnstoolApp(config=Config(use_system_resolver=False))


async def test_dashboard_empty_state() -> None:
    app = _app()
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert isinstance(app.screen, Dashboard)
        assert app.screen.query_one("#dashboard-empty", Static).display


async def test_check_flow_and_escape_returns_home() -> None:
    app = _app()
    async with app.run_test(size=(140, 40)) as pilot:
        await pilot.press("c")
        await pilot.pause()
        assert isinstance(app.screen, DomainPrompt)
        await pilot.press(*"example.com", "enter")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert isinstance(app.screen, CheckScreen)
        table = app.screen.query_one("#checks-table", DataTable)
        assert table.row_count == 2
        # Critical sorts first.
        assert str(table.get_row_at(0)[2]) == "spf"
        assert app.screen.query_one("#records-table", DataTable).row_count == 1
        await pilot.press("escape")
        await pilot.pause()
        assert isinstance(app.screen, Dashboard)
        assert len(app.screen_stack) == 2


async def test_home_unwinds_nested_screens() -> None:
    app = _app()
    async with app.run_test(size=(140, 40)) as pilot:
        app.run_tool("check", "example.com")
        await app.workers.wait_for_complete()
        await pilot.pause()
        app.run_tool("track")
        await pilot.pause()
        assert len(app.screen_stack) == 4
        app.action_home()
        await pilot.pause()
        assert isinstance(app.screen, Dashboard)


async def test_diff_screen_shows_changes(isolated: Path) -> None:
    store = SnapshotStore(Config(use_system_resolver=False))

    def snap(day: int, value: str) -> DomainSnapshot:
        rec = DNSRecord(type=RecordType.A, name="example.com.", ttl=300, value=value)
        return DomainSnapshot(
            "example.com", datetime(2026, 1, day, tzinfo=timezone.utc), {RecordType.A: [rec]}
        )

    store.save(snap(1, "192.0.2.1"))
    store.save(snap(2, "192.0.2.2"))
    app = _app()
    async with app.run_test(size=(140, 40)) as pilot:
        app.run_tool("diff", "example.com")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await app.workers.wait_for_complete()
        assert isinstance(app.screen, DiffScreen)
        table = app.screen.query_one("#diff-table", DataTable)
        assert table.row_count == 2  # one added, one removed
        summary = str(app.screen.query_one("#diff-summary", Static).render())
        assert "1 added, 1 removed" in summary


async def test_dashboard_lists_tracked_domains() -> None:
    from dnstool.tracking import TrackedRegistry

    TrackedRegistry().add("example.com")
    app = _app()
    async with app.run_test(size=(140, 40)) as pilot:
        await app.workers.wait_for_complete()
        await pilot.pause()
        table = app.screen.query_one("#dashboard-table", DataTable)
        assert table.row_count == 1
        await pilot.press("a")
        await app.workers.wait_for_complete()
        await pilot.pause()
        await app.workers.wait_for_complete()
        row = table.get_row_at(0)
        assert str(row[1]) == "50"  # one critical (no credit) + one pass
        assert str(row[2]) == "1"
