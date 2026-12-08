"""Dashboard: tracked domains, their latest snapshot/change state and audit scores."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from rich.text import Text
from textual import work
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Header, Label, Static

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.config import Config
    from dnstool.models import ComplianceReport

COLUMNS = ("Domain", "Score", "Critical", "Warnings", "Last snapshot", "Records", "Last change")


def _score_text(score: float) -> Text:
    style = "#a6e22e" if score >= 80 else "#e6db74" if score >= 50 else "#f92672"
    return Text(f"{score:.0f}", style=f"bold {style}")


class Dashboard(Screen[None]):
    BINDINGS = [
        Binding("enter", "check_selected", "Check"),
        Binding("a", "audit_all", "Audit all"),
        Binding("b", "backup_selected", "Backup"),
        Binding("d", "diff_selected", "Diff"),
        Binding("r", "refresh", "Refresh"),
    ]

    def __init__(self, config: Config | None = None) -> None:
        super().__init__()
        self.config = config
        self._reports: dict[str, ComplianceReport] = {}

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            with Horizontal(classes="toolbar"):
                yield Label("Tracked domains")
                yield Button("Check (c)", id="check-domain-btn", variant="primary")
                yield Button("Lookup (l)", id="lookup-btn")
                yield Button("Audit all (a)", id="audit-all-btn")
                yield Button("Manage (t)", id="manage-btn")
            yield DataTable(id="dashboard-table")
            yield Static(
                "No tracked domains yet. Press [b]t[/b] to add one, or [b]c[/b] to check any "
                "domain.\n\n[b]c[/b] check  [b]l[/b] lookup/trace  [b]n[/b] delegation  "
                "[b]p[/b] propagation  [b]b[/b] backup  [b]d[/b] diff  [b]ctrl+p[/b] commands",
                id="dashboard-empty",
                classes="empty-state",
            )
            yield Static("", id="dashboard-status", classes="status-line")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#dashboard-table", DataTable)
        table.add_columns(*COLUMNS)
        table.cursor_type = "row"
        table.zebra_stripes = True
        self._load_domains()

    def on_screen_resume(self) -> None:
        self._load_domains()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        app = self.app
        button = event.button.id
        if button == "check-domain-btn":
            app.run_tool("check")  # type: ignore[attr-defined]
        elif button == "lookup-btn":
            app.run_tool("lookup")  # type: ignore[attr-defined]
        elif button == "audit-all-btn":
            self.action_audit_all()
        elif button == "manage-btn":
            app.run_tool("track")  # type: ignore[attr-defined]

    def action_refresh(self) -> None:
        self._load_domains()

    def _selected_domain(self) -> str | None:
        table = self.query_one("#dashboard-table", DataTable)
        if table.row_count == 0 or table.cursor_row is None:
            return None
        return str(table.get_row_at(table.cursor_row)[0])

    def action_check_selected(self) -> None:
        domain = self._selected_domain()
        if domain:
            self.app.run_tool("check", domain)  # type: ignore[attr-defined]

    def action_backup_selected(self) -> None:
        self.app.run_tool("backup", self._selected_domain())  # type: ignore[attr-defined]

    def action_diff_selected(self) -> None:
        self.app.run_tool("diff", self._selected_domain())  # type: ignore[attr-defined]

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        self.action_check_selected()

    @work(exclusive=True, group="load-domains")
    async def _load_domains(self) -> None:
        from dnstool.history import last_entry
        from dnstool.snapshots import SnapshotStore
        from dnstool.tracking import TrackedRegistry

        def collect() -> list[tuple[str, str, str, str]]:
            store = SnapshotStore(self.config)
            rows: list[tuple[str, str, str, str]] = []
            for entry in TrackedRegistry().list():
                snaps = store.list_snapshots(entry.domain)
                ts = snaps[-1].captured_at.strftime("%Y-%m-%d %H:%M") if snaps else "-"
                count = str(snaps[-1].record_count) if snaps else "-"
                hist = last_entry(entry.domain)
                change = "-"
                if hist is not None:
                    change = f"{hist.status.value.lower()} {hist.timestamp:%m-%d %H:%M}"
                rows.append((entry.domain, ts, count, change))
            return rows

        rows = await asyncio.to_thread(collect)
        table = self.query_one("#dashboard-table", DataTable)
        cursor = table.cursor_row
        table.clear()
        empty = self.query_one("#dashboard-empty", Static)
        table.display = bool(rows)
        empty.display = not rows
        for domain, ts, count, change in rows:
            rep = self._reports.get(domain)
            score: Text | str = _score_text(rep.score) if rep else "-"
            crit = str(len(rep.critical_issues)) if rep else "-"
            warn = str(len(rep.warnings)) if rep else "-"
            table.add_row(domain, score, crit, warn, ts, count, change, key=domain)
        if rows and cursor is not None:
            table.move_cursor(row=min(cursor, len(rows) - 1))
        if rows and not isinstance(self.focused, DataTable):
            table.focus()

    def action_audit_all(self) -> None:
        self._audit_all()

    @work(exclusive=True, group="audit-all")
    async def _audit_all(self) -> None:
        from dnstool.checks import audit_async
        from dnstool.config import load_config
        from dnstool.dns_engine import DNSClient, DNSEngineError
        from dnstool.tracking import TrackedRegistry

        cfg = self.config or load_config()
        domains = [e.domain for e in await asyncio.to_thread(TrackedRegistry().list)]
        status = self.query_one("#dashboard-status", Static)
        if not domains:
            self.notify("No tracked domains to audit.", severity="warning")
            return
        status.update(f"Auditing {len(domains)} domain(s)…")
        semaphore = asyncio.Semaphore(4)

        async def one(domain: str) -> None:
            async with semaphore:
                try:
                    result = await audit_async(domain, DNSClient(cfg), cfg.get_checks(domain))
                except DNSEngineError as exc:
                    self.notify(f"{domain}: {exc}", severity="error")
                    return
                self._reports[domain] = result.report
                self._load_domains()

        await asyncio.gather(*(one(d) for d in domains))
        worst = sorted(self._reports.values(), key=lambda r: r.score)
        summary = ", ".join(f"{r.domain} {r.score:.0f}" for r in worst[:3])
        status.update(f"Audited {len(domains)} domain(s). Lowest scores: {summary}")
