"""Backup screen: take a snapshot, log it, and show what changed."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from rich.text import Text
from textual import work
from textual.binding import Binding
from textual.containers import Container
from textual.widgets import DataTable, Footer, Header, Static

from dnstool.tui.widgets import ToolScreen, add_diff_rows, truncate

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.config import Config


class BackupScreen(ToolScreen):
    BINDINGS = [*ToolScreen.BINDINGS, Binding("d", "diff", "Diff")]

    def __init__(self, domain: str, config: Config | None = None) -> None:
        super().__init__()
        self.domain = domain.strip()
        self.config = config

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            yield Static(f"Backing up {self.domain}…", id="backup-status", classes="backup-status")
            yield Static("", id="backup-summary", classes="backup-result")
            yield DataTable(id="backup-table")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#backup-table", DataTable)
        table.add_columns("Change", "Type", "Name", "TTL", "Value")
        table.cursor_type = "row"
        table.zebra_stripes = True
        self._run_backup()

    def action_diff(self) -> None:
        self.app.run_tool("diff", self.domain)  # type: ignore[attr-defined]

    @work(exclusive=True, group="backup-domain")
    async def _run_backup(self) -> None:
        from dnstool.config import load_config
        from dnstool.dns_engine import DNSClient, DNSEngineError
        from dnstool.history import ChangeStatus, log_run
        from dnstool.models import DomainDiff
        from dnstool.snapshots import NoSnapshotsError, SnapshotError, SnapshotStore

        cfg = self.config or load_config()
        store = SnapshotStore(cfg)
        status = self.query_one("#backup-status", Static)
        try:
            snapshot = await asyncio.to_thread(
                store.capture, self.domain, DNSClient(cfg, timeout=cfg.timeout)
            )
            entry = await asyncio.to_thread(log_run, store, snapshot.domain)
            path = await asyncio.to_thread(store.saved_path, snapshot)
        except (DNSEngineError, ValueError, SnapshotError) as exc:
            status.update(f"Backup failed: {exc}")
            status.add_class("status-err")
            return

        total = sum(len(recs) for recs in snapshot.records.values())
        counts = ", ".join(f"{rt.value}={len(r)}" for rt, r in snapshot.records.items())
        if entry.status is ChangeStatus.CHANGED:
            change = Text(
                f"CHANGED since last backup: +{entry.added} -{entry.removed} ~{entry.changed}",
                style="bold #e6db74",
            )
        elif entry.status is ChangeStatus.NO_CHANGE:
            change = Text("No change since the last backup.", style="#a6e22e")
        else:
            change = Text("First backup for this domain.", style="#66d9ef")
        status.update(Text.assemble(f"Backup complete for {snapshot.domain}  ", change))
        status.add_class("status-ok")
        self.query_one("#backup-summary", Static).update(
            f"{snapshot.captured_at:%Y-%m-%d %H:%M:%S} UTC from {snapshot.source} servers · "
            f"{total} records ({counts})\nSaved to {path}"
        )

        diff: DomainDiff | None = None
        if entry.status is ChangeStatus.CHANGED:
            try:
                diff = await asyncio.to_thread(store.diff, snapshot.domain)
            except NoSnapshotsError:
                diff = None
        table = self.query_one("#backup-table", DataTable)
        table.clear()
        if diff is not None:
            add_diff_rows(table, diff)
        for rtype, records in snapshot.records.items():
            for rec in records:
                table.add_row("", rtype.value, rec.name, str(rec.ttl), truncate(rec.value, 100))
