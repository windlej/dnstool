"""Diff screen: pick any two snapshots of a domain and compare them."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from textual import work
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.widgets import Button, DataTable, Footer, Header, Label, SelectionList, Static

from dnstool.tui.widgets import ToolScreen, add_diff_rows

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.config import Config
    from dnstool.snapshots import SnapshotInfo


class DiffScreen(ToolScreen):
    BINDINGS = [*ToolScreen.BINDINGS, Binding("D", "compute_diff", "Compute diff")]

    def __init__(self, domain: str, config: Config | None = None) -> None:
        super().__init__()
        self.domain = domain.strip()
        self.config = config
        self._snapshots: list[SnapshotInfo] = []

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            with Horizontal(classes="toolbar"):
                yield Label(f"Snapshots — {self.domain}  (space selects, pick two)")
                yield Button("Compute diff (D)", id="diff-btn", variant="primary", disabled=True)
            yield SelectionList[int](id="snapshots-list")
            yield Static("No snapshots for this domain", id="diff-empty", classes="empty-state")
            yield Static("", id="diff-summary", classes="status-line")
            yield DataTable(id="diff-table")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one("#diff-table", DataTable)
        table.add_columns("Change", "Type", "Name", "TTL", "Value")
        table.zebra_stripes = True
        table.cursor_type = "row"
        self._load_snapshots()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "diff-btn":
            self._compute_diff()

    def on_selection_list_selected_changed(self, event: SelectionList.SelectedChanged) -> None:
        btn = self.query_one("#diff-btn", Button)
        btn.disabled = len(event.selection_list.selected) != 2

    def action_compute_diff(self) -> None:
        if not self.query_one("#diff-btn", Button).disabled:
            self._compute_diff()

    @work(exclusive=True, group="load-snapshots")
    async def _load_snapshots(self) -> None:
        from dnstool.snapshots import SnapshotStore

        store = SnapshotStore(self.config)
        self._snapshots = await asyncio.to_thread(store.list_snapshots, self.domain)
        sel = self.query_one("#snapshots-list", SelectionList)
        sel.clear_options()
        self.query_one("#diff-empty", Static).display = not self._snapshots
        sel.display = bool(self._snapshots)
        latest_two = {len(self._snapshots) - 1, len(self._snapshots) - 2}
        for i, snap in reversed(list(enumerate(self._snapshots))):
            label = f"{snap.captured_at:%Y-%m-%d %H:%M:%S}  {snap.record_count} records"
            sel.add_option((label, i, i in latest_two))
        self.query_one("#diff-btn", Button).disabled = len(sel.selected) != 2
        if len(sel.selected) == 2:
            self._compute_diff()

    @work(exclusive=True, group="compute-diff")
    async def _compute_diff(self) -> None:
        from dnstool.models import DomainDiff, DomainSnapshot

        sel = self.query_one("#snapshots-list", SelectionList)
        picked = sorted(sel.selected)
        if len(picked) != 2:
            self.notify("Select exactly two snapshots.", severity="warning")
            return
        old_info, new_info = (self._snapshots[i] for i in picked)
        old, new = await asyncio.gather(
            asyncio.to_thread(DomainSnapshot.load, str(old_info.path)),
            asyncio.to_thread(DomainSnapshot.load, str(new_info.path)),
        )
        diff = DomainDiff.compare(old, new)
        table = self.query_one("#diff-table", DataTable)
        table.clear()
        summary = self.query_one("#diff-summary", Static)
        span = f"{old.captured_at:%Y-%m-%d %H:%M:%S} → {new.captured_at:%Y-%m-%d %H:%M:%S}"
        if not diff.has_changes:
            summary.update(f"{span}: no changes")
            return
        ttl_note = (
            "" if old.source == new.source == "authoritative" else "  (TTL ignored: recursive data)"
        )
        summary.update(
            f"{span}: {len(diff.added)} added, {len(diff.removed)} removed, "
            f"{len(diff.changed)} changed{ttl_note}"
        )
        add_diff_rows(table, diff)
