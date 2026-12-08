"""Manage the tracked-domains list."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from textual import work
from textual.containers import Container, Horizontal
from textual.widgets import Button, Footer, Header, Input, Label, OptionList
from textual.widgets.option_list import Option

from dnstool.tui.widgets import ToolScreen

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.config import Config


class TrackScreen(ToolScreen):
    def __init__(self, config: Config | None = None) -> None:
        super().__init__()
        self.config = config

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            with Container(classes="track-section"):
                yield Label("Add domain")
                with Horizontal(classes="track-input-row"):
                    yield Input(placeholder="e.g. example.com", id="add-domain-input")
                    yield Button("Track", id="track-btn", variant="primary")
            with Container(classes="track-section"):
                yield Label("Tracked domains")
                yield OptionList(id="tracked-list")
                yield Button("Untrack selected", id="untrack-btn", variant="error")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#add-domain-input", Input).focus()
        self._refresh_list()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._add_from_input()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "track-btn":
            self._add_from_input()
        elif event.button.id == "untrack-btn":
            self._untrack_selected()

    def _add_from_input(self) -> None:
        field = self.query_one("#add-domain-input", Input)
        domain = field.value.strip()
        if domain:
            field.value = ""
            self._track_domain(domain)

    @work(exclusive=True, group="track-refresh")
    async def _refresh_list(self) -> None:
        from dnstool.tracking import TrackedRegistry

        entries = await asyncio.to_thread(TrackedRegistry().list)
        option_list = self.query_one("#tracked-list", OptionList)
        option_list.clear_options()
        for entry in entries:
            option_list.add_option(Option(entry.domain, id=entry.domain))

    @work(group="track-add")
    async def _track_domain(self, domain: str) -> None:
        from dnstool.dns_engine import validate_domain
        from dnstool.tracking import TrackedError, TrackedRegistry

        try:
            validate_domain(domain)
            await asyncio.to_thread(TrackedRegistry().add, domain)
        except (TrackedError, ValueError) as exc:
            self.notify(f"Failed to track: {exc}", severity="error")
            return
        self.notify(f"Tracking {domain}")
        self._refresh_list()

    @work(group="track-remove")
    async def _untrack_selected(self) -> None:
        from dnstool.tracking import DomainNotTrackedError, TrackedRegistry

        option_list = self.query_one("#tracked-list", OptionList)
        option = option_list.highlighted_option
        if option is None:
            self.notify("Highlight a domain to untrack.", severity="warning")
            return
        domain = option.id or str(option.prompt)
        try:
            await asyncio.to_thread(TrackedRegistry().remove, domain)
        except DomainNotTrackedError as exc:
            self.notify(f"Failed to untrack: {exc}", severity="error")
            return
        self.notify(f"Untracked {domain}")
        self._refresh_list()
