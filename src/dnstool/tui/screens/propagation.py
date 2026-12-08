"""Propagation view with optional auto-refresh (watch mode)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual import work
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.timer import Timer
from textual.widgets import Button, Footer, Header, Input, RichLog, Select, Static

from dnstool.tui.widgets import ToolScreen, capture

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.config import Config

WATCH_SECONDS = 15
TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA", "SOA", "HTTPS"]


class PropagationScreen(ToolScreen):
    BINDINGS = [
        *ToolScreen.BINDINGS,
        Binding("r", "rerun", "Re-check"),
        Binding("w", "toggle_watch", "Watch"),
    ]

    def __init__(self, name: str, config: Config | None = None, rdtype: str = "A") -> None:
        super().__init__()
        self.qname = name.strip()
        self.rdtype = rdtype
        self.config = config
        self._timer: Timer | None = None
        self._was_consistent: bool | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            with Horizontal(classes="form-row"):
                yield Input(value=self.qname, placeholder="name", id="prop-name")
                yield Select(
                    [(t, t) for t in TYPES], value=self.rdtype, allow_blank=False, id="prop-type"
                )
                yield Button("Check", id="prop-run", variant="primary")
            yield Static("", id="prop-status", classes="status-banner")
            yield RichLog(id="prop-log", wrap=False, markup=False, auto_scroll=False)
        yield Footer()

    def on_mount(self) -> None:
        self._run()

    def on_unmount(self) -> None:
        if self._timer is not None:
            self._timer.stop()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "prop-run":
            self._run()

    def action_rerun(self) -> None:
        self._run()

    def action_toggle_watch(self) -> None:
        if self._timer is None:
            self._timer = self.set_interval(WATCH_SECONDS, self._run)
            self.notify(f"Watching: re-checking every {WATCH_SECONDS}s")
        else:
            self._timer.stop()
            self._timer = None
            self.notify("Stopped watching")
        self._run()

    @work(exclusive=True, group="propagation")
    async def _run(self) -> None:
        from dnstool.config import load_config
        from dnstool.dns_engine import DNSClient
        from dnstool.propagation import check_propagation
        from dnstool.render import render_propagation

        name = self.query_one("#prop-name", Input).value.strip()
        rdtype = str(self.query_one("#prop-type", Select).value)
        if not name:
            return
        status = self.query_one("#prop-status", Static)
        status.update(f"Asking authoritative servers and public resolvers for {name} {rdtype}…")
        cfg = self.config or load_config()
        try:
            rep = await check_propagation(name, rdtype, DNSClient(cfg).resolver, timeout=2.0)
        except ValueError as exc:
            status.update(f"Invalid name: {exc}")
            return
        log = self.query_one("#prop-log", RichLog)
        log.clear()
        log.write(capture(render_propagation, rep, width=max(80, self.size.width - 6)))
        log.scroll_home(animate=False)
        if isinstance(self.focused, Input):
            log.focus()  # so r / w work without typing into the name field
        watching = (
            f"  · watching every {WATCH_SECONDS}s (w to stop)" if self._timer else "  · w to watch"
        )
        state = "consistent" if rep.consistent else "not yet consistent"
        status.update(f"{rep.matching}/{len(rep.resolver_rows)} resolvers match: {state}{watching}")
        if self._timer is not None and rep.consistent and self._was_consistent is False:
            self.notify(f"{name} {rdtype} is now consistent everywhere", timeout=10)
            self.app.bell()
        self._was_consistent = rep.consistent
