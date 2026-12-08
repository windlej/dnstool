"""Delegation view: nameservers, glue, and direct authoritative probes."""

from __future__ import annotations

from typing import TYPE_CHECKING

from textual import work
from textual.binding import Binding
from textual.containers import Container
from textual.widgets import Footer, Header, RichLog, Static

from dnstool.tui.widgets import ToolScreen, capture

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.config import Config


class DelegationScreen(ToolScreen):
    BINDINGS = [
        *ToolScreen.BINDINGS,
        Binding("r", "rerun", "Re-run"),
        Binding("x", "axfr", "Test AXFR"),
    ]

    def __init__(self, domain: str, config: Config | None = None) -> None:
        super().__init__()
        self.domain = domain.strip()
        self.config = config

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            yield Static(
                f"Tracing {self.domain} from the root…", id="deleg-status", classes="status-banner"
            )
            yield RichLog(id="deleg-log", wrap=False, markup=False, auto_scroll=False)
        yield Footer()

    def on_mount(self) -> None:
        self._run(axfr=False)

    def action_rerun(self) -> None:
        self._run(axfr=False)

    def action_axfr(self) -> None:
        self._run(axfr=True)

    @work(exclusive=True, group="delegation")
    async def _run(self, axfr: bool) -> None:
        from dnstool.authority import discover_delegation
        from dnstool.config import load_config
        from dnstool.dns_engine import DNSClient
        from dnstool.render import render_delegation, render_trace

        cfg = self.config or load_config()
        client = DNSClient(cfg)
        status = self.query_one("#deleg-status", Static)
        log = self.query_one("#deleg-log", RichLog)
        status.update(
            f"Tracing {self.domain} from the root" + (" and testing AXFR…" if axfr else "…")
        )
        rep = await discover_delegation(
            self.domain, client.resolver, timeout=min(cfg.timeout, 3.0), probe=True, axfr=axfr
        )
        log.clear()
        width = max(80, self.size.width - 6)
        log.write(capture(render_delegation, rep, width=width))
        if rep.trace is not None:
            log.write("")
            log.write(capture(render_trace, rep.trace, width=width))
        log.scroll_home(animate=False)
        log.focus()
        lame = sum(1 for p in rep.probes if p.reachable and not p.authoritative)
        down = sum(1 for p in rep.probes if not p.reachable)
        status.update(
            f"{(rep.zone or self.domain).rstrip('.')}: {len(rep.hosts)} nameservers, "
            f"{len(rep.probes)} addresses probed, {down} unreachable, {lame} lame, "
            f"{len(rep.serials)} distinct serial(s)"
            + ("" if axfr else "   ·  x: test zone transfers")
        )
