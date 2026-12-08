"""dig-style lookup and root trace."""

from __future__ import annotations

import asyncio
import ipaddress
from typing import TYPE_CHECKING

import dns.exception
import dns.rdatatype
import dns.reversename
from textual import work
from textual.containers import Container, Horizontal
from textual.widgets import Button, Checkbox, Footer, Header, Input, RichLog, Select

from dnstool.tui.widgets import ToolScreen, capture

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.config import Config

RECORD_TYPES = [
    "A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA", "SRV", "PTR",
    "HTTPS", "SVCB", "DS", "DNSKEY", "TLSA", "NAPTR",
]  # fmt: skip


class LookupScreen(ToolScreen):
    def __init__(self, config: Config | None = None, name: str = "") -> None:
        super().__init__()
        self.config = config
        self.initial_name = name

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            with Horizontal(classes="form-row"):
                yield Input(value=self.initial_name, placeholder="name or IP", id="lookup-name")
                yield Select(
                    [(t, t) for t in RECORD_TYPES], value="A", allow_blank=False, id="lookup-type"
                )
                yield Input(placeholder="server: IP, all, auth", id="lookup-server")
                yield Button("Run", id="lookup-run", variant="primary")
            with Horizontal(classes="form-row options-row"):
                yield Checkbox("DNSSEC (DO)", id="opt-dnssec")
                yield Checkbox("TCP", id="opt-tcp")
                yield Checkbox("Full sections", id="opt-full")
                yield Checkbox("Trace from root", id="opt-trace")
            yield RichLog(id="lookup-log", wrap=False, markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#lookup-name", Input).focus()
        if self.initial_name:
            self._run()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._run()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "lookup-run":
            self._run()

    @work(exclusive=True, group="lookup")
    async def _run(self) -> None:
        from dnstool.authority import trace
        from dnstool.config import load_config
        from dnstool.dns_engine import DNSClient, exchange, validate_domain
        from dnstool.render import render_lookup, render_trace

        log = self.query_one("#lookup-log", RichLog)
        name = self.query_one("#lookup-name", Input).value.strip()
        if not name:
            return
        rdtype = str(self.query_one("#lookup-type", Select).value)
        server_arg = self.query_one("#lookup-server", Input).value.strip() or None
        dnssec = self.query_one("#opt-dnssec", Checkbox).value
        tcp = self.query_one("#opt-tcp", Checkbox).value
        full = self.query_one("#opt-full", Checkbox).value
        do_trace = self.query_one("#opt-trace", Checkbox).value
        cfg = self.config or load_config()
        client = DNSClient(cfg)
        width = max(80, self.size.width - 6)

        try:
            ipaddress.ip_address(name)
            name = dns.reversename.from_address(name).to_text()
            if rdtype == "A":
                rdtype = "PTR"
        except ValueError:
            pass
        try:
            validate_domain(name)
            dns.rdatatype.from_text(rdtype)
        except (ValueError, dns.exception.DNSException) as exc:
            log.write(f"Invalid input: {exc}")
            return

        log.write(f"── {name} {rdtype} " + "─" * 20)
        if do_trace:
            result = await trace(name, rdtype, client.resolver, timeout=min(cfg.timeout, 3.0))
            log.write(capture(render_trace, result, width=width))
            return

        recursion = True
        if server_arg in (None, ""):
            targets = [ns.ip for ns in cfg.nameservers[:1]] or ["1.1.1.1"]
        elif server_arg == "all":
            targets = [ns.ip for ns in client.nameservers_for("")]
        elif server_arg == "auth":
            try:
                targets = [ns.ip for ns in await client.authoritative_servers(name)]
            except Exception as exc:  # noqa: BLE001 - shown to the user
                log.write(f"Could not find authoritative servers: {exc}")
                return
            recursion = False
        else:
            try:
                ipaddress.ip_address(server_arg)
                targets = [server_arg]
            except ValueError:
                targets = (await client.resolver.addresses(server_arg))[:1]
                if not targets:
                    log.write(f"Cannot resolve server {server_arg!r}")
                    return

        results = await asyncio.gather(
            *(
                exchange(
                    name,
                    rdtype,
                    ip,
                    3.0,
                    recursion_desired=recursion,
                    dnssec=dnssec,
                    force_tcp=tcp,
                )
                for ip in targets
            )
        )
        log.write(capture(render_lookup, results, full=full, short=False, width=width))
