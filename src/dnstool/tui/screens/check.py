"""Audit screen: score, findings by category, records, delegation and email detail."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from rich.text import Text
from textual import work
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    RichLog,
    Static,
    TabbedContent,
    TabPane,
)

from dnstool.tui.widgets import ToolScreen, capture, severity_cell, truncate

if TYPE_CHECKING:
    from textual.app import ComposeResult

    from dnstool.checks import Audit
    from dnstool.config import Config
    from dnstool.models import CheckResult

__all__ = ["CheckScreen", "truncate"]


def _email_detail(audit: Audit) -> Text:
    """Readable SPF tree, DKIM keys, MX hosts and MTA-STS state."""
    out = Text()
    probes = audit.result.probes
    spf = probes.spf
    if spf is not None:
        out.append("SPF\n", style="bold #66d9ef")
        out.append(f"  {spf.total_lookups}/10 DNS lookups, {spf.void_lookups}/2 void lookups\n")

        def walk(node: object, depth: int) -> None:
            from dnstool.spf import SpfNode

            assert isinstance(node, SpfNode)
            pad = "  " * (depth + 1)
            label = f"{pad}{node.via} {node.domain}  ({node.lookups} lookups)"
            out.append(label + "\n", style="bold" if depth == 0 else "")
            if node.record:
                out.append(f"{pad}  {truncate(node.record, 140)}\n", style="dim")
            if node.error:
                out.append(f"{pad}  ! {node.error}\n", style="#f92672")
            for child in node.children:
                walk(child, depth + 1)

        if spf.root is not None:
            walk(spf.root, 0)
        for err in spf.errors:
            out.append(f"  ✗ {err}\n", style="#f92672")
        for warn in spf.warnings:
            out.append(f"  ! {warn}\n", style="#e6db74")
        out.append("\n")

    mail = probes.mail
    if mail is not None:
        out.append("DKIM\n", style="bold #66d9ef")
        if not mail.dkim:
            out.append(f"  no keys at {len(mail.selectors_tried)} probed selectors\n", style="dim")
        for key in mail.dkim:
            bits = f"{key.key_bits}-bit " if key.key_bits else ""
            flags = " revoked" if key.revoked else ""
            flags += " testing" if key.testing else ""
            alias = f" -> {key.alias_of.rstrip('.')}" if key.alias_of else ""
            out.append(f"  {key.selector:<14} {key.key_type} {bits}{flags}{alias}\n")
        out.append("\nMX hosts\n", style="bold #66d9ef")
        if mail.null_mx:
            out.append("  null MX: accepts no mail\n")
        for mx in mail.mx:
            fc = ", ".join(
                f"{ip} {'✓' if ok else '✗' if ok is False else '-'}" for ip, ok in mx.fcrdns.items()
            )
            status = mx.error or (f"CNAME {mx.cname_target}" if mx.cname_target else "ok")
            out.append(f"  {mx.priority:>3} {mx.host.rstrip('.')}  {status}\n")
            if fc:
                out.append(f"        FCrDNS: {fc}\n", style="dim")
        sts = mail.mta_sts
        out.append("\nMTA-STS / TLS-RPT / BIMI\n", style="bold #66d9ef")
        if sts is None or not sts.txt_records:
            out.append("  MTA-STS: not deployed\n", style="dim")
        else:
            state = f"mode={sts.mode} max_age={sts.max_age}" if sts.fetched else sts.fetch_error
            out.append(f"  MTA-STS: {state}\n")
            for pattern in sts.mx_patterns:
                out.append(f"    mx: {pattern}\n", style="dim")
        out.append(f"  TLS-RPT: {mail.tls_rpt[0] if mail.tls_rpt else 'not configured'}\n")
        out.append(f"  BIMI: {mail.bimi[0] if mail.bimi else 'not published'}\n")
        out.append("\nDMARC\n", style="bold #66d9ef")
        for rec in mail.dmarc_records or mail.dmarc_org_records:
            out.append(f"  {rec}\n")
        if mail.dmarc_org_domain and not mail.dmarc_records:
            out.append(f"  (inherited from {mail.dmarc_org_domain})\n", style="dim")
        for dom, ok in mail.dmarc_report_auth.items():
            out.append(
                f"  reports to {dom}: {'authorized' if ok else 'NOT authorized'}\n",
                style="" if ok else "#e6db74",
            )
    if not out:
        out.append("Email analysis was not run for this check selection.", style="dim")
    return out


class CheckScreen(ToolScreen):
    BINDINGS = [
        *ToolScreen.BINDINGS,
        Binding("r", "rerun", "Re-run"),
        Binding("b", "backup_domain", "Backup"),
        Binding("e", "export", "Export .md"),
    ]

    def __init__(self, domain: str, config: Config | None = None) -> None:
        super().__init__()
        self.domain = domain.strip().rstrip(".").lower()
        self.config = config
        self._checks: list[CheckResult] = []
        self._audit: Audit | None = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(classes="screen-container"):
            with Horizontal(classes="check-summary"):
                yield Static("…", id="score-display", classes="check-score")
                yield Static(f"Auditing {self.domain}…", id="check-title")
            with TabbedContent(id="check-tabs"):
                with TabPane("Findings", id="tab-findings"):
                    yield DataTable(id="checks-table")
                    yield Static("", id="check-detail-bar", classes="check-detail-bar")
                with TabPane("Records", id="tab-records"):
                    yield DataTable(id="records-table")
                with TabPane("Delegation", id="tab-delegation"):
                    yield RichLog(id="delegation-log", wrap=False, markup=False, auto_scroll=False)
                with TabPane("Email", id="tab-email"):
                    yield RichLog(id="email-log", wrap=True, markup=False, auto_scroll=False)
        yield Footer()

    def on_mount(self) -> None:
        checks_table = self.query_one("#checks-table", DataTable)
        checks_table.add_columns("Severity", "Category", "Check", "Finding")
        checks_table.cursor_type = "row"
        checks_table.zebra_stripes = True

        records_table = self.query_one("#records-table", DataTable)
        records_table.add_columns("Type", "Name", "TTL", "Value")
        records_table.cursor_type = "row"
        records_table.zebra_stripes = True
        self._run_check()

    def action_rerun(self) -> None:
        self._run_check()

    def action_backup_domain(self) -> None:
        self.app.run_tool("backup", self.domain)  # type: ignore[attr-defined]

    def action_export(self) -> None:
        if self._audit is None:
            self.notify("Nothing to export yet.", severity="warning")
            return
        from dnstool.render import audit_markdown

        path = Path.cwd() / f"dnstool-{self.domain}.md"
        path.write_text(audit_markdown(self._audit))
        self.notify(f"Report written to {path}")

    def _update_check_details(self, index: int) -> None:
        check = self._checks[index]
        bar = self.query_one("#check-detail-bar", Static)
        text = Text()
        text.append(check.message, style="bold")
        if check.details:
            text.append(f"\n{check.details}", style="")
        if check.remediation:
            text.append(f"\nFix: {check.remediation}", style="#66d9ef")
        bar.update(text)

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.control.id != "checks-table":
            return
        if event.cursor_row is not None and 0 <= event.cursor_row < len(self._checks):
            self._update_check_details(event.cursor_row)

    @work(exclusive=True, group="domain-check")
    async def _run_check(self) -> None:
        from dnstool.checks import audit_async
        from dnstool.config import load_config
        from dnstool.dns_engine import DNSClient, DNSEngineError
        from dnstool.render import render_delegation

        title = self.query_one("#check-title", Static)
        display = self.query_one("#score-display", Static)
        detail = self.query_one("#check-detail-bar", Static)
        title.update(f"Auditing {self.domain}…")
        display.update("…")
        detail.update("Querying resolvers, tracing the delegation and probing…")

        cfg = self.config or load_config()
        client = DNSClient(cfg, timeout=cfg.timeout)
        try:
            result = await audit_async(self.domain, client, list(cfg.get_checks(self.domain)))
        except (DNSEngineError, ValueError) as exc:
            title.update(f"{self.domain}: {exc}")
            detail.update("")
            display.update("!")
            return
        self._audit = result
        report = result.report

        score = report.score
        display.update(Text(f"{score:.0f}", style="bold"))
        display.remove_class("score-good", "score-warn", "score-bad")
        display.add_class(
            "score-good" if score >= 80 else "score-warn" if score >= 50 else "score-bad"
        )
        cats = "  ".join(f"{c.value} {v:.0f}" for c, v in report.category_scores().items())
        title.update(
            Text.assemble(
                (self.domain, "bold"),
                f"   {len(report.critical_issues)} critical · {len(report.warnings)} warnings\n",
                (cats, "dim"),
            )
        )

        order = {"critical": 0, "warning": 1, "info": 2, "pass": 3}
        self._checks = sorted(report.checks, key=lambda c: order[c.severity.value])
        checks_table = self.query_one("#checks-table", DataTable)
        checks_table.clear()
        for check in self._checks:
            checks_table.add_row(
                severity_cell(check.severity.value),
                check.category.value,
                check.name,
                truncate(check.message, 110),
            )
        if self._checks:
            self._update_check_details(0)

        records_table = self.query_one("#records-table", DataTable)
        records_table.clear()
        for rtype, records in sorted(
            result.result.unique_records.items(), key=lambda kv: kv[0].value
        ):
            for rec in records:
                records_table.add_row(rtype.value, rec.name, str(rec.ttl), truncate(rec.value, 120))

        deleg_log = self.query_one("#delegation-log", RichLog)
        deleg_log.clear()
        deleg = result.result.probes.delegation
        if deleg is not None:
            deleg_log.write(capture(render_delegation, deleg, width=max(80, self.size.width - 6)))
        else:
            deleg_log.write("Delegation was not analyzed for this check selection.")

        email_log = self.query_one("#email-log", RichLog)
        email_log.clear()
        email_log.write(_email_detail(result))
        deleg_log.scroll_home(animate=False)
        email_log.scroll_home(animate=False)
