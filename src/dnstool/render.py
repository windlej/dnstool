"""Terminal (rich) and Markdown rendering for CLI output."""

from __future__ import annotations

from collections.abc import Sequence

import dns.flags
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from dnstool.authority import DelegationReport, TraceResult
from dnstool.checks import Audit
from dnstool.dns_engine import Exchange
from dnstool.models import CheckCategory, CheckSeverity, DomainResult
from dnstool.propagation import BenchRow, PropagationReport

# Monokai palette, matching the TUI theme.
SEVERITY_STYLE = {
    CheckSeverity.CRITICAL: "bold #f92672",
    CheckSeverity.WARNING: "bold #e6db74",
    CheckSeverity.INFO: "#66d9ef",
    CheckSeverity.PASS: "bold #a6e22e",
}
SEVERITY_ICON = {
    CheckSeverity.CRITICAL: "✗",
    CheckSeverity.WARNING: "!",
    CheckSeverity.INFO: "i",
    CheckSeverity.PASS: "✓",
}
CATEGORY_TITLES = {
    CheckCategory.EMAIL: "Email authentication & transport",
    CheckCategory.DNSSEC: "DNSSEC",
    CheckCategory.DELEGATION: "Delegation & nameservers",
    CheckCategory.RECORDS: "Records",
    CheckCategory.HYGIENE: "Hygiene",
}


def score_style(score: float) -> str:
    if score >= 80:
        return "bold #a6e22e"
    if score >= 50:
        return "bold #e6db74"
    return "bold #f92672"


def _sev(sev: CheckSeverity) -> Text:
    return Text(f"{SEVERITY_ICON[sev]} {sev.value.upper()}", style=SEVERITY_STYLE[sev])


# --------------------------------------------------------------------------
# Audit report
# --------------------------------------------------------------------------


def render_audit(console: Console, audit: Audit, *, verbose: bool = False) -> None:
    report = audit.report
    result = audit.result
    title = Text.assemble(
        ("dnstool check ", "bold"),
        (report.domain, "bold #66d9ef"),
        ("  score ", "dim"),
        (f"{report.score:.0f}/100", score_style(report.score)),
    )
    console.print(title)
    cats = report.category_scores()
    if cats:
        parts = Text("  ")
        for cat, val in cats.items():
            parts.append(f"{cat.value} ", style="dim")
            parts.append(f"{val:.0f}", style=score_style(val))
            parts.append("   ")
        console.print(parts)
    servers = [r for r in result.server_responses if r.server != "probe"]
    ok = sum(1 for r in servers if r.status.value == "ok")
    console.print(
        f"  [dim]{len(servers)} {result.source} server(s), {ok} answered, "
        f"avg {result.average_response_time:.0f} ms[/dim]"
    )
    console.print()

    for cat in CheckCategory:
        checks = [c for c in report.checks if c.category == cat]
        if not checks:
            continue
        console.print(Text(CATEGORY_TITLES[cat], style="bold underline"))
        for c in checks:
            line = Text("  ")
            line.append_text(_sev(c.severity))
            line.append(" " * max(1, 11 - len(c.severity.value)))
            line.append(f"{c.name}", style="bold")
            line.append(f"  {c.message}")
            console.print(line)
            show_details = verbose or c.severity in (CheckSeverity.CRITICAL, CheckSeverity.WARNING)
            if c.details and show_details:
                console.print(Text(f"               {c.details}", style="dim"), overflow="fold")
            if c.remediation:
                console.print(Text(f"               fix: {c.remediation}", style="#66d9ef"))
        console.print()

    if result.probes.errors:
        for err in result.probes.errors:
            console.print(f"[dim]probe error: {escape(err)}[/dim]")
    console.print(
        f"[bold]{len(report.critical_issues)}[/bold] critical, "
        f"[bold]{len(report.warnings)}[/bold] warning(s), "
        f"{sum(1 for c in report.checks if c.severity == CheckSeverity.PASS)} passed"
    )


def audit_markdown(audit: Audit) -> str:
    report = audit.report
    out = [
        f"# DNS report: {report.domain}",
        "",
        f"Checked {report.checked_at.strftime('%Y-%m-%d %H:%M UTC')} by dnstool. "
        f"**Score {report.score:.0f}/100** "
        f"({len(report.critical_issues)} critical, {len(report.warnings)} warnings).",
        "",
        "| Category | Score |",
        "|---|---|",
    ]
    out += [f"| {CATEGORY_TITLES[c]} | {v:.0f} |" for c, v in report.category_scores().items()]
    for cat in CheckCategory:
        checks = [c for c in report.checks if c.category == cat]
        if not checks:
            continue
        out += [
            "",
            f"## {CATEGORY_TITLES[cat]}",
            "",
            "| Result | Check | Finding |",
            "|---|---|---|",
        ]
        for c in checks:
            msg = c.message.replace("|", "\\|")
            out.append(f"| {SEVERITY_ICON[c.severity]} {c.severity.value} | `{c.name}` | {msg} |")
        notes = [c for c in checks if c.severity in (CheckSeverity.CRITICAL, CheckSeverity.WARNING)]
        for c in notes:
            out += ["", f"**{c.name}**: {c.message}"]
            if c.details:
                out.append(f"- Details: {c.details}")
            if c.remediation:
                out.append(f"- Fix: {c.remediation}")
    return "\n".join(out) + "\n"


def render_records(console: Console, result: DomainResult) -> None:
    table = Table(title=f"Records for {result.domain}", title_justify="left", expand=False)
    table.add_column("Type", style="bold #66d9ef")
    table.add_column("Name")
    table.add_column("TTL", justify="right")
    table.add_column("Value", overflow="fold")
    for rtype, recs in sorted(result.unique_records.items(), key=lambda kv: kv[0].value):
        for r in sorted(recs, key=lambda r: (r.name, r.value)):
            table.add_row(rtype.value, r.name, str(r.ttl), escape(r.value))
    console.print(table)

    servers = Table(title="Servers", title_justify="left")
    servers.add_column("Server")
    servers.add_column("Status")
    servers.add_column("Time", justify="right")
    servers.add_column("AA")
    servers.add_column("Error", overflow="fold")
    for resp in result.server_responses:
        if resp.server == "probe":
            continue
        style = "#a6e22e" if resp.status.value == "ok" else "#f92672"
        servers.add_row(
            resp.server,
            Text(resp.status.value, style=style),
            f"{resp.response_time_ms:.0f} ms",
            "-" if resp.authoritative is None else ("yes" if resp.authoritative else "no"),
            escape(resp.error or ""),
        )
    console.print(servers)
    diffs = result.server_differences
    if diffs:
        console.print(
            f"[#e6db74]{len(diffs)} record(s) were returned by only some servers[/] "
            "(caching, load balancing, or an unfinished change):"
        )
        for r in diffs[:20]:
            console.print(f"  {r.type} {r.name} {escape(r.value)}")


# --------------------------------------------------------------------------
# Lookup / trace / delegation
# --------------------------------------------------------------------------


def _flags(ex: Exchange) -> str:
    if ex.response is None:
        return ""
    return dns.flags.to_text(ex.response.flags).lower()


def render_lookup(
    console: Console, exchanges: Sequence[Exchange], *, full: bool, short: bool
) -> None:
    for ex in exchanges:
        if short:
            if ex.response is not None:
                for rr in ex.response.answer:
                    for rd in rr:
                        console.print(escape(rd.to_text()), highlight=False)
            continue
        head = Text.assemble(
            (f"{ex.qname} {ex.rdtype}", "bold"),
            ("  @", "dim"),
            (ex.server, "bold #66d9ef"),
            ("  ", ""),
            (ex.rcode_text, "#a6e22e" if ex.rcode in (0, None) and ex.ok else "#f92672"),
            (f"  {ex.elapsed_ms:.1f} ms", "dim"),
            ("  tcp" if ex.tcp else "  udp", "dim"),
        )
        console.print(head)
        if ex.response is None:
            console.print(f"  [#f92672]{escape(ex.error or 'no response')}[/]")
            console.print()
            continue
        resp = ex.response
        edns = f" edns={resp.edns} payload={resp.payload}" if resp.edns >= 0 else " no-edns"
        console.print(f"  [dim]flags: {_flags(ex)}{edns}[/dim]")
        sections = [("ANSWER", resp.answer)]
        if full or not resp.answer:
            sections += [("AUTHORITY", resp.authority), ("ADDITIONAL", resp.additional)]
        for label, section in sections:
            if not section:
                continue
            console.print(f"  [bold]{label}[/bold]")
            for rr in section:
                for line in rr.to_text().splitlines():
                    console.print(f"    {escape(line)}", highlight=False, overflow="fold")
        console.print()


def render_trace(console: Console, tr: TraceResult) -> None:
    console.print(Text.assemble(("trace ", "bold"), (f"{tr.qname} {tr.rdtype}", "bold #66d9ef")))
    for i, step in enumerate(tr.steps, 1):
        where = f"{step.server_name.rstrip('.')} ({step.server_ip})" if step.server_ip else "-"
        kind_style = {
            "referral": "#66d9ef",
            "answer": "#a6e22e",
            "cname": "#a6e22e",
            "nodata": "#e6db74",
            "nxdomain": "#f92672",
            "error": "#f92672",
        }.get(step.kind, "")
        console.print(
            Text.assemble(
                (f"{i:>2}. ", "dim"),
                (f"{step.zone:<20}", "bold"),
                (f" {where}", ""),
                (f"  {step.rtt_ms:.0f} ms", "dim"),
                ("  ", ""),
                (step.kind, kind_style),
            )
        )
        if step.kind == "referral":
            ds = "" if step.ds_present is None else ("  DS: yes" if step.ds_present else "  DS: no")
            console.print(
                f"      -> {step.referral_zone} NS "
                f"{', '.join(n.rstrip('.') for n in step.referral_ns)}"
                f"[dim]{ds}  glue for {len(step.glue)} of {len(step.referral_ns)}[/dim]",
                highlight=False,
            )
        for line in step.answer:
            console.print(f"      {escape(line)}", highlight=False, overflow="fold")
        if step.error:
            console.print(f"      [#f92672]{escape(step.error)}[/]")
        for att in step.attempts:
            console.print(f"      [dim]failed: {escape(att)}[/dim]")
    if tr.error:
        console.print(f"[#f92672]{escape(tr.error)}[/]")
    console.print(f"[dim]{len(tr.steps)} step(s), {tr.total_ms:.0f} ms of server time[/dim]")


def render_delegation(console: Console, rep: DelegationReport) -> None:
    console.print(
        Text.assemble(
            ("delegation ", "bold"),
            ((rep.zone or rep.domain).rstrip("."), "bold #66d9ef"),
            (f"  parent {rep.parent_zone or '?'}", "dim"),
            (
                f"  DS at parent: {'yes' if rep.ds_at_parent else 'no'}"
                if rep.ds_at_parent is not None
                else "",
                "dim",
            ),
        )
    )
    if rep.zone and not rep.is_apex:
        console.print(
            f"[dim]{rep.domain.rstrip('.')} is inside the zone {rep.zone.rstrip('.')}[/dim]"
        )
    hosts = Table(title="Nameservers", title_justify="left")
    hosts.add_column("Nameserver", style="bold")
    hosts.add_column("Parent")
    hosts.add_column("Zone")
    hosts.add_column("Glue", overflow="fold")
    hosts.add_column("Addresses", overflow="fold")
    for h in rep.hosts:
        hosts.add_row(
            h.name.rstrip("."),
            "yes" if h.in_parent else Text("no", style="#e6db74"),
            "yes" if h.in_child else Text("no", style="#e6db74"),
            ", ".join(h.glue) or "-",
            ", ".join(h.resolved) or Text(h.resolve_error or "-", style="#f92672"),
        )
    console.print(hosts)
    if rep.probes:
        probes = Table(title="Authoritative probes", title_justify="left")
        for col in ("Server", "Address", "Time", "AA", "Serial", "TCP", "EDNS", "Recursion"):
            probes.add_column(col, justify="right" if col in ("Time", "Serial") else "left")
        if rep.axfr_tested:
            probes.add_column("AXFR")
        serials = rep.serials
        majority = max(serials, key=lambda s: len(serials[s])) if serials else None

        def yn(v: bool | None, good: bool = True) -> Text:
            if v is None:
                return Text("-", style="dim")
            ok = v == good
            return Text("yes" if v else "no", style="#a6e22e" if ok else "#f92672")

        for p in rep.probes:
            if not p.reachable:
                probes.add_row(
                    p.host.rstrip("."),
                    p.ip,
                    Text(p.error or "unreachable", style="#f92672"),
                    *[""] * (len(probes.columns) - 3),
                )
                continue
            serial_style = "" if p.serial == majority else "#e6db74"
            cells: list[Text | str] = [
                p.host.rstrip("."),
                p.ip,
                f"{p.rtt_ms:.0f} ms",
                yn(p.authoritative),
                Text(str(p.serial or "-"), style=serial_style),
                yn(p.tcp_ok),
                yn(p.edns_ok),
                yn(p.open_recursion, good=False),
            ]
            if rep.axfr_tested:
                cells.append(yn(p.axfr_allowed, good=False))
            probes.add_row(*cells)
        console.print(probes)
    for err in rep.errors:
        console.print(f"[#e6db74]{escape(err)}[/]")


def render_propagation(console: Console, rep: PropagationReport) -> None:
    status = (
        Text("consistent", style="bold #a6e22e")
        if rep.consistent
        else Text("not yet consistent", style="bold #e6db74")
    )
    console.print(
        Text.assemble(
            ("propagation ", "bold"),
            (f"{rep.name} {rep.rdtype}", "bold #66d9ef"),
            ("  ", ""),
            status,
            (f"  {rep.matching}/{len(rep.resolver_rows)} resolvers match", "dim"),
        )
    )
    if rep.dynamic:
        console.print(
            "[dim]The authoritative servers rotate or geo-target their answers, so only the "
            "response code and CNAME chain are compared.[/dim]"
        )
    if rep.expected is not None:
        console.print(
            f"[dim]authoritative answer:[/dim] {rep.expected_rcode} "
            + escape(", ".join(rep.expected) or "(no records)"),
            highlight=False,
        )
    table = Table()
    table.add_column("Server", style="bold")
    table.add_column("Address")
    table.add_column("Kind")
    table.add_column("Match")
    table.add_column("TTL", justify="right")
    table.add_column("Time", justify="right")
    table.add_column("Answer", overflow="fold")
    for r in rep.rows:
        if r.error:
            match = Text("error", style="#f92672")
        elif r.matches is None:
            match = Text("?", style="dim")
        else:
            match = Text("yes", style="#a6e22e") if r.matches else Text("NO", style="bold #f92672")
        answer = r.error or (f"{r.rcode} " if r.rcode != "NOERROR" else "") + ", ".join(r.answers)
        table.add_row(
            r.label,
            r.ip,
            "auth" if r.kind == "authoritative" else "resolver",
            match,
            str(r.ttl) if r.ttl is not None else "-",
            f"{r.rtt_ms:.0f} ms",
            escape(answer or "(empty)"),
        )
    console.print(table)
    for err in rep.errors:
        console.print(f"[#e6db74]{escape(err)}[/]")


def render_bench(console: Console, rows: Sequence[BenchRow], rounds: int, names: int) -> None:
    table = Table(
        title=f"Resolver benchmark ({rounds} x {names} queries each)", title_justify="left"
    )
    for col in ("Resolver", "Address", "OK %", "p50", "p90", "Mean", "Min", "Max"):
        table.add_column(col, justify="left" if col in ("Resolver", "Address") else "right")
    for r in rows:
        d = r.to_dict()

        def ms(key: str, d: dict[str, object] = d) -> str:
            v = d[key]
            return f"{v:.1f}" if isinstance(v, float) else "-"

        ok_style = (
            "#a6e22e" if r.success_rate == 100 else "#e6db74" if r.success_rate > 90 else "#f92672"
        )
        table.add_row(
            r.label,
            r.ip,
            Text(f"{r.success_rate:.0f}", style=ok_style),
            ms("p50_ms"),
            ms("p90_ms"),
            ms("mean_ms"),
            ms("min_ms"),
            ms("max_ms"),
        )
    console.print(table)
    console.print(
        "[dim]Popular names mostly measure cache hits; latency is in ms. "
        "Use --name to benchmark your own domains.[/dim]"
    )
