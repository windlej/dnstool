"""dnstool - All-in-one DNS analysis tool."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from pathlib import Path
from typing import Any

import dns.exception
import dns.flags
import dns.rdatatype
import dns.reversename
import typer
from rich.console import Console

from dnstool import __version__
from dnstool.authority import discover_delegation
from dnstool.authority import trace as trace_name
from dnstool.checks import (
    CHECK_CATEGORY,
    CHECK_REGISTRY,
    ProbeOptions,
    UnknownCheckError,
    audit,
)
from dnstool.config import (
    BACKUP_SOURCES,
    CONFIG_FILE,
    DEFAULT_CHECKS,
    Config,
    DomainConfig,
    ScheduleConfig,
    ensure_dirs,
    load_config,
    save_default_config,
)
from dnstool.dns_engine import (
    DNSClient,
    DNSEngineError,
    Exchange,
    coerce_record_types,
    exchange,
    run_sync,
    validate_domain,
)
from dnstool.history import ChangeStatus, log_run
from dnstool.models import CheckCategory, CheckSeverity, DNSRecord, DomainDiff
from dnstool.propagation import PUBLIC_RESOLVERS, benchmark, check_propagation
from dnstool.render import (
    CATEGORY_TITLES,
    audit_markdown,
    render_audit,
    render_bench,
    render_delegation,
    render_lookup,
    render_propagation,
    render_records,
    render_trace,
)
from dnstool.snapshots import (
    NoSnapshotsError,
    SnapshotNotFoundError,
    SnapshotStore,
    normalize_domain,
)
from dnstool.tracking import DomainNotTrackedError, TrackedRegistry

app = typer.Typer(
    name="dnstool",
    help="All-in-one DNS analysis tool: audits, lookups, traces, delegation health, "
    "propagation, benchmarks, backups and diffs, with a TUI.",
    no_args_is_help=True,
)

ConfigOpt = typer.Option(None, "-c", "--config", help="Config file path")


def _load(config: Path | None) -> Config:
    try:
        return load_config(config)
    except (ValueError, OSError) as exc:
        typer.echo(f"Error: invalid config: {exc}", err=True)
        raise typer.Exit(2) from exc


def _console() -> Console:
    return Console(highlight=False, soft_wrap=False)


@app.command()
def tui(config: Path | None = ConfigOpt) -> None:
    """Launch the TUI interface."""
    from dnstool.tui.app import DnstoolApp

    ensure_dirs()
    cfg = _load(config)
    DnstoolApp(config=cfg).run()


# --------------------------------------------------------------------------
# check
# --------------------------------------------------------------------------

_FAIL_LEVELS = {"none": None, "critical": CheckSeverity.CRITICAL, "warning": CheckSeverity.WARNING}


def _select_checks(
    cfg: Config, domain: str, only: list[str] | None, skip: list[str] | None
) -> list[str]:
    names = list(cfg.get_checks(domain))
    categories = {c.value for c in CheckCategory}

    def expand(items: list[str]) -> set[str]:
        out: set[str] = set()
        for raw in items:
            for item in (p.strip().lower() for p in raw.split(",")):
                if not item:
                    continue
                if item in categories:
                    out |= {n for n, c in CHECK_CATEGORY.items() if c.value == item}
                elif item in CHECK_REGISTRY:
                    out.add(item)
                else:
                    raise UnknownCheckError(
                        f"unknown check or category {item!r}; "
                        f"categories: {', '.join(sorted(categories))}; "
                        f"checks: {', '.join(sorted(CHECK_REGISTRY))}"
                    )
        return out

    if only:
        wanted = expand(only)
        names = [n for n in CHECK_REGISTRY if n in wanted]
    if skip:
        dropped = expand(skip)
        names = [n for n in names if n not in dropped]
    return names


@app.command()
def check(
    domain: str = typer.Argument(help="Domain to check"),
    nameservers: list[str] | None = typer.Option(
        None, "-n", "--nameserver", help="Recursive nameserver(s) to query"
    ),
    record_types: list[str] | None = typer.Option(
        None, "-t", "--type", help="Record types to fetch"
    ),
    authoritative: bool = typer.Option(
        False, "-A", "--authoritative", help="Fetch records from the zone's own nameservers"
    ),
    only: list[str] | None = typer.Option(
        None, "--only", help="Only these categories/checks (e.g. email,dnssec or spf)"
    ),
    skip: list[str] | None = typer.Option(None, "--skip", help="Skip categories/checks"),
    selectors: list[str] | None = typer.Option(
        None, "--selector", help="Extra DKIM selector(s) to probe"
    ),
    axfr: bool = typer.Option(False, "--axfr", help="Test whether nameservers allow AXFR"),
    show_records: bool = typer.Option(False, "-r", "--records", help="Also print the records"),
    verbose: bool = typer.Option(False, "-v", "--verbose", help="Show details for every check"),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    output_format: str = typer.Option("text", "-f", "--format", help="text, json or markdown"),
    fail_on: str = typer.Option(
        "none", "--fail-on", help="Exit 1 if any check is at/above: critical, warning, none"
    ),
    config: Path | None = ConfigOpt,
) -> None:
    """Audit a domain: email auth, DNSSEC, delegation, records and hygiene.

    Exit codes: 0 = done (and nothing at/above --fail-on), 1 = --fail-on
    threshold reached, 2 = error.
    """
    fmt = "json" if output_json else output_format.lower()
    if fmt not in ("text", "json", "markdown", "md"):
        typer.echo("Error: --format must be text, json or markdown", err=True)
        raise typer.Exit(2)
    if fail_on.lower() not in _FAIL_LEVELS:
        typer.echo("Error: --fail-on must be critical, warning or none", err=True)
        raise typer.Exit(2)

    ensure_dirs()
    cfg = _load(config)
    try:
        validate_domain(domain)
        names = _select_checks(cfg, domain, only, skip)
        types = coerce_record_types(record_types) if record_types else None
    except (UnknownCheckError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc

    client = DNSClient(
        cfg, nameservers=nameservers, timeout=cfg.timeout, authoritative=authoritative
    )
    options = ProbeOptions.from_config(cfg, domain)
    if selectors:
        options.dkim_selectors = list(dict.fromkeys([*selectors, *options.dkim_selectors]))
    options.axfr = options.axfr or axfr

    console = _console()
    started = time.perf_counter()
    try:
        if fmt == "text":
            with console.status(f"Checking {domain}…", spinner="dots"):
                result = audit(domain, client, names, options, types)
        else:
            result = audit(domain, client, names, options, types)
    except DNSEngineError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    elapsed = time.perf_counter() - started

    if fmt == "json":
        payload: dict[str, Any] = {
            "domain_result": result.result.to_dict(),
            "compliance": result.report.to_dict(),
            "elapsed_seconds": round(elapsed, 3),
        }
        probes = result.result.probes
        for key in ("delegation", "dnssec", "spf", "mail", "hygiene"):
            obj = getattr(probes, key)
            if obj is not None:
                payload.setdefault("analysis", {})[key] = obj.to_dict()
        if probes.errors:
            payload["probe_errors"] = probes.errors
        typer.echo(json.dumps(payload, indent=2, default=str))
    elif fmt in ("markdown", "md"):
        typer.echo(audit_markdown(result))
    else:
        if show_records:
            render_records(console, result.result)
            console.print()
        render_audit(console, result, verbose=verbose)
        console.print(f"[dim]completed in {elapsed:.2f}s[/dim]")

    threshold = _FAIL_LEVELS[fail_on.lower()]
    if threshold is not None and any(
        c.severity.rank <= threshold.rank for c in result.report.checks
    ):
        raise typer.Exit(1)


# --------------------------------------------------------------------------
# lookup / trace / delegation
# --------------------------------------------------------------------------


def _resolve_server(server: str, cfg: Config) -> list[tuple[str, str]]:
    """Turn a server argument (IP, hostname, 'all' or 'auth') into (label, ip) pairs."""
    server = server.lstrip("@")
    if server == "all":
        return [(ns.label or ns.ip, ns.ip) for ns in DNSClient(cfg).nameservers_for("")]
    try:
        ipaddress.ip_address(server)
        return [(server, server)]
    except ValueError:
        pass
    client = DNSClient(cfg)
    addrs = run_sync(client.resolver.addresses(server))
    if not addrs:
        raise typer.BadParameter(f"cannot resolve server {server!r}")
    return [(server, addrs[0])]


def _exchange_json(ex: Exchange) -> dict[str, Any]:
    resp = ex.response

    def section(rrsets: Any) -> list[str]:
        return [line for rr in rrsets for line in rr.to_text().splitlines()]

    return {
        "server": ex.server,
        "qname": ex.qname,
        "rdtype": ex.rdtype,
        "rcode": ex.rcode_text,
        "elapsed_ms": ex.elapsed_ms,
        "tcp": ex.tcp,
        "error": ex.error,
        "flags": dns.flags.to_text(resp.flags).split() if resp is not None else [],
        "answer": section(resp.answer) if resp is not None else [],
        "authority": section(resp.authority) if resp is not None else [],
        "additional": section(resp.additional) if resp is not None else [],
    }


@app.command()
def lookup(
    name: str = typer.Argument(help="Name to look up (an IP address does a PTR lookup)"),
    types: list[str] | None = typer.Argument(None, help="Record type(s), default A"),
    server: list[str] | None = typer.Option(
        None,
        "-s",
        "--server",
        help="Server IP/hostname; 'all' for every configured resolver, "
        "'auth' for the zone's authoritative servers",
    ),
    dnssec: bool = typer.Option(False, "-d", "--dnssec", help="Request DNSSEC records (DO bit)"),
    tcp: bool = typer.Option(False, "--tcp", help="Use TCP"),
    norec: bool = typer.Option(False, "--norec", help="Clear the RD (recursion desired) flag"),
    full: bool = typer.Option(False, "--full", help="Show authority and additional sections"),
    short: bool = typer.Option(False, "--short", help="Print only answer data"),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    timeout: float = typer.Option(3.0, "--timeout", help="Per-query timeout in seconds"),
    config: Path | None = ConfigOpt,
) -> None:
    """dig-style lookup against one or more servers, all queried in parallel."""
    cfg = _load(config)
    qname = name
    try:
        ipaddress.ip_address(name)
        qname = dns.reversename.from_address(name).to_text()
        rdtypes = [t.upper() for t in types] if types else ["PTR"]
    except ValueError:
        rdtypes = [t.upper() for t in types] if types else ["A"]
    try:
        validate_domain(qname)
        for t in rdtypes:
            dns.rdatatype.from_text(t)
    except (ValueError, dns.exception.DNSException) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc

    targets: list[tuple[str, str]] = []
    recursion = not norec
    for s in server or [cfg.nameservers[0].ip if cfg.nameservers else "1.1.1.1"]:
        if s.lstrip("@") == "auth":
            client = DNSClient(cfg)
            servers = run_sync(client.authoritative_servers(qname))
            targets += [(ns.label, ns.ip) for ns in servers]
            recursion = False
        else:
            targets += _resolve_server(s, cfg)

    async def run() -> list[Exchange]:
        return list(
            await asyncio.gather(
                *(
                    exchange(
                        qname,
                        t,
                        ip,
                        timeout,
                        recursion_desired=recursion,
                        dnssec=dnssec,
                        force_tcp=tcp,
                    )
                    for _, ip in targets
                    for t in rdtypes
                )
            )
        )

    results = run_sync(run())
    if output_json:
        typer.echo(json.dumps([_exchange_json(ex) for ex in results], indent=2))
    else:
        render_lookup(_console(), results, full=full, short=short)
    if all(not ex.ok for ex in results):
        raise typer.Exit(2)


@app.command()
def trace(
    name: str = typer.Argument(help="Name to resolve iteratively from the root"),
    rdtype: str = typer.Argument("A", help="Record type"),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    config: Path | None = ConfigOpt,
) -> None:
    """Follow the delegation chain from the root servers, like dig +trace."""
    cfg = _load(config)
    client = DNSClient(cfg)
    try:
        validate_domain(name)
        dns.rdatatype.from_text(rdtype)
    except (ValueError, dns.exception.DNSException) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    result = run_sync(trace_name(name, rdtype, client.resolver, timeout=min(cfg.timeout, 3.0)))
    if output_json:
        typer.echo(json.dumps(result.to_dict(), indent=2))
    else:
        render_trace(_console(), result)
    if result.error:
        raise typer.Exit(1)


@app.command()
def delegation(
    domain: str = typer.Argument(help="Domain (or any name inside the zone)"),
    axfr: bool = typer.Option(False, "--axfr", help="Test whether servers allow zone transfers"),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    config: Path | None = ConfigOpt,
) -> None:
    """Show the zone's delegation and probe every authoritative server directly."""
    cfg = _load(config)
    client = DNSClient(cfg)
    try:
        validate_domain(domain)
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    console = _console()
    with console.status(f"Tracing {domain} from the root…", spinner="dots"):
        rep = run_sync(
            discover_delegation(
                domain,
                client.resolver,
                timeout=min(cfg.timeout, 3.0),
                probe=True,
                axfr=axfr or cfg.test_axfr,
            )
        )
    if output_json:
        typer.echo(json.dumps(rep.to_dict(), indent=2, default=str))
    else:
        render_delegation(console, rep)
    if rep.zone is None or rep.nxdomain:
        raise typer.Exit(1)


# --------------------------------------------------------------------------
# propagation / bench
# --------------------------------------------------------------------------


def _parse_resolvers(values: list[str] | None) -> list[tuple[str, str]] | None:
    if not values:
        return None
    out: list[tuple[str, str]] = []
    for v in values:
        label, sep, ip = v.partition("=")
        if not sep:
            label, ip = v, v
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise typer.BadParameter(f"{v!r}: expected IP or label=IP") from exc
        out.append((label, ip))
    return out


@app.command()
def propagation(
    name: str = typer.Argument(help="Name to check"),
    rdtype: str = typer.Argument("A", help="Record type"),
    resolver: list[str] | None = typer.Option(
        None,
        "--resolver",
        help="Resolver IP or label=IP (repeatable); default: 16 public resolvers",
    ),
    watch: float | None = typer.Option(
        None, "-w", "--watch", help="Re-check every N seconds until consistent"
    ),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    config: Path | None = ConfigOpt,
) -> None:
    """Compare what public resolvers return against the authoritative answer.

    Exit codes: 0 = every resolver matches, 1 = not yet consistent, 2 = error.
    """
    cfg = _load(config)
    try:
        validate_domain(name)
        dns.rdatatype.from_text(rdtype)
        resolvers = _parse_resolvers(resolver)
    except (ValueError, dns.exception.DNSException) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    client = DNSClient(cfg)
    console = _console()

    while True:
        rep = run_sync(
            check_propagation(name, rdtype, client.resolver, resolvers=resolvers, timeout=2.0)
        )
        if output_json:
            typer.echo(json.dumps(rep.to_dict(), indent=2, default=str))
        else:
            if watch and console.is_terminal:
                console.clear()
            render_propagation(console, rep)
        if rep.consistent or not watch:
            break
        if not output_json:
            console.print(f"[dim]re-checking in {watch:.0f}s (Ctrl-C to stop)…[/dim]")
        try:
            time.sleep(watch)
        except KeyboardInterrupt:
            break
        client = DNSClient(cfg)  # fresh cache each round
    if not rep.consistent:
        raise typer.Exit(1)


@app.command()
def bench(
    resolver: list[str] | None = typer.Option(
        None, "--resolver", help="Resolver IP or label=IP (repeatable)"
    ),
    name: list[str] | None = typer.Option(None, "--name", help="Name(s) to query"),
    rounds: int = typer.Option(3, "--rounds", min=1, max=50, help="Passes over the name list"),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    config: Path | None = ConfigOpt,
) -> None:
    """Benchmark resolver latency and reliability."""
    cfg = _load(config)
    try:
        resolvers = _parse_resolvers(resolver)
    except typer.BadParameter as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    if resolvers is None:
        known = {ip: label for label, ip in PUBLIC_RESOLVERS}
        configured = [
            (ns.label or known.get(ns.ip, ns.ip), ns.ip)
            for ns in DNSClient(cfg).nameservers_for("")
        ]
        seen = {ip for _, ip in configured}
        resolvers = configured + [(lbl, ip) for lbl, ip in PUBLIC_RESOLVERS if ip not in seen]
    from dnstool.propagation import BENCH_NAMES

    names = name or BENCH_NAMES
    console = _console()
    with console.status(f"Benchmarking {len(resolvers)} resolvers…", spinner="dots"):
        rows = run_sync(benchmark(resolvers, names=names, rounds=rounds))
    if output_json:
        typer.echo(json.dumps([r.to_dict() for r in rows], indent=2))
    else:
        render_bench(console, rows, rounds, len(names))


# --------------------------------------------------------------------------
# backup / diff / track
# --------------------------------------------------------------------------


def _print_diff(diff: DomainDiff) -> None:
    typer.echo(f"Diff for {diff.domain}")
    typer.echo(
        f"  {diff.old_snapshot.captured_at.isoformat()}"
        f" -> {diff.new_snapshot.captured_at.isoformat()}"
    )
    if not diff.has_changes:
        typer.echo("  No changes.")
        return

    def fmt(record: DNSRecord) -> str:
        return f"{record.type.value} {record.name} ttl={record.ttl} {record.value}"

    if diff.added:
        typer.echo("Added:")
        for r in sorted(diff.added, key=lambda r: (r.type.value, r.name)):
            typer.echo(f"  + {fmt(r)}")
    if diff.removed:
        typer.echo("Removed:")
        for r in sorted(diff.removed, key=lambda r: (r.type.value, r.name)):
            typer.echo(f"  - {fmt(r)}")
    if diff.changed:
        typer.echo("Changed:")
        for change in diff.changed:
            typer.echo(f"  ~ {change['record_key']}")
            for field_name, values in change["changes"].items():
                typer.echo(f"      {field_name}: {values['old']} -> {values['new']}")


def _schedule_for(cfg: Config, domain: str) -> ScheduleConfig:
    """Per-domain schedule config matching ``domain`` from the loaded config."""
    domain_cfg: DomainConfig | None = next(
        (c for k, c in cfg.domains.items() if normalize_domain(k) == normalize_domain(domain)),
        None,
    )
    if domain_cfg:
        return domain_cfg.schedule
    return ScheduleConfig()


@app.command()
def backup(
    domain: str = typer.Argument(help="Domain to backup"),
    output: Path | None = typer.Option(
        None, "-o", "--output", help="Also write snapshot to this file"
    ),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    source: str | None = typer.Option(
        None, "--source", help="authoritative or recursive (default: config backup_source)"
    ),
    config: Path | None = typer.Option(None, "-c", "--config", help="Config file path"),
) -> None:
    """Take a backup of all DNS records for a domain.

    Records are read from the zone's authoritative servers by default, so TTL
    changes are detected exactly; use --source recursive to read from the
    configured resolvers instead.

    Exit codes: 0 = success with no change (or first backup), 1 = success with
    changes, 2 = error.
    """
    ensure_dirs()
    cfg = _load(config)
    store = SnapshotStore(cfg)
    client = DNSClient(cfg, timeout=cfg.timeout)
    if source is not None and source not in BACKUP_SOURCES:
        typer.echo(f"Error: --source must be one of {', '.join(BACKUP_SOURCES)}", err=True)
        raise typer.Exit(2)

    if not output_json:
        typer.echo(f"Backing up DNS records for {domain}...")

    try:
        snapshot = store.capture(domain, client, source=source)
    except (DNSEngineError, ValueError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc

    history = log_run(store, snapshot.domain)

    path = store.saved_path(snapshot)
    if output:
        snapshot.save(str(output))

    if output_json:
        typer.echo(json.dumps(snapshot.to_dict(), indent=2))
    else:
        counts = {t.value: len(recs) for t, recs in snapshot.records.items() if recs}
        summary = ", ".join(f"{k}={v}" for k, v in counts.items()) if counts else "none"
        typer.echo(f"Saved snapshot for {snapshot.domain} to {path}")
        typer.echo(f"  Captured at {snapshot.captured_at.isoformat()} ({snapshot.source} servers)")
        typer.echo(f"  Records found: {summary}")
        typer.echo(f"  Keeping up to {store.max_snapshots_for(domain)} snapshots for this domain.")
        if output:
            typer.echo(f"  Wrote a copy to {output}")

    if history.status == ChangeStatus.CHANGED:
        raise typer.Exit(1)


@app.command()
def diff(
    domain: str = typer.Argument(help="Domain to diff"),
    snapshot1: str | None = typer.Option(
        None, "--snapshot1", help="First (older) snapshot timestamp"
    ),
    snapshot2: str | None = typer.Option(
        None, "--snapshot2", help="Second (newer) snapshot timestamp"
    ),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    config: Path | None = typer.Option(None, "-c", "--config", help="Config file path"),
) -> None:
    """Show diff between two snapshots of a domain (defaults to the latest two)."""
    ensure_dirs()
    cfg = _load(config)
    store = SnapshotStore(cfg)

    try:
        diff_result = store.diff(domain, snapshot1, snapshot2)
    except (NoSnapshotsError, SnapshotNotFoundError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1) from exc

    if output_json:
        typer.echo(json.dumps(diff_result.to_dict(), indent=2))
        return
    _print_diff(diff_result)


@app.command()
def track(
    domain: str | None = typer.Argument(None, help="Domain to track (omit with --list)"),
    remove: bool = typer.Option(False, "--remove", help="Remove the domain from tracking"),
    list_domains: bool = typer.Option(False, "--list", help="List tracked domains"),
    output_json: bool = typer.Option(False, "--json", help="Output as JSON"),
    config: Path | None = typer.Option(None, "-c", "--config", help="Config file path"),
) -> None:
    """Manage the tracked-domains list."""
    ensure_dirs()
    cfg = _load(config)
    registry = TrackedRegistry()

    if list_domains:
        entries = registry.list()
        if output_json:
            typer.echo(json.dumps([e.to_dict() for e in entries], indent=2))
            return
        if not entries:
            typer.echo("No tracked domains.")
            return
        typer.echo(f"Tracked domains ({len(entries)}):")
        for entry in entries:
            schedule = entry.schedule
            status = "enabled" if schedule.enabled else "disabled"
            cron = f" cron={schedule.cron}" if schedule.cron else ""
            typer.echo(
                f"  {entry.domain}  [{status}]{cron}"
                f" (tracked since {entry.added_at.date().isoformat()})"
            )
        return

    if domain is None:
        typer.echo("Error: provide a domain (or use --list).", err=True)
        raise typer.Exit(1)

    if remove:
        try:
            removed = registry.remove(domain)
        except DomainNotTrackedError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(1) from exc
        if output_json:
            typer.echo(json.dumps({"removed": removed.domain}, indent=2))
        else:
            typer.echo(f"Removed {removed.domain} from tracking.")
        return

    entry = registry.add(domain, _schedule_for(cfg, domain))
    if output_json:
        typer.echo(json.dumps(entry.to_dict(), indent=2))
        return

    schedule = entry.schedule
    state = "enabled" if schedule.enabled else "disabled"
    cron = f", cron={schedule.cron}" if schedule.cron else ""
    typer.echo(f"Now tracking {entry.domain} (added at {entry.added_at.isoformat()}).")
    typer.echo(f"  Schedule: {state}{cron}, notify_on_change={schedule.notify_on_change}")


@app.command()
def init_config(
    force: bool = typer.Option(False, "--force", help="Overwrite existing config"),
) -> None:
    """Initialize a default configuration file."""
    if CONFIG_FILE.exists() and not force:
        typer.echo(f"Config already exists at {CONFIG_FILE}")
        typer.echo("Use --force to overwrite.")
        raise typer.Exit(1)

    path = save_default_config()
    typer.echo(f"Default config saved to {path}")


@app.command()
def version() -> None:
    """Show version information."""
    typer.echo(f"dnstool v{__version__}")


@app.command("checks")
def list_checks() -> None:
    """List the available checks, grouped by category."""
    console = Console(highlight=False)
    for cat in CheckCategory:
        names = [n for n, c in CHECK_CATEGORY.items() if c == cat]
        if not names:
            continue
        console.print(f"[bold]{CATEGORY_TITLES[cat]}[/bold] [dim]({cat.value})[/dim]")
        for name in names:
            doc = (CHECK_REGISTRY[name].__doc__ or "").strip().splitlines()[0].replace("``", "")
            default = "" if name in DEFAULT_CHECKS else " [dim](not default)[/dim]"
            console.print(f"  {name:<20} {doc}{default}")


if __name__ == "__main__":
    app()
