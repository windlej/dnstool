# dnstool

A DNS analysis tool for the terminal: a scriptable CLI plus a Textual TUI.
It covers the jobs you'd otherwise spread across `dig`, online checkers and
homegrown scripts.

| Job | Command | What it does |
|---|---|---|
| **Audit** | `dnstool check example.com` | ~25 checks across email auth, DNSSEC, delegation, records and hygiene, scored per category with fixes |
| **Lookup** | `dnstool lookup example.com MX -s all` | dig-style queries against any set of servers in parallel (`-s auth` for the zone's own servers) |
| **Trace** | `dnstool trace www.example.com` | Iterative resolution from the root, showing every referral, glue and DS |
| **Delegation** | `dnstool delegation example.com` | Parent vs zone NS sets, glue, and a direct probe of every authoritative server (AA, serial, TCP, EDNS, open recursion, AXFR) |
| **Propagation** | `dnstool propagation www.example.com A --watch 15` | Authoritative answer vs 15 public resolvers; watch until consistent |
| **Benchmark** | `dnstool bench` | Resolver latency (p50/p90) and reliability |
| **Backup / diff** | `dnstool backup example.com` | Snapshots from the authoritative servers, diffs with exact TTLs, script-friendly exit codes |
| **TUI** | `dnstool tui` | Dashboard of tracked domains, audit-all, and every tool above |

## What the audit checks

- **Email**: DMARC (policy, pct, sp, inheritance from the organizational
  domain, *external report authorization*), DKIM (36+ common selectors plus
  your own, key size, testing/revoked keys), SPF (full include tree, the
  10-lookup and 2-void-lookup limits, syntax, loops), MX (resolution, CNAME
  targets, null MX, reverse DNS), MTA-STS (TXT *and* the HTTPS policy,
  including whether it covers every MX), TLS-RPT, BIMI.
- **DNSSEC**: real validation. DS ↔ DNSKEY chain of trust, DNSKEY/SOA
  signatures, signature expiry, deprecated algorithms/digests, NSEC3
  iterations, CDS automation, and a cross-check with a validating resolver.
- **Delegation**: NS count, lame servers, unreachable servers, SOA serial
  drift, parent/child NS mismatch, missing or stale glue, network diversity,
  TCP/EDNS support, open recursion, optional AXFR test.
- **Records**: SOA timers, NS, CAA (including unknown tags), TXT string sizes.
- **Hygiene**: dangling CNAMEs that allow subdomain takeover (S3, Azure,
  Heroku, GitHub Pages and 30+ more), apex CNAMEs, wildcards, hostnames that
  SERVFAIL.

Scores: a pass earns full credit, a warning half, a critical none.
Informational findings don't affect the score.

## Speed

The engine is fully async (dnspython's asyncio transports). Every server,
record type and probe runs concurrently, and requests to slow resolvers are
hedged: after 250 ms the next resolver is asked as well. A complete audit
(about 300 queries, a root trace and server probes) typically takes **0.6–1
second**.

## Install

```sh
python -m venv .venv
.venv/bin/pip install -e .
.venv/bin/dnstool --help
```

Python 3.10+. No root or daemons needed.

## CI usage

```sh
dnstool check example.com --fail-on critical --format markdown > dns-report.md
```

`--fail-on critical|warning` makes the exit code 1 when a finding reaches that
level; `--json` emits everything, including the raw analyses.

See [docs/usage.md](docs/usage.md) for the full guide and
[docs/scheduling.md](docs/scheduling.md) for periodic backups with cron,
launchd or Task Scheduler.
