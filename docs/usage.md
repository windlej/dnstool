# Using dnstool

`dnstool` is a one-shot CLI wrapped by a Textual TUI. It needs no daemon or
server. Its only state is a few plain-text files under `~/.config/dnstool/`.
For periodic backups, see [scheduling.md](scheduling.md).

## Contents

1. [Installation](#installation)
2. [Configuration](#configuration)
3. [CLI reference](#cli-reference)
4. [The TUI](#the-tui)
5. [How the checks work](#how-the-checks-work)
6. [Where data is stored](#where-data-is-stored)

## Installation

```sh
python -m venv .venv
.venv/bin/pip install -e .
.venv/bin/dnstool --help
```

Requires Python 3.10+. `dnstool` needs outbound UDP and TCP port 53 to arbitrary
servers: it talks to the root, TLD and authoritative servers directly, not only
to your resolver. MTA-STS checks also fetch one HTTPS URL per domain.

## Configuration

Everything works with defaults. To see and edit them:

```sh
dnstool init-config          # writes ~/.config/dnstool/config.toml
dnstool init-config --force  # overwrite
```

| Setting | Purpose |
|---|---|
| `nameservers` | Recursive resolvers to query (`ip`, optional `label`, `timeout`) |
| `use_system_resolver` | Also query the OS resolver(s) |
| `timeout` | Per-query timeout in seconds |
| `record_types` | Record types fetched by `check`/`backup` |
| `checks` | Checks to run (`dnstool checks` lists them) |
| `dkim_selectors` | Extra DKIM selectors to probe; selectors can't be listed through DNS |
| `hygiene_hosts` | Hostname labels probed for dangling CNAMEs (default: ~55 common ones) |
| `test_axfr` | Attempt a zone transfer against each authoritative server |
| `fetch_mta_sts` | Fetch the MTA-STS policy over HTTPS |
| `backup_source` | `authoritative` (default) or `recursive` |
| `max_snapshots` | Snapshots kept per domain |
| `[domains."example.com"]` | Per-domain `record_types`, `checks`, `dkim_selectors`, `tags` |
| `[domains."example.com".backup]` | Per-domain `record_types`, `max_snapshots` |
| `[domains."example.com".schedule]` | Schedule metadata (see `scheduling.md`) |

Upgrading from 0.1: if your `checks` list is exactly the old default list, it
is upgraded to the new defaults automatically. Custom lists are left alone, so
add the new check names yourself if you want them.

## CLI reference

Most commands take `--json` for machine-readable output and `-c/--config PATH`.

### `check`: audit a domain

```sh
dnstool check example.com
dnstool check example.com --only email          # categories: email dnssec delegation records hygiene
dnstool check example.com --only spf,dmarc --skip bimi
dnstool check example.com -A                    # fetch records from the authoritative servers
dnstool check example.com --selector s2024      # extra DKIM selector(s)
dnstool check example.com --axfr                # also test zone transfers
dnstool check example.com -r -v                 # print records and every detail
dnstool check example.com -f markdown > report.md
dnstool check example.com --json
dnstool check example.com --fail-on critical    # exit 1 on any critical finding
```

Exit codes: `0` done, `1` a finding reached the `--fail-on` level, `2` error.

### `lookup`: dig-style queries

```sh
dnstool lookup example.com                       # A via the first configured resolver
dnstool lookup example.com MX TXT -s 1.1.1.1 -s 8.8.8.8
dnstool lookup example.com SOA -s auth --dnssec  # every authoritative server, no recursion
dnstool lookup example.com A -s all              # every configured resolver
dnstool lookup 192.0.2.1                         # an IP does a PTR lookup
dnstool lookup example.com TXT --tcp --full      # TCP; show authority/additional
dnstool lookup example.com --short               # answer data only
```

All server × type combinations are queried in parallel. Each response shows
the rcode, flags, EDNS payload, transport and timing.

### `trace`: resolve from the root

```sh
dnstool trace www.example.com
dnstool trace example.com MX --json
```

Shows every hop: the zone, which server answered, response time, the referral
it handed out (NS set, whether a DS was present, and how many glue records),
and the final answer. Exit code `1` if resolution fails.

### `delegation`: nameserver health

```sh
dnstool delegation example.com
dnstool delegation example.com --axfr
```

Compares the parent's NS set and glue with the zone's own NS records, then
probes every nameserver address directly for the authoritative (AA) flag, SOA
serial, response time, TCP and EDNS support, open recursion and, optionally,
AXFR.

### `propagation`: has a change reached the resolvers?

```sh
dnstool propagation www.example.com A
dnstool propagation example.com MX --watch 15            # re-check until consistent
dnstool propagation example.com A --resolver corp=10.0.0.53 --resolver 1.1.1.1
```

Asks the authoritative servers for the current answer and compares it with 15
public resolvers. Public resolvers are anycast, so you see the instance nearest
to you. When the authoritative servers rotate or geo-target their answers, only
the response code and CNAME chain are compared. Exit code `0` when consistent,
`1` otherwise.

### `bench`: resolver performance

```sh
dnstool bench
dnstool bench --resolver 1.1.1.1 --resolver home=192.168.1.1 --rounds 5
dnstool bench --name example.com --name example.net
```

### `backup` / `diff`: change tracking

```sh
dnstool backup example.com                 # snapshot from the authoritative servers
dnstool backup example.com --source recursive
dnstool diff example.com                   # latest two snapshots
dnstool diff example.com --snapshot1 20260901 --snapshot2 20260915
```

Backups read the zone's own servers by default, so the TTLs are the configured
values and TTL changes show up in diffs. Snapshots taken from recursive
resolvers ignore TTLs when diffed, because caches count them down. Exit codes
for `backup`: `0` no change (or first backup), `1` changed, `2` error.

### `track`, `checks`, `init-config`, `version`, `tui`

```sh
dnstool track example.com | --list | example.com --remove
dnstool checks           # list every check and its category
dnstool tui
```

## The TUI

```sh
dnstool tui
```

The dashboard is home. Every tool opens on top of it, and `Escape` goes back
one screen. Global keys (when no text field has focus):

| Key | Tool |
|---|---|
| `c` | Check (audit) a domain |
| `l` | Lookup / trace |
| `n` | Delegation & nameservers |
| `p` | Propagation |
| `b` / `d` | Backup / diff (the selected domain on the dashboard) |
| `t` | Manage tracked domains |
| `h` | Home (dashboard) |
| `Ctrl+P` | Command palette |
| `q` | Quit |

- **Dashboard**: tracked domains with score, critical and warning counts, last
  snapshot and last change. `a` audits every tracked domain concurrently;
  `Enter` opens the full check.
- **Check**: score and per-category scores, plus tabs:
  - **Findings**: sorted worst first. The panel below shows details and the
    suggested fix for the highlighted row.
  - **Records**
  - **Delegation**: the nameserver table and root trace.
  - **Email**: the SPF include tree, DKIM keys, MX hosts with reverse DNS,
    MTA-STS, TLS-RPT, BIMI and DMARC.

  `r` re-runs, `b` backs up, `e` exports a Markdown report to the current
  directory.
- **Lookup**: name, type, server (`IP`, `all` or `auth`), and toggles for
  DNSSEC, TCP, full sections and trace-from-root. Results accumulate in the
  log, so you can compare runs.
- **Delegation**: the same output as the CLI. `x` tests zone transfers.
- **Propagation**: `w` toggles watch mode (re-checks every 15 seconds and rings
  the bell when everything is consistent).
- **Backup**: takes a snapshot, logs it, and shows what changed since the last
  one. `d` opens the diff.
- **Diff**: pick any two snapshots with space, then `D`.

## How the checks work

Running `check` has two phases:

1. **Gather.** The base record query and an iterative trace from the root run
   concurrently. The trace finds the zone apex, the parent's delegation and
   every authoritative server. Then the email, SPF, DNSSEC and hygiene
   analyses run concurrently through a shared, de-duplicating resolver cache.
2. **Evaluate.** Each check reads what it needs and returns one or more
   findings, with a severity, details and a suggested fix.

Checks degrade gracefully. If an analysis fails (for example, the network
blocks port 53 to the root servers), the failure is listed as a probe error
and checks fall back to the records they have.

Scoring: a pass earns full credit, a warning half, a critical none;
informational findings are excluded. A domain that doesn't exist (NXDOMAIN)
gets one critical `domain_exists` finding instead of a list of misleading
"missing record" failures.

## Where data is stored

| Path | Contents |
|---|---|
| `~/.config/dnstool/config.toml` | Configuration |
| `backups/<domain>/<timestamp>.json` | Snapshots (plain JSON, with their `source`) |
| `tracked/<domain>.json` | Tracked domains |
| `history/<domain>.log` | One line per backup run: `INITIAL`, `NO_CHANGE` or `CHANGED` |

Snapshots are plain JSON: read them, version them, or archive them as you like.
