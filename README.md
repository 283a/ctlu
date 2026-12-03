<div align="center">
<pre>
   _____ _______ _     _    _
  / ____|__   __| |   | |  | |
 | |       | |  | |   | |  | |
 | |       | |  | |   | |  | |
 | |____   | |  | |___| |__| |
  \_____|  |_|  |______\____/

</pre>
</div>

# CTLU - Certificate Transparency Log Utility

`ctlu` is a command-line utility for the Certificate Transparency (CT) logs.
It can fetch CT log entries by date range or index range, locate the entry index nearest to a timestamp or monitor the CT log/s.
For either a single log or multiple logs provided with a txt file or create a log list of active logs from the chrome log lists.
It can also resolve domains, collected, using the public cloudflare or google resolver.  

Supports CT version 1 from the RFC 6962, version 2 support planned.

## Usage

```text
ctlu <COMMAND>
```

Available commands:

- `ctl` — query/crawl one or more Certificate Transparency logs
- `dns` — run DNS resolving for domains
- `help` — help

```bash
ctlu --help
ctlu ctl --help
```

### Crawler

```text
ctlu ctl [OPTIONS]
```

Choose at most one source option:

| Option | Description |
| --- | --- |
| `-u, --ct-log-url <URL>` | Single CT log URL |
| `-f, --url-file <PATH>` | CT log URLs from a text file, one URL per line |
| `None` | Chrome log list, given date or now

Example URL file:

```text
https://ct.googleapis.com/logs/us1/argon2026h1/
https://ct.cloudflare.com/logs/nimbus2026/
```

Chrome log lists are available: 
- https://googlechrome.github.io/CertificateTransparency/log_lists.html
- https://www.gstatic.com/ct/log_list/v3/log_list.json
- https://www.gstatic.com/ct/log_list/v3/all_logs_list.json


The `ctl` command has three mutually exclusive modes.

Fetch date range:

Use `-s` \ `--start-date`  and, optionally, `-e` \ `--end-date`:

```bash
ctlu ctl --ct-log-url https://<log server> --start-date 2026-08-01 --end-date 2026-08-02
```

- The start date/time is inclusive.
- The end date/time is exclusive.
- `--end-date` requires `--start-date`.

Search timestamp/datetime UTC index.

Use `-t` \ `--search-timestamp`:

```bash
ctlu ctl --ct-log-url https://<log server> --search-timestamp 2026-08-01T12:30
```

Fetch index range:

Use both `-i` \ `--start-index` and `-j` \ `--end-index`:

```bash
ctlu ctl --ct-log-url https://<log server> --start-index 1000 --end-index 1100
```

Options:

| Short | Long | Value | Notes |
| --- | --- | --- | --- |
| `-s` | `--start-date` | Date/time | Inclusive; conflicts with timestamp and index modes. |
| `-e` | `--end-date` | Date/time | Exclusive; requires `--start-date`. |
| `-t` | `--search-timestamp` | Date/time | Conflicts with date-range and index modes. |
| `-i` | `--start-index` | `u64` | Requires `--end-index`. |
| `-j` | `--end-index` | `u64` | Requires `--start-index`. |
| `-u` | `--ct-log-url` | URL | Conflicts with `--url-file`. |
| `-f` | `--url-file` | Path | Conflicts with `--ct-log-url`. |

Accepted date/time formats (UTC):

YYYY-MM-DD and YYYY-MM-DDTHH:MM

Examples:

2026-08-01

2026-08-01T12:30

### DNS

```text
ctlu dns
```

Work in  progress.

### More examples

Fetch CT logs from file for one day:

```bash
ctlu ctl -f ct-logs.txt -s 2026-08-01 -e 2026-08-02
```

Fetch from a starting date without specifying an end date, all chrome logs:

```bash
ctlu ctl -s 2026-08-01
```

## Output

### SQLite (domain mode)

(currently, work in progress)

The crawler writes domain results to `data/domains.db`, creating the database
and table if needed. The current domain parser extracts DNS names from
certificate SANs, falling back to the common name, and skips precertificates.

Each domain has one row:

| Column | Description |
| --- | --- |
| `domain` | Domain name; primary key |
| `seen_count` | Number of times the domain was encountered |
| `first_seen` | CT entry timestamp, in Unix milliseconds, from the first encounter |
| `last_seen` | CT entry timestamp, in Unix milliseconds, from the latest processed encounter |

Open the database with the SQLite CLI:

```bash
sqlite3 data/domains.db
```

List the most frequently encountered domains:

```sql
SELECT domain, seen_count
FROM domains
ORDER BY seen_count DESC
LIMIT 20;
```

Display the stored timestamps as UTC date/time values. SQLite's `datetime()`
expects seconds, so divide the stored millisecond values by 1000:

```sql
SELECT
    domain,
    seen_count,
    datetime(first_seen / 1000.0, 'unixepoch') AS first_seen_utc,
    datetime(last_seen / 1000.0, 'unixepoch') AS last_seen_utc
FROM domains
ORDER BY first_seen;
```

Find domains containing a name:

```sql
SELECT domain, seen_count
FROM domains
WHERE domain LIKE '%example.com%'
ORDER BY domain;
```

Domain mode with SQLite output is the currently implemented parsing/output
combination. Certificate parsing and additional parser/output modes are not yet
implemented.

## Build


```bash
cargo build --release
```

The executable is in `target/release/`.

In development:

```bash
cargo run -- --help
```

## Work in Progress

- additional parser modes
- additional output modes

## Rate Limits

Measured rate-limits and batch sizes:

| Log | Rate limit (fetches/s) | Batch size |
| --- | ---: | ---: |
| Google Xenon 2026H2 | 60+ | 32 |
| Google Argon 2026H2 | 25 | 32 |
| Cloudflare Nimbus 2026 | 4.7 | 256 |
| DigiCert Wyvern 2026H2 | 4 | 256 |
| Sectigo Elephant 2026H2 | 3 (initial); 40 | 256 |
| TrustAsia CT2026-A | 1.5 | 32 |

From germany, september 2026.

Batch sizes are the length of the entry list in the response from the CT log.

## Related Repositories

- https://github.com/mpalmer/scrape-ct-log
- https://github.com/google/certificate-transparency-community-site/blob/master/docs/google/fetch-logs.md#api-and-server-behaviours
- https://github.com/jonaslejon/ct-monitor
- https://github.com/calidog/certstream-server


## Architecture

The utility functions support a modular pipeline architecture, with individual configurable parts.

Crawler:

fetcher -> parser -> writer

DNS:

reader -> resolver -> writer

## CT logs:

RFC 6962:

### STH
tree_size: 
timestamp:
sha256_root_hash:	
tree_head_signature:	

RFC 

WIP





