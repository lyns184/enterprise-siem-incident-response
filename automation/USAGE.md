# Offline event analyzer usage

Run from the repository root with Python 3.11 or newer. The analyzer uses the standard library and reads local exports.

```powershell
python -B automation/sample_data.py --out-dir out/synthetic-inputs
python -B src/security_event_analyzer.py --suricata out/synthetic-inputs/eve.jsonl --windows out/synthetic-inputs/windows.csv --windows out/synthetic-inputs/windows.json --linux out/synthetic-inputs/auth.log --pfsense out/synthetic-inputs/pfsense.log --syslog-year 2026 --assume-tz=+07:00 --output out/timeline.csv
python -B -m unittest discover -s tests -v
```

The example uses fictional hosts, reserved IPs, and a training marker. It yields nine events from eleven records, with three warnings for a deliberately malformed line, a repeated alert, and a yearless timestamp normalized using the supplied context. The generator requires fresh sample filenames. The `out/` directory is ignored by Git.

| Option | Supported input |
| --- | --- |
| `--suricata` | EVE JSONL with `timestamp` and `event_type`. Host and direction are captured when present. |
| `--windows` | CSV, JSON object or array, JSON object with an `events` array, or JSONL. Supports flat export fields such as `TimeCreated`, `Id`, and `MachineName`, plus nested `System` and `EventData` and `data.win` objects. Converts 4624/4625 and 4768/4769 into named event types. |
| `--linux` | Text syslog with an ISO timestamp, RFC 3164-style timestamp, or RFC 5424 envelope. Recognizes common OpenSSH and PAM authentication messages. |
| `--pfsense` | Timestamped text syslog containing IPv4 or IPv6 `filterlog` CSV. Ports apply to supported transport protocols. |

Each option is repeatable. Use UTF-8 exports and supply `--assume-tz` for timestamps without an offset and `--syslog-year` for yearless syslog. Use separate runs for year boundaries or different offsets when the exports lack that context. Timestamped events are ordered in UTC. Rows without a usable timestamp remain in the evidence index as rejected. An unreadable input or report destination stops the run.

| Report | Contents |
| --- | --- |
| `timeline.csv` | UTC event time, source and host, direction, endpoints, protocol, event type, source signature or event ID, origin, and match confidence. `--output` sets this report's path. |
| `alert-summary.json` | Counts by source, type, Suricata signature ID, record outcome, and warning code. |
| `evidence-index.csv` | Input filename with physical start line or JSON record number, disposition, and a SHA-256 fingerprint when decoded. Accepted events and repeats share an analysis ID. |
| `warnings.json` | Structured warnings with source, location, code, and field. |

Keep original exports in analyst-controlled storage and use the report locators to retrieve them. The hashes cover decoded JSON/CSV values with stable key order, or stripped syslog lines, and deduplication is within each source type. Repeated decoded records collapse into one timeline event. Match confidence describes parsing and timestamp context. It does not assign incident severity or establish a causal link.

Exit status is `0` after a normal run, `1` when `--strict` finds warnings and has written the reports, and `2` for invocation or file errors. Use a dedicated output directory per run. Successfully generated reports replace files with the same names. Keep local inputs and generated reports outside the Git index, and sanitize selected evidence before sharing. CSV output prefixes formula-like text with an apostrophe.

The pfSense field positions follow the vendor's raw filter format. [Netgate raw filter log format](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html)
