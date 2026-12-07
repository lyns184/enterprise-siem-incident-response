"""Build an offline UTC timeline from security telemetry exports."""

import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import NamedTuple

from event_parsers import Clock, PARSERS, RecordError, normalize, parse_offset


TIMELINE_FIELDS = (
    "analysis_id", "timestamp", "host", "source", "direction",
    "src_ip", "src_port", "dest_ip", "dest_port", "protocol", "event_type",
    "signature", "event_id", "action", "evidence_file", "evidence_locator",
    "match_confidence",
)
EVIDENCE_FIELDS = (
    "analysis_id", "source", "evidence_file", "evidence_locator",
    "status", "record_sha256",
)


class Observation(NamedTuple):
    locator: str | None
    record: object = None
    problem: tuple[str, str] | None = None


def reject_constant(_):
    raise ValueError("Nonstandard JSON constant")


def read_json(text):
    return json.loads(text, parse_constant=reject_constant)


def read_structured_row(line, locator):
    try:
        return Observation(locator, read_json(line))
    except (ValueError, RecursionError):
        return Observation(locator, problem=("malformed_json", "record"))


def read_windows_json(stream):
    try:
        data = read_json(stream.read())
    except (ValueError, RecursionError):
        yield Observation("record:1", problem=("malformed_json", "document"))
        return
    if isinstance(data, dict) and isinstance(data.get("events"), list):
        data = data["events"]
    if isinstance(data, list):
        for index, record in enumerate(data, 1):
            yield Observation(f"record:{index}", record)
    else:
        yield Observation("record:1", data)


def read_windows_csv(stream):
    reader = csv.reader(stream, strict=True)
    try:
        header = next(reader, None)
    except csv.Error:
        yield Observation("line:1", problem=("malformed_csv", "header"))
        return
    if header is None or not any(header):
        return
    header = [key.strip() for key in header]
    if len({key.casefold() for key in header}) != len(header) or not all(header):
        yield Observation("line:1", problem=("invalid_value", "csv_header"))
        return
    while True:
        locator = f"line:{reader.line_num + 1}"
        try:
            row = next(reader, None)
        except csv.Error:
            yield Observation(locator, problem=("malformed_csv", "record"))
            return
        if row is None:
            return
        if not row:
            continue
        if len(row) != len(header):
            yield Observation(locator, problem=("malformed_csv", "column_count"))
        else:
            yield Observation(locator, dict(zip(header, row)))


def read_observations(source, path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        if source == "windows" and path.suffix.lower() == ".csv":
            yield from read_windows_csv(stream)
        elif source == "windows" and path.suffix.lower() == ".json":
            yield from read_windows_json(stream)
        elif source == "windows" and path.suffix.lower() != ".jsonl":
            yield Observation(None, problem=("unknown_schema", "file_extension"))
        else:
            for number, line in enumerate(stream, 1):
                line = line.strip()
                if not line:
                    continue
                locator = f"line:{number}"
                if source in {"suricata", "windows"}:
                    yield read_structured_row(line, locator)
                else:
                    yield Observation(locator, line)


def record_hash(record):
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def analyze(inputs, clock):
    evidence, warnings = [], []
    originals = {}
    for source, path in inputs:
        observed = False
        for observation in read_observations(source, path):
            observed = True
            origin = {"source": source, "evidence_file": path.as_posix(),
                      "evidence_locator": observation.locator or ""}
            entry = {**origin, "status": "rejected"}
            evidence.append(entry)
            if observation.problem:
                code, field = observation.problem
                warnings.append({**origin, "code": code, "field": field})
                continue
            try:
                digest = record_hash(observation.record)
                entry["record_sha256"] = digest
                event, issues = normalize(source, observation.record, clock)
            except RecordError as error:
                warnings.append({**origin, "code": error.code, "field": error.field})
                continue
            except RecursionError:
                warnings.append({**origin, "code": "malformed_json", "field": "record"})
                continue

            key = (source, digest)
            if key in originals:
                entry.update(status="duplicate", original=key)
                warnings.append({**origin, "code": "duplicate_event", "field": "record"})
            else:
                entry.update(status="accepted", original=key)
                originals[key] = {**event, **origin}
                warnings.extend({**origin, "code": code, "field": field} for code, field in issues)
        if not observed:
            warnings.append({"source": source, "evidence_file": path.as_posix(),
                             "evidence_locator": "", "code": "empty_input", "field": "file"})

    timeline = sorted(originals.values(), key=lambda row: datetime.fromisoformat(row["timestamp"]))
    for number, row in enumerate(timeline, 1):
        row["analysis_id"] = f"EVT-{number:06d}"
    for entry in evidence:
        if "original" in entry:
            entry["analysis_id"] = originals[entry.pop("original")]["analysis_id"]
    return timeline, evidence, warnings


def summarize(inputs, timeline, evidence, warnings):
    statuses = Counter(row["status"] for row in evidence)
    alerts = Counter(row.get("event_id") or "unknown"
                     for row in timeline if row["source"] == "suricata" and row["event_type"] == "alert")
    return {
        "input_files": len(inputs),
        "records_seen": len(evidence),
        "events_written": len(timeline),
        "duplicate_records": statuses["duplicate"],
        "rejected_records": statuses["rejected"],
        "warnings": len(warnings),
        "events_by_source": dict(Counter(row["source"] for row in timeline)),
        "events_by_type": dict(Counter(row["event_type"] for row in timeline)),
        "suricata_alerts_by_signature_id": dict(alerts),
        "warnings_by_code": dict(Counter(row["code"] for row in warnings)),
    }


def csv_cell(value):
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def write_csv(path, fields, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\r\n")
        writer.writerow(fields)
        writer.writerows([csv_cell(row.get(field, "")) for field in fields] for row in rows)


def write_json(path, data):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")


def report_paths(output, inputs):
    paths = [output, *(output.with_name(name) for name in
                      ("alert-summary.json", "evidence-index.csv", "warnings.json"))]
    protected = [path for _, path in inputs]
    for path in paths:
        if path.exists() and not path.is_file():
            raise ValueError(f"Report destination must be a regular file: {path}")
        for other in protected:
            if path.resolve() == other.resolve() or (
                path.exists() and other.exists() and path.samefile(other)
            ):
                raise ValueError(f"Conflicting report path: {path}")
        protected.append(path)
    return paths


def write_reports(paths, inputs, timeline, evidence, warnings):
    parent = paths[0].parent
    parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=parent, prefix=".analyzer-") as temporary:
        staging = Path(temporary)
        staged = [staging / f"report-{index}" for index in range(len(paths))]
        write_csv(staged[0], TIMELINE_FIELDS, timeline)
        write_json(staged[1], summarize(inputs, timeline, evidence, warnings))
        write_csv(staged[2], EVIDENCE_FIELDS, evidence)
        write_json(staged[3], warnings)
        for draft, destination in zip(staged, paths):
            draft.replace(destination)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for source in PARSERS:
        parser.add_argument(f"--{source}", action="append", type=Path, default=[],
                            help=f"{source} export file (repeatable)")
    parser.add_argument("--output", type=Path, required=True, help="timeline CSV path")
    parser.add_argument("--assume-tz", help="fixed timezone for naive timestamps, e.g. +07:00 or UTC")
    parser.add_argument("--syslog-year", type=int, help="calendar year of yearless syslog entries")
    parser.add_argument("--strict", action="store_true", help="exit 1 after reporting any warnings")
    args = parser.parse_args(argv)
    inputs = [(source, path) for source in PARSERS for path in getattr(args, source)]
    if not inputs:
        parser.error("provide at least one source export")
    if args.syslog_year is not None and not 1 <= args.syslog_year <= 9999:
        parser.error("--syslog-year must be between 1 and 9999")
    try:
        offset = parse_offset(args.assume_tz) if args.assume_tz is not None else None
    except ValueError as error:
        parser.error(f"--assume-tz {error}")
    try:
        paths = report_paths(args.output, inputs)
        timeline, evidence, warnings = analyze(inputs, Clock(offset, args.syslog_year))
        write_reports(paths, inputs, timeline, evidence, warnings)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Analyzer error: {error}", file=sys.stderr)
        return 2
    print(f"Wrote {len(timeline)} events and {len(warnings)} warnings to {args.output.parent}")
    return 1 if args.strict and warnings else 0


if __name__ == "__main__":
    sys.exit(main())
