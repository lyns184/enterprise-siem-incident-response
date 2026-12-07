import csv
import hashlib
import json
import subprocess
import sys
import unittest
from datetime import timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from src.event_parsers import Clock, RecordError, normalize, parse_offset


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "src" / "security_event_analyzer.py"
UTC_CLOCK = Clock(timezone.utc, 2026)
EVE = {
    "timestamp": "2026-12-06T08:00:00Z",
    "host": "sensor", "direction": "to_server", "event_type": "flow",
}


class ParserTests(unittest.TestCase):
    def test_missing_timestamp(self):
        with self.assertRaisesRegex(RecordError, "missing_value: timestamp"):
            normalize("suricata", {"event_type": "flow"}, UTC_CLOCK)

    def test_unknown_schema(self):
        for source, record in (("suricata", {"timestamp": EVE["timestamp"]}),
                               ("windows", ["unrecognized"]), ("linux", "opaque line"),
                               ("pfsense", "Dec  6 08:00:00 fw dhcpd: unrelated")):
            with self.subTest(source=source), self.assertRaisesRegex(RecordError, "unknown_schema"):
                normalize(source, record, UTC_CLOCK)

    def test_mixed_timezone(self):
        values = ["2026-12-06T15:00:00+0700", "2026-12-06T03:00:00-05:00",
                  "2026-12-06T08:00:00Z", "2026-12-06T08:00:00+00:00"]
        for value in values:
            with self.subTest(value=value):
                event, warnings = normalize("suricata", {**EVE, "timestamp": value}, UTC_CLOCK)
                self.assertEqual(event["timestamp"], EVE["timestamp"])
                self.assertEqual(warnings, [])

    def test_yearless_syslog_requires_explicit_context(self):
        line = "Dec  6 15:00:00 dmz sshd[1000]: Failed password for training-user from 198.51.100.1 port 51042 ssh2"
        with self.assertRaisesRegex(RecordError, "missing_context: syslog_year"):
            normalize("linux", line, Clock(timezone.utc, None))
        with self.assertRaisesRegex(RecordError, "missing_context: assume_tz"):
            normalize("linux", line, Clock(None, 2026))
        event, warnings = normalize("linux", line, Clock(parse_offset("+07:00"), 2026))
        self.assertEqual(event["timestamp"], EVE["timestamp"])
        self.assertEqual(event["match_confidence"], "medium")
        self.assertEqual(event["src_port"], 51042)
        self.assertEqual(event["event_type"], "authentication_failure")
        self.assertEqual(warnings, [("assumed_timestamp_context", "timestamp")])

    def test_naive_timestamp_and_invalid_date(self):
        with self.assertRaisesRegex(RecordError, "missing_context: assume_tz"):
            normalize("suricata", {**EVE, "timestamp": "2026-12-06T08:00:00"}, Clock(None, None))
        with self.assertRaisesRegex(RecordError, "invalid_value: timestamp"):
            normalize("suricata", {**EVE, "timestamp": "2026-02-30T08:00:00Z"}, UTC_CLOCK)

    def test_invalid_endpoints_are_cleared(self):
        event, warnings = normalize("suricata", {**EVE, "src_ip": "256.0.0.1",
                                                "src_port": 65536, "dest_ip": "2001:0DB8::1"}, UTC_CLOCK)
        self.assertEqual(event["dest_ip"], "2001:db8::1")
        self.assertEqual((event["src_ip"], event["src_port"]), ("", ""))
        self.assertEqual(warnings, [("invalid_value", "src_ip"), ("invalid_value", "src_port")])

    def test_windows_export_variants(self):
        data = {"System": {"EventID": "04624", "Computer": "win",
                           "TimeCreated": {"SystemTime": EVE["timestamp"]}},
                "EventData": {"IpAddress": "192.0.2.1", "IpPort": "99", "LogonType": 3}}
        for record in (data, {"data": {"win": data}}):
            with self.subTest(record=record):
                event, warnings = normalize("windows", record, UTC_CLOCK)
                self.assertEqual((event["event_id"], event["event_type"]), ("4624", "authentication_success"))
                self.assertEqual((event["src_ip"], event["src_port"], event["direction"]), ("192.0.2.1", 99, "in"))
                self.assertEqual(warnings, [])

    def test_windows_does_not_infer_local_network_endpoint(self):
        event, warnings = normalize("windows", {"Id": 4625, "MachineName": "win",
                                                "TimeCreated": EVE["timestamp"],
                                                "IpAddress": "-", "IpPort": "-", "LogonType": 2}, UTC_CLOCK)
        self.assertEqual((event["direction"], event["src_ip"], event["src_port"]), ("", "", ""))
        self.assertEqual(warnings, [("missing_value", "direction")])

    def test_rfc5424_structured_data_and_pfsense_ipv4(self):
        line = (r'<134>1 2026-12-06T08:00:00Z fw filterlog 12 - [meta a="a\]b"][tag x="x"] '
                '4,,,1000000103,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,198.51.100.1,192.0.2.20,51040,22,0,S')
        event, warnings = normalize("pfsense", line, UTC_CLOCK)
        self.assertEqual((event["event_type"], event["direction"], event["event_id"]),
                         ("firewall_block", "in", "1000000103"))
        self.assertEqual((event["src_ip"], event["dest_ip"], event["src_port"], event["dest_port"]),
                         ("198.51.100.1", "192.0.2.20", 51040, 22))
        self.assertEqual(warnings, [])

    def test_pfsense_ipv6_udp_and_icmp(self):
        header = "2026-12-06T08:00:05Z fw filterlog: 5,,,1000000104,em1,match,pass,out,6,0x00,0x00000,64,"
        event, warnings = normalize("pfsense", header + "UDP,17,72,2001:db8::1,2001:db8::2,51046,53,52", UTC_CLOCK)
        self.assertEqual((event["protocol"], event["dest_port"], event["event_type"]),
                         ("udp", 53, "firewall_pass"))
        self.assertEqual(warnings, [])
        event, warnings = normalize("pfsense", header + "ICMPv6,58,92,2001:db8::1,2001:db8::2,128", UTC_CLOCK)
        self.assertEqual(event["protocol"], "icmpv6")
        self.assertEqual((event["src_port"], event["dest_port"]), ("", ""))
        self.assertEqual(warnings, [])


class CliTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(dir=ROOT, prefix=".analyzer-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.output = self.work / "reports" / "timeline.csv"

    def fixture(self, name, text):
        path = self.work / name
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def run_analyzer(self, *args, output=None):
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "--output", str(output or self.output), *map(str, args)],
            cwd=ROOT, capture_output=True, text=True, timeout=15,
        )

    def report(self, name):
        path = self.output.with_name(name)
        with path.open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream)) if path.suffix == ".csv" else json.load(stream)

    def test_all_samples_and_deterministic_reports(self):
        samples = self.work / "inputs"
        generator = ROOT / "automation" / "sample_data.py"
        generated = subprocess.run([sys.executable, "-B", str(generator), "--out-dir", str(samples)],
                                   cwd=ROOT, capture_output=True, text=True, timeout=15)
        self.assertEqual(generated.returncode, 0, generated.stderr)
        args = ("--suricata", samples / "eve.jsonl", "--windows", samples / "windows.csv",
                "--windows", samples / "windows.json", "--linux", samples / "auth.log",
                "--pfsense", samples / "pfsense.log", "--syslog-year", "2026", "--assume-tz=+07:00")
        result = self.run_analyzer(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        timeline = self.report("timeline.csv")
        self.assertEqual([row["source"] for row in timeline],
                         ["pfsense", "windows", "linux", "windows", "linux", "windows", "suricata",
                          "suricata", "pfsense"])
        self.assertEqual(timeline[6]["event_id"], "1000001")
        self.assertEqual(timeline[6]["timestamp"], "2026-12-06T08:00:04.250000Z")
        self.assertEqual(timeline[3]["evidence_locator"], "record:1")
        summary = self.report("alert-summary.json")
        self.assertEqual((summary["events_written"], summary["records_seen"], summary["warnings"]), (9, 11, 3))
        self.assertEqual(summary["suricata_alerts_by_signature_id"], {"1000001": 1})
        saved = {path.name: path.read_bytes() for path in self.output.parent.iterdir()}
        self.assertEqual(self.run_analyzer(*args).returncode, 0)
        self.assertEqual({path.name: path.read_bytes() for path in self.output.parent.iterdir()}, saved)

    def test_malformed_json_and_unknown_schema_do_not_hide_next_row(self):
        path = self.fixture("bad.jsonl", '{"secret marker":\n"unexpected"\n' + json.dumps(EVE) + "\n")
        result = self.run_analyzer("--suricata", path)
        self.assertEqual(result.returncode, 0, result.stderr)
        warnings = self.report("warnings.json")
        self.assertEqual([row["code"] for row in warnings], ["malformed_json", "unknown_schema"])
        self.assertNotIn("secret marker", str(warnings))
        self.assertEqual(self.report("timeline.csv")[0]["evidence_locator"], "line:3")
        self.assertEqual([row["status"] for row in self.report("evidence-index.csv")],
                         ["rejected", "rejected", "accepted"])

    def test_duplicate_events_keep_each_origin(self):
        first = self.fixture("one.jsonl", json.dumps(EVE) + "\n")
        second = self.fixture("two.jsonl", json.dumps(EVE, sort_keys=True, separators=(",", ":")) + "\n")
        result = self.run_analyzer("--suricata", first, "--suricata", second)
        self.assertEqual(result.returncode, 0, result.stderr)
        first_row, second_row = self.report("evidence-index.csv")
        self.assertEqual((first_row["status"], second_row["status"]), ("accepted", "duplicate"))
        self.assertEqual(first_row["analysis_id"], second_row["analysis_id"])
        self.assertNotEqual(first_row["evidence_file"], second_row["evidence_file"])
        expected_hash = hashlib.sha256(json.dumps(EVE, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(second_row["record_sha256"], expected_hash)
        self.assertEqual(self.report("warnings.json")[0]["code"], "duplicate_event")

    def test_empty_files_write_header_only_reports(self):
        empty = self.fixture("empty.log", "\n")
        header_only = self.fixture("windows.csv", "TimeCreated,Id,MachineName\n")
        array = self.fixture("windows.json", "[]")
        result = self.run_analyzer("--linux", empty, "--windows", header_only, "--windows", array)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.report("timeline.csv"), [])
        self.assertEqual(self.report("evidence-index.csv"), [])
        self.assertEqual(self.report("alert-summary.json")["warnings_by_code"], {"empty_input": 3})

    def test_csv_multiline_origins_and_malformed_width(self):
        windows = self.fixture("multiline.csv", 'Timestamp,Event ID,Computer,LogonType\n'
                               '"2026-12-06T08:00:00Z",4625,"first\nhost",3\n'
                               'missing,columns\n'
                               '2026-12-06T08:00:02Z,4624,last,3\n')
        result = self.run_analyzer("--windows", windows)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([row["evidence_locator"] for row in self.report("timeline.csv")], ["line:2", "line:5"])
        self.assertEqual(self.report("warnings.json")[0]["evidence_locator"], "line:4")

    def test_csv_formula_cells_are_escaped(self):
        path = self.fixture("formula.jsonl", json.dumps({**EVE, "host": " =1+1"}) + "\n")
        result = self.run_analyzer("--suricata", path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.report("timeline.csv")[0]["host"], "'=1+1")

    def test_timestamp_sorting_with_subseconds(self):
        path = self.fixture("fraction.jsonl", "\n".join(json.dumps({**EVE, "timestamp": value})
                            for value in ("2026-12-06T08:00:00.1Z", EVE["timestamp"])))
        result = self.run_analyzer("--suricata", path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([row["evidence_locator"] for row in self.report("timeline.csv")], ["line:2", "line:1"])

    def test_strict_runs_report_generation_and_exits_one(self):
        path = self.fixture("empty.jsonl", "")
        result = self.run_analyzer("--suricata", path, "--strict")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.report("warnings.json")[0]["code"], "empty_input")

    def test_invalid_invocation_does_not_create_reports(self):
        self.assertEqual(self.run_analyzer().returncode, 2)
        self.assertEqual(self.run_analyzer("--linux", self.work / "missing.log").returncode, 2)
        self.assertFalse(self.output.parent.exists())

    def test_conflicting_outputs_cannot_overwrite_inputs(self):
        path = self.fixture("warnings.json", json.dumps({"Id": 4624}))
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        result = self.run_analyzer("--windows", path, output=path.with_name("timeline.csv"))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("Conflicting report path", result.stderr)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        self.assertFalse(path.with_name("timeline.csv").exists())


if __name__ == "__main__":
    unittest.main()
