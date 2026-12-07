import sqlite3
import unittest
from pathlib import Path


QUERY = (Path(__file__).resolve().parents[1] / "detections" / "ssh-account-retries.sql").read_text()


def replay(events):
    with sqlite3.connect(":memory:") as db:
        db.execute("""CREATE TABLE auth_events (
            event_id TEXT PRIMARY KEY, event_utc INTEGER NOT NULL, endpoint TEXT,
            source_id TEXT, account_id TEXT, outcome TEXT)""")
        db.executemany("INSERT OR IGNORE INTO auth_events VALUES (?,?,?,?,?,?)", events)
        db.execute("PRAGMA query_only = ON")
        return db.execute(QUERY).fetchall()


def fixture(times, account="account-a", source="source-a"):
    return [(f"{source}-{account}-{i}", second, "endpoint-a", source, account, "failure")
            for i, second in enumerate(times)]


class RetryTests(unittest.TestCase):
    def test_labelled_synthetic_episodes(self):
        # Truth is specified by the fixture author, independently of the query.
        cases = [
            ("controlled anomalous burst", True, [0, 40, 100, 150, 300]),
            ("ordinary retry", False, [10, 70]),
            ("stale service credential", False, [0, 15, 30, 45, 60]),
            ("controlled dispersed anomaly", True, [0, 301, 602, 903, 1204]),
        ]
        results = [(truth, bool(replay(fixture(times)))) for _, truth, times in cases]
        self.assertEqual(results, [(True, True), (False, False),
                                   (False, True), (True, False)])

    def test_no_merge_or_double_count(self):
        events = fixture([0, 1, 2, 3])
        mixed = (events + [events[0]] + fixture([4], account="account-b")
                 + fixture([4], source="source-b")
                 + [("success", 4, "endpoint-a", "source-a", "account-a", "success"),
                    ("other-host", 4, "endpoint-b", "source-a", "account-a", "failure")])
        self.assertEqual(replay(mixed), [])

    def test_window_boundary_and_missing_identity(self):
        self.assertEqual(replay(fixture([0, 1, 2, 3, 301])), [])
        self.assertEqual(replay(fixture([0, 1, 2, 3, 4], account="")), [])
        self.assertEqual(replay(fixture([0, 1, 2, 3, 300]))[0][-1], 5)
