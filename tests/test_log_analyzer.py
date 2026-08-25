import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from log_analyzer import (  # noqa: E402
    analyse_events,
    load_failed_logins,
    parse_failed_login,
)
from utils import filter_counts, prepare_output_path, sort_counts  # noqa: E402


class TestSecureLogAnalyzer(unittest.TestCase):
    def test_parse_valid_failed_login(self) -> None:
        line = (
            "Jul 20 10:15:01 server sshd[1200]: "
            "Failed password for admin from 203.0.113.10 port 50122 ssh2"
        )

        event = parse_failed_login(line)

        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.username, "admin")
        self.assertEqual(event.ip_address, "203.0.113.10")

    def test_parse_invalid_user(self) -> None:
        line = (
            "Jul 20 10:15:02 server sshd[1201]: "
            "Failed password for invalid user test "
            "from 198.51.100.23 port 50000 ssh2"
        )

        event = parse_failed_login(line)

        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.username, "test")
        self.assertEqual(event.ip_address, "198.51.100.23")

    def test_ignore_unrelated_line(self) -> None:
        self.assertIsNone(
            parse_failed_login(
                "Jul 20 10:16:00 server systemd: Started Session 42."
            )
        )

    def test_detect_suspicious_ip(self) -> None:
        lines = [
            "Failed password for root from 203.0.113.10 port 1000 ssh2",
            "Failed password for root from 203.0.113.10 port 1001 ssh2",
            "Failed password for root from 203.0.113.10 port 1002 ssh2",
            "Failed password for admin from 198.51.100.23 port 2000 ssh2",
        ]

        report = analyse_events(load_failed_logins(lines), threshold=3)

        self.assertEqual(report.total_failed_logins, 4)
        self.assertEqual(
            report.suspicious_ips,
            {"203.0.113.10": 3},
        )

    def test_reject_invalid_threshold(self) -> None:
        with self.assertRaises(ValueError):
            analyse_events([], threshold=0)


class TestUtils(unittest.TestCase):
    def test_sort_counts_orders_by_count_then_key(self) -> None:
        self.assertEqual(
            list(sort_counts({"b": 1, "a": 1, "c": 5}).items()),
            [("c", 5), ("a", 1), ("b", 1)],
        )

    def test_filter_counts_applies_minimum(self) -> None:
        self.assertEqual(
            filter_counts({"a": 3, "b": 2, "c": 4}, 3),
            {"c": 4, "a": 3},
        )

    def test_prepare_output_path_creates_parent(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "reports" / "nested" / "report.json"

            self.assertEqual(prepare_output_path(target), target)
            self.assertTrue(target.parent.is_dir())


if __name__ == "__main__":
    unittest.main()
