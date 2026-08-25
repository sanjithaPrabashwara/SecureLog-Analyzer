import csv
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from log_analyzer import (  # noqa: E402
    analyse_log_file,
    analyse_events,
    build_parser,
    load_failed_logins,
    main,
    parse_failed_login,
    print_report,
    save_csv_report,
    save_json_report,
)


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

    def test_load_failed_logins_ignores_non_matching_lines(self) -> None:
        events = load_failed_logins(
            [
                "Accepted password for admin from 203.0.113.10",
                "Failed password for root from 198.51.100.23 port 22 ssh2\n",
            ]
        )

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].username, "root")
        self.assertEqual(events[0].raw_line, events[0].raw_line.rstrip("\n"))

    def test_analyse_events_sorts_counts_by_frequency_then_value(self) -> None:
        lines = [
            "Failed password for root from 203.0.113.20 port 1000 ssh2",
            "Failed password for admin from 203.0.113.10 port 1001 ssh2",
            "Failed password for root from 203.0.113.10 port 1002 ssh2",
        ]

        report = analyse_events(load_failed_logins(lines), threshold=2)

        self.assertEqual(report.unique_source_ips, 2)
        self.assertEqual(report.unique_usernames, 2)
        self.assertEqual(
            report.failed_logins_by_ip,
            {"203.0.113.10": 2, "203.0.113.20": 1},
        )
        self.assertEqual(
            report.failed_logins_by_username,
            {"root": 2, "admin": 1},
        )

    def test_analyse_log_file_reads_events(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            log_path = Path(temp_dir) / "auth.log"
            log_path.write_text(
                "Failed password for root from 203.0.113.10 port 22 ssh2\n"
                "Accepted password for admin from 198.51.100.23 port 22 ssh2\n",
                encoding="utf-8",
            )

            report = analyse_log_file(log_path, threshold=1)

        self.assertEqual(report.total_failed_logins, 1)
        self.assertEqual(report.suspicious_ips, {"203.0.113.10": 1})

    def test_analyse_log_file_rejects_missing_path_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            with self.assertRaises(FileNotFoundError):
                analyse_log_file(directory / "missing.log")
            with self.assertRaises(ValueError):
                analyse_log_file(directory)

    def test_save_json_report_creates_parent_and_serializes_report(self) -> None:
        report = analyse_events(
            load_failed_logins(
                ["Failed password for root from 203.0.113.10 port 22 ssh2"]
            ),
            threshold=1,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "nested" / "report.json"

            save_json_report(report, output_path)

            saved_report = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(saved_report["total_failed_logins"], 1)
        self.assertEqual(saved_report["suspicious_ips"], {"203.0.113.10": 1})

    def test_save_csv_report_writes_header_and_suspicious_ips(self) -> None:
        report = analyse_events(
            load_failed_logins(
                ["Failed password for root from 203.0.113.10 port 22 ssh2"]
            ),
            threshold=1,
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            output_path = Path(temp_dir) / "nested" / "report.csv"

            save_csv_report(report, output_path)

            with output_path.open(newline="", encoding="utf-8") as csv_file:
                rows = list(csv.reader(csv_file))

        self.assertEqual(
            rows,
            [
                ["ip_address", "failed_attempts", "classification"],
                ["203.0.113.10", "1", "possible_brute_force"],
            ],
        )

    def test_print_report_lists_suspicious_ips(self) -> None:
        report = analyse_events(
            load_failed_logins(
                ["Failed password for root from 203.0.113.10 port 22 ssh2"]
            ),
            threshold=1,
        )
        output = StringIO()

        with redirect_stdout(output):
            print_report(report)

        self.assertIn("Possible brute-force IPs: 1", output.getvalue())
        self.assertIn(
            "- 203.0.113.10: 1 failed attempts",
            output.getvalue(),
        )

    def test_print_report_handles_no_suspicious_ips(self) -> None:
        output = StringIO()

        with redirect_stdout(output):
            print_report(analyse_events([], threshold=3))

        self.assertIn(
            "No IP addresses reached the configured threshold.",
            output.getvalue(),
        )

    def test_build_parser_uses_defaults_and_accepts_overrides(self) -> None:
        parser = build_parser()

        defaults = parser.parse_args(["auth.log"])
        custom = parser.parse_args(
            [
                "auth.log",
                "--threshold",
                "5",
                "--json-output",
                "custom.json",
                "--csv-output",
                "custom.csv",
            ]
        )

        self.assertEqual(defaults.threshold, 3)
        self.assertEqual(defaults.json_output, Path("reports/report.json"))
        self.assertEqual(custom.threshold, 5)
        self.assertEqual(custom.json_output, Path("custom.json"))
        self.assertEqual(custom.csv_output, Path("custom.csv"))

    def test_main_generates_reports(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            log_path = directory / "auth.log"
            json_path = directory / "reports" / "report.json"
            csv_path = directory / "reports" / "report.csv"
            log_path.write_text(
                "Failed password for root from 203.0.113.10 port 22 ssh2\n",
                encoding="utf-8",
            )
            output = StringIO()

            with patch(
                "sys.argv",
                [
                    "log_analyzer.py",
                    str(log_path),
                    "--threshold",
                    "1",
                    "--json-output",
                    str(json_path),
                    "--csv-output",
                    str(csv_path),
                ],
            ), redirect_stdout(output):
                exit_code = main()

            self.assertEqual(exit_code, 0)
            self.assertTrue(json_path.is_file())
            self.assertTrue(csv_path.is_file())
            self.assertIn(f"JSON report: {json_path}", output.getvalue())

    def test_main_reports_invalid_input(self) -> None:
        error_output = StringIO()

        with patch(
            "sys.argv",
            ["log_analyzer.py", "missing.log"],
        ), redirect_stderr(error_output), self.assertRaises(SystemExit) as context:
            main()

        self.assertEqual(context.exception.code, 2)
        self.assertIn("Log file not found: missing.log", error_output.getvalue())


if __name__ == "__main__":
    unittest.main()
