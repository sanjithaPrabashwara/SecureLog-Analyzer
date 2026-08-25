import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from log_analyzer import (  # noqa: E402
    LogFileError,
    ReportWriteError,
    analyse_events,
    analyse_log_file,
    load_failed_logins,
    main,
    parse_failed_login,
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


class TestErrorPropagation(unittest.TestCase):
    def setUp(self) -> None:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.temp_path = Path(temp_dir.name)

    def test_missing_log_file_raises_log_file_error(self) -> None:
        with self.assertRaises(LogFileError):
            analyse_log_file(self.temp_path / "does-not-exist.log")

    def test_directory_log_path_raises_log_file_error(self) -> None:
        with self.assertRaises(LogFileError):
            analyse_log_file(self.temp_path)

    def test_unwritable_report_path_raises_report_write_error(self) -> None:
        blocker = self.temp_path / "blocker"
        blocker.write_text("not a directory", encoding="utf-8")
        report = analyse_events([], threshold=3)

        with self.assertRaises(ReportWriteError):
            save_json_report(report, blocker / "report.json")

    def test_successful_write_leaves_no_temporary_file(self) -> None:
        report = analyse_events([], threshold=3)
        output_path = self.temp_path / "report.json"

        save_json_report(report, output_path)

        written = json.loads(output_path.read_text(encoding="utf-8"))
        self.assertEqual(written["threshold"], 3)
        self.assertEqual(list(self.temp_path.glob("*.tmp")), [])

    def test_main_reports_missing_file_without_traceback(self) -> None:
        stderr = io.StringIO()

        with contextlib.redirect_stderr(stderr):
            exit_code = main(
                [
                    str(self.temp_path / "missing.log"),
                    "--json-output",
                    str(self.temp_path / "report.json"),
                    "--csv-output",
                    str(self.temp_path / "report.csv"),
                ]
            )

        self.assertEqual(exit_code, 1)
        self.assertIn("Log file not found", stderr.getvalue())

    def test_main_rejects_non_positive_threshold_as_usage_error(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as context:
                main([str(self.temp_path / "any.log"), "--threshold", "0"])

        self.assertEqual(context.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
