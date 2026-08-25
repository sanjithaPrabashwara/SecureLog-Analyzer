#!/usr/bin/env python3
"""SecureLog Analyzer.

Parses common Linux SSH authentication log lines and identifies
possible brute-force activity based on repeated failed login attempts.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable, Iterable, Sequence


FAILED_PASSWORD_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


class LogAnalyzerError(Exception):
    """Base class for expected, user-facing analyzer failures."""


class LogFileError(LogAnalyzerError):
    """Raised when a log file cannot be located or read."""


class ReportWriteError(LogAnalyzerError):
    """Raised when a report cannot be written to disk."""


@dataclass(frozen=True)
class FailedLogin:
    username: str
    ip_address: str
    raw_line: str


@dataclass
class AnalysisReport:
    total_failed_logins: int
    unique_source_ips: int
    unique_usernames: int
    threshold: int
    failed_logins_by_ip: dict[str, int]
    failed_logins_by_username: dict[str, int]
    suspicious_ips: dict[str, int]


def parse_failed_login(line: str) -> FailedLogin | None:
    """Parse one failed SSH login line.

    Returns:
        FailedLogin when a matching log line is found, otherwise None.
    """
    match = FAILED_PASSWORD_RE.search(line)
    if not match:
        return None

    return FailedLogin(
        username=match.group("username"),
        ip_address=match.group("ip"),
        raw_line=line.rstrip("\n"),
    )


def load_failed_logins(lines: Iterable[str]) -> list[FailedLogin]:
    """Extract all failed-login events from log lines."""
    events: list[FailedLogin] = []

    for line in lines:
        event = parse_failed_login(line)
        if event:
            events.append(event)

    return events


def analyse_events(
    events: Iterable[FailedLogin],
    threshold: int = 3,
) -> AnalysisReport:
    """Analyse failed-login events and create a report."""
    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")

    event_list = list(events)
    ip_counts = Counter(event.ip_address for event in event_list)
    username_counts = Counter(event.username for event in event_list)

    suspicious_ips = {
        ip: count
        for ip, count in sorted(
            ip_counts.items(),
            key=lambda item: (-item[1], item[0]),
        )
        if count >= threshold
    }

    return AnalysisReport(
        total_failed_logins=len(event_list),
        unique_source_ips=len(ip_counts),
        unique_usernames=len(username_counts),
        threshold=threshold,
        failed_logins_by_ip=dict(
            sorted(ip_counts.items(), key=lambda item: (-item[1], item[0]))
        ),
        failed_logins_by_username=dict(
            sorted(username_counts.items(), key=lambda item: (-item[1], item[0]))
        ),
        suspicious_ips=suspicious_ips,
    )


def analyse_log_file(log_path: Path, threshold: int = 3) -> AnalysisReport:
    """Read and analyse a log file.

    Raises:
        LogFileError: when the path cannot be opened or read.
        ValueError: when the threshold is invalid.
    """
    try:
        with log_path.open("r", encoding="utf-8", errors="replace") as log_file:
            events = load_failed_logins(log_file)
    except FileNotFoundError as error:
        raise LogFileError(f"Log file not found: {log_path}") from error
    except IsADirectoryError as error:
        raise LogFileError(f"Path is not a file: {log_path}") from error
    except PermissionError as error:
        raise LogFileError(f"Log file is not readable: {log_path}") from error
    except OSError as error:
        raise LogFileError(
            f"Could not read log file {log_path}: {error}"
        ) from error

    return analyse_events(events, threshold=threshold)


def _write_atomically(
    output_path: Path,
    write_body: Callable[[io.TextIOBase], None],
) -> None:
    """Write a file via a temporary sibling so failures leave no partial output.

    Raises:
        ReportWriteError: when the destination cannot be created or written.
    """
    temp_path = output_path.with_name(f"{output_path.name}.{os.getpid()}.tmp")

    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with temp_path.open("w", newline="", encoding="utf-8") as handle:
            write_body(handle)
        os.replace(temp_path, output_path)
    except OSError as error:
        raise ReportWriteError(
            f"Could not write report to {output_path}: {error}"
        ) from error
    finally:
        try:
            if temp_path.is_file():
                temp_path.unlink()
        except OSError as cleanup_error:
            print(
                f"warning: could not remove temporary file {temp_path}: "
                f"{cleanup_error}",
                file=sys.stderr,
            )


def save_json_report(report: AnalysisReport, output_path: Path) -> None:
    """Save a report as JSON."""

    def write_body(handle: io.TextIOBase) -> None:
        json.dump(asdict(report), handle, indent=2)

    _write_atomically(output_path, write_body)


def save_csv_report(report: AnalysisReport, output_path: Path) -> None:
    """Save suspicious IP results as CSV."""

    def write_body(handle: io.TextIOBase) -> None:
        writer = csv.writer(handle)
        writer.writerow(["ip_address", "failed_attempts", "classification"])

        for ip_address, failed_attempts in report.suspicious_ips.items():
            writer.writerow(
                [ip_address, failed_attempts, "possible_brute_force"]
            )

    _write_atomically(output_path, write_body)


def print_report(report: AnalysisReport) -> None:
    """Print a readable console report."""
    print("SecureLog Analyzer Report")
    print("=" * 25)
    print(f"Total failed logins: {report.total_failed_logins}")
    print(f"Unique source IPs: {report.unique_source_ips}")
    print(f"Unique usernames: {report.unique_usernames}")
    print(f"Detection threshold: {report.threshold}")
    print(f"Possible brute-force IPs: {len(report.suspicious_ips)}")

    if report.suspicious_ips:
        print("\nSuspicious IPs:")
        for ip_address, count in report.suspicious_ips.items():
            print(f"- {ip_address}: {count} failed attempts")
    else:
        print("\nNo IP addresses reached the configured threshold.")


def positive_int(value: str) -> int:
    """Parse a command-line integer that must be at least 1."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"expected an integer, got {value!r}"
        ) from error

    if number < 1:
        raise argparse.ArgumentTypeError(
            f"must be at least 1, got {number}"
        )

    return number


def build_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""
    parser = argparse.ArgumentParser(
        description=(
            "Analyse Linux SSH authentication logs for repeated "
            "failed login attempts."
        )
    )
    parser.add_argument(
        "log_file",
        type=Path,
        help="Path to the authentication log file.",
    )
    parser.add_argument(
        "--threshold",
        type=positive_int,
        default=3,
        help="Failed attempts required to flag an IP. Default: 3",
    )
    parser.add_argument(
        "--json-output",
        type=Path,
        default=Path("reports/report.json"),
        help="JSON report output path.",
    )
    parser.add_argument(
        "--csv-output",
        type=Path,
        default=Path("reports/suspicious_ips.csv"),
        help="CSV report output path.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command-line application.

    Returns:
        0 on success, 1 on a runtime failure, 130 on interruption.
        Invalid command-line usage exits with 2 via argparse.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = analyse_log_file(
            log_path=args.log_file,
            threshold=args.threshold,
        )
        save_json_report(report, args.json_output)
        save_csv_report(report, args.csv_output)
    except LogAnalyzerError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130

    print_report(report)
    print(f"\nJSON report: {args.json_output}")
    print(f"CSV report: {args.csv_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
