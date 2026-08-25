# SecureLog Analyzer

A beginner-friendly Python cybersecurity project that analyses authentication logs and detects suspicious login activity.

## Features

- Detects failed login attempts
- Identifies repeated failures from the same IP address
- Flags possible brute-force behaviour
- Extracts suspicious usernames
- Generates JSON and CSV reports
- Includes sample logs and basic unit tests
- Uses only the Python standard library

## Project Structure

```text
SecureLog-Analyzer/
├── src/
│   ├── __init__.py
│   ├── log_analyzer.py
│   └── utils.py
├── sample_logs/
│   └── auth.log
├── tests/
│   └── test_log_analyzer.py
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Requirements

- Python 3.10 or newer

No external Python libraries are required.

## Usage

Run the analyser with the included sample log:

```bash
python src/log_analyzer.py sample_logs/auth.log
```

Choose custom output files:

```bash
python src/log_analyzer.py sample_logs/auth.log \
  --json-output reports/report.json \
  --csv-output reports/suspicious_ips.csv
```

Change the brute-force detection threshold:

```bash
python src/log_analyzer.py sample_logs/auth.log --threshold 4
```

## Example Output

```text
SecureLog Analyzer Report
=========================
Total failed logins: 10
Unique source IPs: 4
Possible brute-force IPs: 2

Suspicious IPs:
- 203.0.113.10: 5 failed attempts
- 198.51.100.23: 4 failed attempts
```

## Run Tests

From the project root:

```bash
python -m unittest discover -s tests -v
```

## What This Project Demonstrates

- Python scripting
- Log parsing
- Defensive cybersecurity
- Brute-force detection
- Report generation
- Unit testing
- Git and GitHub documentation

## Future Improvements

- Add geolocation using a safe external API
- Add visual charts
- Support Windows Event Log exports
- Add real-time log monitoring
- Add allowlists and blocklists
- Add email or Slack alerts

## Ethical Use

This project is intended only for defensive security, authorised testing, education, and lab environments.

## Author

Sanjitha Prabashwara  
Cyber Security Undergraduate
