# Log Analyzer

Simple Python script for analyzing authentication logs.

## Features

- Detects failed login attempts and brute-force patterns
- Identifies invalid users and sudo abuse
- Suspicious IP tracking with geo-block suggestions
- Color-coded terminal output
- CSV export for reporting

## Usage

```bash
python log_analyzer.py sample_auth.log
python log_analyzer.py sample_auth.log --csv report.csv
python log_analyzer.py sample_auth.log --min-attempts 5
```

## Sample Output

```
[FAILED] 5 attempts from 192.168.1.100 (user: root)
[BRUTE-FORCE] 12 attempts from 10.0.0.50 in 30s
[INVALID USER] nobody from 203.0.113.5
[SUDO] user 'admin' granted sudo on 2026-05-15
```

## Skills Demonstrated

- Python scripting (regex, file I/O, argparse)
- Log parsing and pattern matching
- Security event correlation
- Reporting and data export
