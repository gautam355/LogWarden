# LogWarden — Security Log Monitoring and Incident Analysis

**LogWarden** is a Python and Pandas security analytics tool and terminal-themed SOC workbench that parses Linux authentication logs (`/var/log/auth.log` / `/var/log/secure`), detects repeated failed logins, brute-force attacks, password spraying, distributed credential attacks, post-brute-force compromise, and anomalous access patterns by grouping timestamps, source IPs, and event counts—and generates incident reports with supporting raw log evidence, severity levels, investigation notes, and recommended response actions.

## Key Features

- **Linux Authentication Log Parser (`src/log_parser.py`)**:
  - Supports both RFC 3164 (`Dec 18 02:11:03 ...`) and ISO-8601 (`2026-12-18T02:11:03Z ...`) syslog formats.
  - Classifies SSH password failures, invalid-user probes, accepted password/publickey logins, `max_auth_attempts`, `sudo` commands/failures, session open/close events, and `useradd`/`usermod` persistence events into a normalized Pandas `DataFrame`.
- **Pandas Grouping & Threat Detection Engine (`src/detector.py`)**:
  - Aggregates activity by **source IP**, **target username**, **5-minute time buckets**, and **hour of day** using Pandas `groupby` and `dt.floor`.
  - **7 Detection Rules**:
    - `RULE-001` (**CRITICAL**): Brute-Force Followed by Successful Compromise (correlates pre-login failures, successful login, and post-login `sudo`/`useradd` persistence).
    - `RULE-002` (**HIGH/CRITICAL**): High-Velocity SSH Brute-Force Attack (sliding-window burst detection).
    - `RULE-003` (**HIGH/CRITICAL**): SSH Password Spraying / Username Enumeration (breadth across distinct accounts).
    - `RULE-004` (**HIGH**): Distributed Brute-Force Targeting Single Account (multiple source IPs attacking the same account in a short time window).
    - `RULE-005` (**MEDIUM**): Repeated Failed Logins (slow-and-low probing).
    - `RULE-006` (**HIGH/MEDIUM**): Anomalous Access (direct `root` login, off-hours external/password access) without false-positives on routine daytime SSH key logins.
    - `RULE-007` (**HIGH**): Repeated Local `sudo` Authentication Failures.
- **Incident Report & Data Exports (`src/report_generator.py`)**:
  - `reports/incident_report.md`: Executive summary, Pandas IP/user/time-bucket tables, detailed incident findings with exact line-numbered log evidence, MITRE ATT&CK mappings, investigation notes, and SOC response playbooks.
  - `reports/incidents.json`: Structured JSON findings for SIEM/SOAR ingestion.
  - `reports/ip_summary.csv`, `reports/user_summary.csv`, `reports/time_timeline.csv`, `reports/parsed_events.csv`: Pandas-exported analytics tables.

- **Interactive SOC Web Dashboard (`src/web_app.py`, `src/static/index.html`)**:
  - Built with FastAPI + Uvicorn. Upload any Linux `auth.log`, paste raw logs, simulate live attack bursts, tune detection thresholds in real time, inspect Pandas IP/user/time-bucket tables and charts, filter incidents by severity, and export `.md` / `.json` reports.
- **Real-Time CLI Watch Mode (`src/main.py --watch`)**:
  - Continuously monitors a log file for newly appended events and prints live `[ALERT]` notifications while refreshing exported reports.

## Project Structure

```text
security-log-monitoring/
├── data/
│   └── sample_auth.log          # Realistic Linux auth.log sample with attacks + baseline traffic
├── reports/                     # Generated incident reports and CSV/JSON exports
├── src/
│   ├── __init__.py
│   ├── log_parser.py            # Regex + syslog parser -> Pandas DataFrame
│   ├── detector.py              # Pandas grouping, sliding-window burst & anomaly detection
│   ├── report_generator.py      # Markdown, JSON, and CSV exporter
│   ├── web_app.py               # FastAPI server & REST API endpoints
│   ├── static/index.html        # Dark-mode SOC web dashboard UI
│   └── main.py                  # CLI entry point (single-run + --watch live monitoring)
├── tests/
│   └── test_analyzer.py         # Pytest unit, API, watch-mode & end-to-end test suite
├── requirements.txt
├── start.bat                    # One-click Windows launcher for the Web Dashboard
└── README.md
```

## Setup & Usage

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3a. Launch the Interactive Web Dashboard (http://127.0.0.1:8000)
uvicorn src.web_app:app --host 127.0.0.1 --port 8000 --reload
# Or double-click start.bat on Windows

# 3b. Run CLI analysis on the sample Linux auth.log
python -m src.main --log data/sample_auth.log --output-dir reports --year 2026

# 3c. Run continuous live log monitoring (--watch)
python -m src.main --log data/sample_auth.log --output-dir reports --year 2026 --watch --poll-interval 2

# 4. Run the test suite
pytest -v
```

### Customizing Thresholds

```powershell
python -m src.main `
  --log /path/to/auth.log `
  --output-dir reports `
  --window-minutes 5 `
  --repeated-fail-threshold 3 `
  --brute-force-threshold 5 `
  --spray-user-threshold 4 `
  --business-hours 8-19 `
  --trusted-ips 10.10.20.14 10.10.20.22
```
