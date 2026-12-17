"""Unit and integration tests for Linux auth log parser, detector, and reports."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from src.detector import DetectionConfig, analyze_logs
from src.log_parser import parse_auth_log_file, parse_auth_log_lines
from src.main import main, watch_log_file
from src.report_generator import export_reports
from src.web_app import app


def test_parse_rfc3164_and_iso_timestamps() -> None:
    lines = [
        "Dec 18 02:11:03 prod-web-01 sshd[4101]: Failed password for root from 185.220.101.47 port 51204 ssh2",
        "2026-12-18T02:12:00Z prod-web-01 sshd[4105]: Accepted publickey for arjun from 10.10.20.14 port 50218 ssh2",
        "not a valid syslog line",
        "",
    ]
    df = parse_auth_log_lines(lines, default_year=2026)

    assert len(df) == 2
    assert df.loc[0, "event_type"] == "failed_password"
    assert df.loc[0, "source_ip"] == "185.220.101.47"
    assert df.loc[0, "username"] == "root"
    assert bool(df.loc[0, "is_failed_login"]) is True

    assert df.loc[1, "event_type"] == "accepted_publickey"
    assert df.loc[1, "username"] == "arjun"
    assert bool(df.loc[1, "is_success_login"]) is True


def test_detect_brute_force_burst_and_pandas_summaries() -> None:
    lines = [
        f"Dec 18 01:00:0{i} web1 sshd[100]: Failed password for root from 192.0.2.50 port 4400{i} ssh2"
        for i in range(6)
    ]
    df = parse_auth_log_lines(lines, default_year=2026)
    result = analyze_logs(df, DetectionConfig(window_minutes=5, brute_force_threshold=5))

    assert len(result.ip_summary_df) == 1
    assert result.ip_summary_df.loc[0, "failed_logins"] == 6
    assert result.ip_summary_df.loc[0, "failure_rate_pct"] == 100.0
    assert result.time_bucket_df["failed_logins"].sum() == 6

    rule_ids = {f.rule_id for f in result.findings}
    assert "RULE-002" in rule_ids


def test_detect_password_spray() -> None:
    users = ["alice", "bob", "charlie", "david", "eve"]
    lines = [
        f"Dec 18 03:00:0{idx} web1 sshd[200]: Failed password for invalid user {u} from 198.51.100.99 port 5100{idx} ssh2"
        for idx, u in enumerate(users)
    ]
    df = parse_auth_log_lines(lines, default_year=2026)
    result = analyze_logs(df, DetectionConfig(spray_user_threshold=4))

    spray = [f for f in result.findings if f.rule_id == "RULE-003"]
    assert len(spray) == 1
    assert set(spray[0].targeted_users) == set(users)
    assert spray[0].severity == "HIGH"


def test_detect_compromise_after_brute_force_and_persistence() -> None:
    lines = [
        "Dec 18 05:22:01 web1 sshd[510]: Failed password for deploy from 91.240.118.172 port 55101 ssh2",
        "Dec 18 05:22:10 web1 sshd[510]: Failed password for deploy from 91.240.118.172 port 55101 ssh2",
        "Dec 18 05:22:20 web1 sshd[510]: Failed password for deploy from 91.240.118.172 port 55101 ssh2",
        "Dec 18 05:22:30 web1 sshd[512]: Accepted password for deploy from 91.240.118.172 port 55200 ssh2",
        "Dec 18 05:23:05 web1 useradd[520]: new user: name=sysbackup, UID=1009, GID=1009",
    ]
    df = parse_auth_log_lines(lines, default_year=2026)
    result = analyze_logs(df)

    comp = [f for f in result.findings if f.rule_id == "RULE-001"]
    assert len(comp) == 1
    assert comp[0].severity == "CRITICAL"
    assert comp[0].risk_score == 98
    assert comp[0].failed_count == 3
    assert comp[0].success_count == 1
    assert any("sysbackup" in ev["raw_log"] for ev in comp[0].evidence_logs)


def test_detect_distributed_brute_force() -> None:
    lines = [
        "Dec 18 06:40:01 web1 sshd[1]: Failed password for admin from 198.51.100.11 port 3001 ssh2",
        "Dec 18 06:40:20 web1 sshd[2]: Failed password for admin from 198.51.100.11 port 3002 ssh2",
        "Dec 18 06:41:01 web1 sshd[3]: Failed password for admin from 198.51.100.24 port 3003 ssh2",
        "Dec 18 06:41:20 web1 sshd[4]: Failed password for admin from 198.51.100.24 port 3004 ssh2",
        "Dec 18 06:42:01 web1 sshd[5]: Failed password for admin from 198.51.100.39 port 3005 ssh2",
        "Dec 18 06:42:20 web1 sshd[6]: Failed password for admin from 198.51.100.39 port 3006 ssh2",
    ]
    df = parse_auth_log_lines(lines, default_year=2026)
    result = analyze_logs(df)

    dist = [f for f in result.findings if f.rule_id == "RULE-004"]
    assert len(dist) == 1
    assert len(dist[0].source_ips) == 3
    assert dist[0].targeted_users == ["admin"]


def test_normal_daytime_key_login_not_flagged_as_anomalous() -> None:
    lines = [
        "Dec 18 10:30:14 web1 sshd[6210]: Accepted publickey for arjun from 10.10.20.14 port 47102 ssh2",
        "Dec 18 11:00:00 web1 sshd[6220]: Accepted publickey for arjun from 10.10.20.14 port 47190 ssh2",
    ]
    df = parse_auth_log_lines(lines, default_year=2026)
    result = analyze_logs(df)

    assert result.findings == []


def test_sample_log_end_to_end_and_report_exports(tmp_path: Path) -> None:
    sample_log = Path(__file__).resolve().parent.parent / "data" / "sample_auth.log"
    df = parse_auth_log_file(sample_log, default_year=2026)
    result = analyze_logs(df)
    paths = export_reports(result, tmp_path, log_source=str(sample_log))

    rule_ids = {f.rule_id for f in result.findings}
    assert {"RULE-001", "RULE-002", "RULE-003", "RULE-004", "RULE-005", "RULE-006"}.issubset(
        rule_ids
    )
    # Normal users arjun / ci-runner should not be falsely flagged
    flagged_users = {u for f in result.findings for u in f.targeted_users}
    assert "arjun" not in flagged_users
    assert "ci-runner" not in flagged_users

    for p in paths.values():
        assert p.exists()
        assert p.stat().st_size > 0

    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["metrics"]["total_incidents"] == len(result.findings)
    md_text = paths["markdown"].read_text(encoding="utf-8")
    assert "Supporting Log Evidence" in md_text
    assert "Recommended Response Actions" in md_text


def test_cli_execution(tmp_path: Path) -> None:
    sample_log = Path(__file__).resolve().parent.parent / "data" / "sample_auth.log"
    exit_code = main(
        ["--log", str(sample_log), "--output-dir", str(tmp_path), "--year", "2026"]
    )
    assert exit_code == 0
    assert (tmp_path / "incident_report.md").is_file()
    assert (tmp_path / "incidents.json").is_file()


def test_watch_mode_detects_new_log_entries(tmp_path: Path) -> None:
    log_file = tmp_path / "live_auth.log"
    out_dir = tmp_path / "reports"
    log_file.write_text(
        "\n".join(
            f"Dec 18 02:00:0{i} web1 sshd[10]: Failed password for root from 203.0.113.55 port 400{i} ssh2"
            for i in range(5)
        )
        + "\n",
        encoding="utf-8",
    )
    alerts = watch_log_file(
        log_file,
        out_dir,
        DetectionConfig(),
        default_year=2026,
        poll_interval=0.01,
        max_cycles=1,
    )
    assert len(alerts) == 1
    assert "203.0.113.55" in alerts[0]
    assert (out_dir / "incident_report.md").is_file()


def test_web_app_endpoints_and_upload() -> None:
    client = TestClient(app)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok"}

    sample = client.get("/api/sample")
    assert sample.status_code == 200
    sample_data = sample.json()
    assert sample_data["metrics"]["total_incidents"] == 6
    assert len(sample_data["ip_summary"]) == 10
    assert len(sample_data["parsed_events"]) == 66

    home = client.get("/")
    assert home.status_code == 200
    assert "LogWarden" in home.text

    custom_log = "\n".join(
        f"Dec 18 01:10:0{i} web1 sshd[99]: Failed password for admin from 198.51.100.88 port 500{i} ssh2"
        for i in range(5)
    )
    analyzed = client.post(
        "/api/analyze",
        json={"log_text": custom_log, "log_source": "pasted.log", "year": 2026},
    )
    assert analyzed.status_code == 200
    assert analyzed.json()["incidents"][0]["rule_id"] == "RULE-002"

    uploaded = client.post(
        "/api/upload",
        files={"file": ("auth.log", custom_log.encode("utf-8"), "text/plain")},
        data={"year": "2026"},
    )
    assert uploaded.status_code == 200
    assert uploaded.json()["log_source"] == "auth.log"

    exported = client.post(
        "/api/export/markdown",
        json={"log_text": custom_log, "log_source": "pasted.log", "year": 2026},
    )
    assert exported.status_code == 200
    assert "Supporting Log Evidence" in exported.text

    exported_csv = client.post(
        "/api/export/csv",
        json={"log_text": custom_log, "log_source": "pasted.log", "year": 2026},
    )
    assert exported_csv.status_code == 200
    assert "source_ip,total_events,failed_logins" in exported_csv.text
