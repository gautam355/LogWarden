"""Incident report and structured CSV/JSON exporter."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

from src.detector import AnalysisResult


def _df_to_markdown_table(headers: list[str], rows: list[list[object]]) -> str:
    """Format rows into a clean GitHub-flavored Markdown table."""
    if not rows:
        return "_No records available._\n"

    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        escaped = [str(cell).replace("|", "\\|") for cell in row]
        lines.append("| " + " | ".join(escaped) + " |")
    return "\n".join(lines) + "\n"


def generate_markdown_report(result: AnalysisResult, log_source: str) -> str:
    """Render a comprehensive SOC Incident Analysis Report in Markdown."""
    m = result.metrics
    sev = m["severity_counts"]
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    parts: list[str] = [
        "# LogWarden — Security Log Monitoring & Incident Analysis Report",
        "",
        f"- **Log Source:** `{log_source}`",
        f"- **Analysis Window:** `{m['time_range_start']}` to `{m['time_range_end']}`",
        f"- **Generated At:** `{generated_at}`",
        "",
        "## 1. Executive Summary",
        "",
        _df_to_markdown_table(
            ["Metric", "Value"],
            [
                ["Total Parsed Log Events", m["total_log_lines"]],
                ["Failed Authentication Events", m["total_failed_logins"]],
                ["Successful Logins", m["total_success_logins"]],
                ["Unique Source IPs", m["unique_source_ips"]],
                ["Unique Usernames Observed", m["unique_usernames"]],
                ["Total Incidents Detected", m["total_incidents"]],
                [
                    "Severity Breakdown",
                    f"CRITICAL: {sev['CRITICAL']} | HIGH: {sev['HIGH']} | "
                    f"MEDIUM: {sev['MEDIUM']} | LOW: {sev['LOW']}",
                ],
            ],
        ),
        "## 2. Incident Overview",
        "",
    ]

    if result.findings:
        overview_rows = [
            [
                f"`{f.incident_id}`",
                f"**{f.severity}**",
                f"{f.risk_score}/100",
                f.category,
                ", ".join(f.source_ips),
                ", ".join(f.targeted_users[:4]) + ("..." if len(f.targeted_users) > 4 else ""),
                f.event_count,
                f.mitre_attack,
            ]
            for f in result.findings
        ]
        parts.append(
            _df_to_markdown_table(
                [
                    "Incident ID",
                    "Severity",
                    "Risk Score",
                    "Category",
                    "Source IP(s)",
                    "Targeted User(s)",
                    "Events",
                    "MITRE ATT&CK",
                ],
                overview_rows,
            )
        )
    else:
        parts.append("_No security incidents exceeded configured detection thresholds._\n")

    parts.extend(["## 3. Pandas Log Aggregation Summary", "", "### 3.1 Top Source IPs", ""])
    ip_rows = [
        [
            f"`{row['source_ip']}`",
            int(row["total_events"]),
            int(row["failed_logins"]),
            int(row["success_logins"]),
            int(row["unique_users"]),
            f"{row['failure_rate_pct']}%",
            row["first_seen"].strftime("%Y-%m-%d %H:%M:%S"),
            row["last_seen"].strftime("%Y-%m-%d %H:%M:%S"),
        ]
        for _, row in result.ip_summary_df.head(15).iterrows()
    ]
    parts.append(
        _df_to_markdown_table(
            [
                "Source IP",
                "Total Events",
                "Failed",
                "Success",
                "Unique Users",
                "Failure Rate",
                "First Seen",
                "Last Seen",
            ],
            ip_rows,
        )
    )

    parts.extend(["### 3.2 Targeted User Accounts", ""])
    user_rows = [
        [
            f"`{row['username']}`",
            int(row["total_events"]),
            int(row["failed_logins"]),
            int(row["success_logins"]),
            int(row["unique_source_ips"]),
        ]
        for _, row in result.user_summary_df.head(15).iterrows()
    ]
    parts.append(
        _df_to_markdown_table(
            ["Username", "Total Events", "Failed", "Success", "Unique Source IPs"],
            user_rows,
        )
    )

    parts.extend(["### 3.3 Active Time Windows (Grouped Timestamps)", ""])
    active_buckets = result.time_bucket_df[
        (result.time_bucket_df["failed_logins"] > 0)
        | (result.time_bucket_df["success_logins"] > 0)
    ]
    bucket_rows = [
        [
            row["time_bucket"].strftime("%Y-%m-%d %H:%M"),
            int(row["total_events"]),
            int(row["failed_logins"]),
            int(row["success_logins"]),
            int(row["unique_source_ips"]),
        ]
        for _, row in active_buckets.iterrows()
    ]
    parts.append(
        _df_to_markdown_table(
            ["Time Bucket", "Total Events", "Failed Logins", "Success Logins", "Unique IPs"],
            bucket_rows,
        )
    )

    parts.extend(["## 4. Detailed Incident Findings & Evidence", ""])
    if not result.findings:
        parts.append("_No incidents to document._\n")
    else:
        for f in result.findings:
            parts.extend(
                [
                    f"### {f.incident_id}: {f.title}",
                    "",
                    f"- **Severity:** `{f.severity}` (Risk Score: **{f.risk_score}/100**)",
                    f"- **Detection Rule:** `{f.rule_id}` — {f.category}",
                    f"- **MITRE ATT&CK:** {f.mitre_attack}",
                    f"- **Source IP(s):** {', '.join(f'`{ip}`' for ip in f.source_ips)}",
                    f"- **Targeted Account(s):** {', '.join(f'`{u}`' for u in f.targeted_users)}",
                    f"- **Timeframe:** `{f.first_seen}` to `{f.last_seen}` ({f.duration_seconds}s)",
                    f"- **Event Counts:** {f.event_count} total | {f.failed_count} failed | {f.success_count} successful",
                    "",
                    "**Investigation Notes:**",
                    f"{f.investigation_notes}",
                    "",
                    "**Supporting Log Evidence:**",
                    "```text",
                ]
            )
            for ev in f.evidence_logs:
                parts.append(f"[Line {ev['line_number']:>3}] {ev['raw_log']}")
            parts.extend(["```", "", "**Recommended Response Actions:**"])
            for idx, action in enumerate(f.recommended_actions, start=1):
                parts.append(f"{idx}. {action}")
            parts.append("")

    return "\n".join(parts)


def export_reports(
    result: AnalysisResult,
    output_dir: str | Path,
    log_source: str,
) -> dict[str, Path]:
    """Write Markdown, JSON, and Pandas CSV artifacts to `output_dir`."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    md_path = out_path / "incident_report.md"
    json_path = out_path / "incidents.json"
    ip_csv_path = out_path / "ip_summary.csv"
    user_csv_path = out_path / "user_summary.csv"
    timeline_csv_path = out_path / "time_timeline.csv"
    events_csv_path = out_path / "parsed_events.csv"

    md_path.write_text(generate_markdown_report(result, log_source), encoding="utf-8")

    json_payload = {
        "log_source": str(log_source),
        "metrics": result.metrics,
        "incidents": [f.to_dict() for f in result.findings],
    }
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    result.ip_summary_df.to_csv(ip_csv_path, index=False)
    result.user_summary_df.to_csv(user_csv_path, index=False)
    result.time_bucket_df.to_csv(timeline_csv_path, index=False)
    result.events_df.to_csv(events_csv_path, index=False)

    return {
        "markdown": md_path,
        "json": json_path,
        "ip_summary_csv": ip_csv_path,
        "user_summary_csv": user_csv_path,
        "timeline_csv": timeline_csv_path,
        "parsed_events_csv": events_csv_path,
    }
