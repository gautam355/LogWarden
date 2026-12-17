"""CLI entry point for Security Log Monitoring and Incident Analysis."""

from __future__ import annotations

import argparse
from pathlib import Path
import time
from typing import Optional

from src.detector import AnalysisResult, DetectionConfig, analyze_logs
from src.log_parser import parse_auth_log_file
from src.report_generator import export_reports


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Parse Linux authentication logs with Pandas, detect brute-force/anomalous "
            "access patterns, and generate structured incident reports."
        )
    )
    parser.add_argument(
        "--log",
        default="data/sample_auth.log",
        help="Path to Linux auth.log / secure file (default: data/sample_auth.log)",
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="Directory to write incident_report.md, incidents.json, and CSV summaries",
    )
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help="Default year for RFC 3164 syslog timestamps without a year",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=5,
        help="Sliding/bucket window in minutes for burst detection (default: 5)",
    )
    parser.add_argument(
        "--repeated-fail-threshold",
        type=int,
        default=3,
        help="Minimum failed logins to flag repeated failures (default: 3)",
    )
    parser.add_argument(
        "--brute-force-threshold",
        type=int,
        default=5,
        help="Failed logins within window to flag brute-force burst (default: 5)",
    )
    parser.add_argument(
        "--spray-user-threshold",
        type=int,
        default=4,
        help="Distinct targeted users from one IP to flag password spray (default: 4)",
    )
    parser.add_argument(
        "--business-hours",
        default="8-19",
        help="Normal business hours range START-END in 24h format (default: 8-19)",
    )
    parser.add_argument(
        "--trusted-ips",
        nargs="*",
        default=[],
        help="Optional list of trusted/allowlisted source IPs to exclude from alerts",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Continuously monitor the log file for modifications and emit live alerts",
    )
    parser.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds when --watch is enabled (default: 2.0)",
    )
    return parser


def _parse_business_hours(spec: str) -> tuple[int, int]:
    try:
        start_s, end_s = spec.split("-", maxsplit=1)
        start, end = int(start_s), int(end_s)
        if not (0 <= start <= 23 and 1 <= end <= 24 and start < end):
            raise ValueError
        return start, end
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid --business-hours '{spec}'. Expected START-END like '8-19'."
        ) from exc


def run_analysis(
    log_path: Path,
    output_dir: Path,
    config: DetectionConfig,
    default_year: Optional[int] = None,
) -> tuple[AnalysisResult, dict[str, Path]]:
    """Parse log file, run Pandas detections, and export report artifacts."""
    events_df = parse_auth_log_file(log_path, default_year=default_year)
    result = analyze_logs(events_df, config=config)
    outputs = export_reports(result, output_dir, log_source=str(log_path))
    return result, outputs


def _print_summary(
    log_path: Path, result: AnalysisResult, outputs: dict[str, Path]
) -> None:
    m = result.metrics
    sev = m["severity_counts"]
    print("=" * 72)
    print("LOGWARDEN // SECURITY LOG MONITORING & INCIDENT ANALYSIS")
    print("=" * 72)
    print(f"Log File       : {log_path}")
    print(f"Time Window    : {m['time_range_start']} -> {m['time_range_end']}")
    print(
        f"Events Parsed  : {m['total_log_lines']} "
        f"(Failed: {m['total_failed_logins']}, Success: {m['total_success_logins']}, "
        f"Unique IPs: {m['unique_source_ips']})"
    )
    print(
        f"Incidents      : {m['total_incidents']} "
        f"[CRITICAL={sev['CRITICAL']} HIGH={sev['HIGH']} "
        f"MEDIUM={sev['MEDIUM']} LOW={sev['LOW']}]"
    )
    print("-" * 72)
    for f in result.findings:
        print(
            f"[{f.severity:<8}] {f.incident_id} | {f.title} "
            f"(Risk {f.risk_score}/100, Events={f.event_count})"
        )
    print("-" * 72)
    print("Generated Artifacts:")
    for label, path in outputs.items():
        print(f"  - {label:<18}: {path}")
    print("=" * 72)


def watch_log_file(
    log_path: Path,
    output_dir: Path,
    config: DetectionConfig,
    default_year: Optional[int] = None,
    poll_interval: float = 2.0,
    max_cycles: Optional[int] = None,
) -> list[str]:
    """Monitor `log_path` for changes, re-analyze via Pandas, and emit new incident alerts."""
    seen_signatures: set[tuple[str, str, tuple[str, ...], int]] = set()
    emitted_alerts: list[str] = []
    last_mtime_ns: Optional[int] = None
    last_size: Optional[int] = None
    cycles = 0

    print(f"[LOGWARDEN] Monitoring {log_path} every {poll_interval:.1f}s (Ctrl+C to stop)...")
    try:
        while max_cycles is None or cycles < max_cycles:
            cycles += 1
            if log_path.is_file():
                stat = log_path.stat()
                if stat.st_mtime_ns != last_mtime_ns or stat.st_size != last_size:
                    last_mtime_ns = stat.st_mtime_ns
                    last_size = stat.st_size
                    result, outputs = run_analysis(
                        log_path, output_dir, config, default_year=default_year
                    )
                    if not seen_signatures:
                        _print_summary(log_path, result, outputs)
                    for f in result.findings:
                        sig = (f.rule_id, f.category, tuple(f.source_ips), f.event_count)
                        if sig not in seen_signatures:
                            seen_signatures.add(sig)
                            alert_line = (
                                f"[ALERT][{f.severity}] {f.incident_id} {f.title} "
                                f"(Events={f.event_count}, Risk={f.risk_score}/100)"
                            )
                            emitted_alerts.append(alert_line)
                            if cycles > 1:
                                print(alert_line)
            if max_cycles is not None and cycles >= max_cycles:
                break
            time.sleep(poll_interval)
    except KeyboardInterrupt:
        print("\n[LOGWARDEN] Stopped monitoring.")
    return emitted_alerts


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    bh_start, bh_end = _parse_business_hours(args.business_hours)

    config = DetectionConfig(
        window_minutes=args.window_minutes,
        repeated_fail_threshold=args.repeated_fail_threshold,
        brute_force_threshold=args.brute_force_threshold,
        spray_user_threshold=args.spray_user_threshold,
        business_hour_start=bh_start,
        business_hour_end=bh_end,
        trusted_ips=tuple(args.trusted_ips),
    )

    log_path = Path(args.log)
    output_dir = Path(args.output_dir)

    if args.watch:
        watch_log_file(
            log_path,
            output_dir,
            config,
            default_year=args.year,
            poll_interval=args.poll_interval,
        )
        return 0

    result, outputs = run_analysis(
        log_path, output_dir, config, default_year=args.year
    )
    _print_summary(log_path, result, outputs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
