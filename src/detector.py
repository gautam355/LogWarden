"""Pandas-based detection engine for Linux authentication log monitoring."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import timedelta
import ipaddress
from typing import Any, Optional

import pandas as pd


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds for authentication anomaly and attack detection."""

    window_minutes: int = 5
    repeated_fail_threshold: int = 3
    brute_force_threshold: int = 5
    spray_user_threshold: int = 4
    distributed_ip_threshold: int = 3
    distributed_fail_threshold: int = 6
    business_hour_start: int = 8
    business_hour_end: int = 19
    max_evidence_lines: int = 10
    trusted_ips: tuple[str, ...] = ()


@dataclass
class IncidentFinding:
    """Structured security incident finding with log evidence and response playbook."""

    incident_id: str
    rule_id: str
    category: str
    title: str
    severity: str
    risk_score: int
    mitre_attack: str
    source_ips: list[str]
    targeted_users: list[str]
    first_seen: str
    last_seen: str
    duration_seconds: int
    event_count: int
    failed_count: int
    success_count: int
    evidence_logs: list[dict[str, Any]] = field(default_factory=list)
    investigation_notes: str = ""
    recommended_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    """Full output of log parsing, Pandas aggregations, and incident detection."""

    events_df: pd.DataFrame
    ip_summary_df: pd.DataFrame
    user_summary_df: pd.DataFrame
    time_bucket_df: pd.DataFrame
    hourly_summary_df: pd.DataFrame
    findings: list[IncidentFinding]
    metrics: dict[str, Any]


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _is_private_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return False


def _format_ts(ts: pd.Timestamp) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def _sample_evidence(df: pd.DataFrame, max_lines: int) -> list[dict[str, Any]]:
    """Select representative log lines (head + tail if larger than max_lines)."""
    if df.empty:
        return []
    ordered = df.sort_values(["timestamp", "line_number"], kind="mergesort")
    if len(ordered) > max_lines:
        head_n = max(1, max_lines // 2)
        tail_n = max_lines - head_n
        ordered = pd.concat([ordered.head(head_n), ordered.tail(tail_n)])
    return [
        {
            "line_number": int(row["line_number"]),
            "timestamp": _format_ts(row["timestamp"]),
            "event_type": str(row["event_type"]),
            "raw_log": str(row["raw_log"]),
        }
        for _, row in ordered.iterrows()
    ]


def _peak_sliding_window(
    timestamps: pd.Series, window_minutes: int
) -> tuple[int, pd.Timestamp, pd.Timestamp]:
    """Find the maximum event count inside any sliding window of `window_minutes`."""
    sorted_ts = timestamps.sort_values().reset_index(drop=True)
    window = timedelta(minutes=window_minutes)
    left = 0
    best_count = 0
    best_start = sorted_ts.iloc[0]
    best_end = sorted_ts.iloc[0]

    for right in range(len(sorted_ts)):
        while sorted_ts.iloc[right] - sorted_ts.iloc[left] > window:
            left += 1
        count = right - left + 1
        if count > best_count:
            best_count = count
            best_start = sorted_ts.iloc[left]
            best_end = sorted_ts.iloc[right]

    return best_count, best_start, best_end


def summarize_by_source_ip(df: pd.DataFrame) -> pd.DataFrame:
    """Group parsed events by source IP with failure, success, and user counts."""
    ip_df = df[df["source_ip"].notna()].copy()
    if ip_df.empty:
        return pd.DataFrame(
            columns=[
                "source_ip",
                "total_events",
                "failed_logins",
                "success_logins",
                "invalid_user_events",
                "unique_users",
                "failure_rate_pct",
                "first_seen",
                "last_seen",
            ]
        )

    grouped = (
        ip_df.groupby("source_ip", as_index=False)
        .agg(
            total_events=("line_number", "count"),
            failed_logins=("is_failed_login", "sum"),
            success_logins=("is_success_login", "sum"),
            invalid_user_events=("is_invalid_user", "sum"),
            unique_users=("username", lambda s: int(s.dropna().nunique())),
            first_seen=("timestamp", "min"),
            last_seen=("timestamp", "max"),
        )
    )
    auth_attempts = grouped["failed_logins"] + grouped["success_logins"]
    grouped["failure_rate_pct"] = (
        (grouped["failed_logins"] / auth_attempts.where(auth_attempts > 0, 1)) * 100
    ).round(1)
    grouped.loc[auth_attempts == 0, "failure_rate_pct"] = 0.0
    grouped = grouped.sort_values(
        ["failed_logins", "total_events"], ascending=[False, False]
    ).reset_index(drop=True)
    return grouped


def summarize_by_user(df: pd.DataFrame) -> pd.DataFrame:
    """Group parsed events by targeted username."""
    user_df = df[df["username"].notna()].copy()
    if user_df.empty:
        return pd.DataFrame(
            columns=[
                "username",
                "total_events",
                "failed_logins",
                "success_logins",
                "unique_source_ips",
                "first_seen",
                "last_seen",
            ]
        )

    grouped = (
        user_df.groupby("username", as_index=False)
        .agg(
            total_events=("line_number", "count"),
            failed_logins=("is_failed_login", "sum"),
            success_logins=("is_success_login", "sum"),
            unique_source_ips=("source_ip", lambda s: int(s.dropna().nunique())),
            first_seen=("timestamp", "min"),
            last_seen=("timestamp", "max"),
        )
        .sort_values(["failed_logins", "total_events"], ascending=[False, False])
        .reset_index(drop=True)
    )
    return grouped


def summarize_by_time_bucket(df: pd.DataFrame, freq: str = "5min") -> pd.DataFrame:
    """Group authentication events into fixed timestamp buckets using Pandas."""
    if df.empty:
        return pd.DataFrame(
            columns=[
                "time_bucket",
                "total_events",
                "failed_logins",
                "success_logins",
                "unique_source_ips",
            ]
        )

    bucketed = (
        df.assign(time_bucket=df["timestamp"].dt.floor(freq))
        .groupby("time_bucket", as_index=False)
        .agg(
            total_events=("line_number", "count"),
            failed_logins=("is_failed_login", "sum"),
            success_logins=("is_success_login", "sum"),
            unique_source_ips=("source_ip", lambda s: int(s.dropna().nunique())),
        )
        .sort_values("time_bucket")
        .reset_index(drop=True)
    )
    return bucketed


def summarize_by_hour(df: pd.DataFrame) -> pd.DataFrame:
    """Group authentication events by hour of day (0-23) to reveal off-hours activity."""
    if df.empty:
        return pd.DataFrame(
            columns=["hour", "total_events", "failed_logins", "success_logins", "unique_ips"]
        )

    hourly = (
        df.assign(hour=df["timestamp"].dt.hour)
        .groupby("hour", as_index=False)
        .agg(
            total_events=("line_number", "count"),
            failed_logins=("is_failed_login", "sum"),
            success_logins=("is_success_login", "sum"),
            unique_ips=("source_ip", lambda s: int(s.dropna().nunique())),
        )
        .sort_values("hour")
        .reset_index(drop=True)
    )
    return hourly


def _detect_compromise_after_brute_force(
    df: pd.DataFrame, config: DetectionConfig
) -> tuple[list[IncidentFinding], set[str], set[int]]:
    """Detect source IPs that succeed in logging in after repeated failed attempts."""
    findings: list[IncidentFinding] = []
    flagged_ips: set[str] = set()
    flagged_success_lines: set[int] = set()

    ip_events = df[df["source_ip"].notna()]
    for source_ip, group in ip_events.groupby("source_ip"):
        failures = group[group["is_failed_login"]]
        successes = group[group["is_success_login"]]
        if failures.empty or successes.empty:
            continue

        first_fail_ts = failures["timestamp"].min()
        post_fail_successes = successes[successes["timestamp"] >= first_fail_ts]
        if post_fail_successes.empty or len(failures) < config.repeated_fail_threshold:
            continue

        first_success = post_fail_successes.iloc[0]
        preceding_fails = failures[failures["timestamp"] <= first_success["timestamp"]]
        if len(preceding_fails) < config.repeated_fail_threshold:
            continue

        compromised_users = sorted(
            {str(u) for u in post_fail_successes["username"].dropna().unique()}
        )
        # Correlate post-login sudo/persistence events by compromised users
        post_login_window_end = first_success["timestamp"] + timedelta(minutes=30)
        post_events = df[
            (df["username"].isin(compromised_users))
            & (df["timestamp"] >= first_success["timestamp"])
            & (df["timestamp"] <= post_login_window_end)
            & (df["event_type"].isin(["sudo_command", "sudo_auth_failure", "user_added", "user_modified"]))
        ]
        # Also include user_added/user_modified created by root right after sudo
        persistence_events = df[
            (df["timestamp"] >= first_success["timestamp"])
            & (df["timestamp"] <= post_login_window_end)
            & (df["event_type"].isin(["user_added", "user_modified"]))
        ]

        evidence_df = (
            pd.concat([preceding_fails, post_fail_successes, post_events, persistence_events])
            .drop_duplicates(subset=["line_number"])
            .sort_values(["timestamp", "line_number"], kind="mergesort")
        )

        flagged_ips.add(str(source_ip))
        flagged_success_lines.update(int(x) for x in post_fail_successes["line_number"])

        has_persistence = not persistence_events.empty
        extra_note = (
            f" Post-authentication privilege escalation or account creation activity "
            f"was observed ({len(persistence_events)} persistence event(s) within 30 minutes)."
            if has_persistence
            else ""
        )

        first_ts = evidence_df["timestamp"].min()
        last_ts = evidence_df["timestamp"].max()
        duration = int((last_ts - first_ts).total_seconds())
        all_users = sorted({str(u) for u in evidence_df["username"].dropna().unique()})

        findings.append(
            IncidentFinding(
                incident_id="",
                rule_id="RULE-001",
                category="Account Compromise",
                title=f"Brute-Force Followed by Successful Login from {source_ip}",
                severity="CRITICAL",
                risk_score=98 if has_persistence else 92,
                mitre_attack="T1110 / T1078 (Brute Force -> Valid Accounts)",
                source_ips=[str(source_ip)],
                targeted_users=all_users,
                first_seen=_format_ts(first_ts),
                last_seen=_format_ts(last_ts),
                duration_seconds=duration,
                event_count=len(evidence_df),
                failed_count=len(preceding_fails),
                success_count=len(post_fail_successes),
                evidence_logs=_sample_evidence(evidence_df, config.max_evidence_lines),
                investigation_notes=(
                    f"Source IP {source_ip} generated {len(preceding_fails)} failed login attempt(s) "
                    f"before successfully authenticating as {', '.join(compromised_users)} via "
                    f"{first_success['auth_method']} at {_format_ts(first_success['timestamp'])}."
                    f"{extra_note} This pattern strongly indicates an active credential compromise "
                    f"rather than benign mistyped credentials."
                ),
                recommended_actions=[
                    f"Immediately terminate active SSH sessions for {', '.join(compromised_users)} and block {source_ip} at the perimeter firewall/UFW.",
                    f"Force password rotation and revoke/audit authorized SSH keys for compromised account(s): {', '.join(compromised_users)}.",
                    "Audit /etc/passwd, /etc/shadow, /etc/sudoers, and recent cron/systemd persistence artifacts for unauthorized backdoor accounts.",
                    "Inspect bash history and host telemetry (auditd/journalctl) for commands executed after the successful login.",
                ],
            )
        )

    return findings, flagged_ips, flagged_success_lines


def _detect_brute_force_and_spray(
    df: pd.DataFrame, config: DetectionConfig, compromise_ips: set[str]
) -> tuple[list[IncidentFinding], set[str]]:
    """Detect high-velocity brute force, password spraying, and repeated failures per IP."""
    findings: list[IncidentFinding] = []
    high_severity_ips: set[str] = set(compromise_ips)

    failed_df = df[(df["is_failed_login"]) & (df["source_ip"].notna())].copy()
    if failed_df.empty:
        return findings, high_severity_ips

    for source_ip, group in failed_df.groupby("source_ip"):
        ip_str = str(source_ip)
        if ip_str in config.trusted_ips:
            continue

        group_sorted = group.sort_values(["timestamp", "line_number"], kind="mergesort")
        total_fails = len(group_sorted)
        unique_users = sorted({str(u) for u in group_sorted["username"].dropna().unique()})
        peak_count, burst_start, burst_end = _peak_sliding_window(
            group_sorted["timestamp"], config.window_minutes
        )

        # Include associated invalid_user/max_auth_attempts lines for richer context
        context_df = df[
            (df["source_ip"] == ip_str)
            & (df["event_type"].isin(["failed_password", "invalid_user", "max_auth_attempts", "sudo_auth_failure"]))
        ].sort_values(["timestamp", "line_number"], kind="mergesort")

        first_ts = group_sorted["timestamp"].min()
        last_ts = group_sorted["timestamp"].max()
        duration = int((last_ts - first_ts).total_seconds())

        # Password spray check: single IP targeting >= spray_user_threshold distinct accounts
        if len(unique_users) >= config.spray_user_threshold:
            high_severity_ips.add(ip_str)
            severity = "HIGH" if total_fails < 15 else "CRITICAL"
            findings.append(
                IncidentFinding(
                    incident_id="",
                    rule_id="RULE-003",
                    category="Password Spraying",
                    title=f"SSH Password Spraying / User Enumeration from {ip_str}",
                    severity=severity,
                    risk_score=85 if severity == "HIGH" else 90,
                    mitre_attack="T1110.003 (Password Spraying)",
                    source_ips=[ip_str],
                    targeted_users=unique_users,
                    first_seen=_format_ts(first_ts),
                    last_seen=_format_ts(last_ts),
                    duration_seconds=duration,
                    event_count=len(context_df),
                    failed_count=total_fails,
                    success_count=0,
                    evidence_logs=_sample_evidence(group_sorted, config.max_evidence_lines),
                    investigation_notes=(
                        f"Source IP {ip_str} attempted authentication against {len(unique_users)} distinct "
                        f"usernames ({', '.join(unique_users[:6])}{'...' if len(unique_users) > 6 else ''}) "
                        f"across {total_fails} failed attempts (peak {peak_count} within "
                        f"{config.window_minutes}m). Breadth across multiple accounts indicates automated "
                        f"username enumeration or password spraying."
                    ),
                    recommended_actions=[
                        f"Block {ip_str} via firewall/fail2ban and check threat intelligence reputation feeds.",
                        "Verify none of the targeted service/system accounts use default or weak passwords.",
                        "Disable SSH password authentication (PasswordAuthentication no) in favor of SSH keys + MFA.",
                    ],
                )
            )
            continue

        # High-velocity brute force check (skip if already reported as compromise-after-BF)
        if ip_str not in compromise_ips and peak_count >= config.brute_force_threshold:
            high_severity_ips.add(ip_str)
            severity = "CRITICAL" if peak_count >= config.brute_force_threshold * 3 else "HIGH"
            findings.append(
                IncidentFinding(
                    incident_id="",
                    rule_id="RULE-002",
                    category="Brute-Force Attack",
                    title=f"High-Velocity SSH Brute-Force Attack from {ip_str}",
                    severity=severity,
                    risk_score=88 if severity == "CRITICAL" else 80,
                    mitre_attack="T1110.001 (Password Guessing)",
                    source_ips=[ip_str],
                    targeted_users=unique_users,
                    first_seen=_format_ts(first_ts),
                    last_seen=_format_ts(last_ts),
                    duration_seconds=duration,
                    event_count=len(context_df),
                    failed_count=total_fails,
                    success_count=0,
                    evidence_logs=_sample_evidence(group_sorted, config.max_evidence_lines),
                    investigation_notes=(
                        f"Source IP {ip_str} executed {total_fails} failed login attempts with a peak "
                        f"burst of {peak_count} failures between {_format_ts(burst_start)} and "
                        f"{_format_ts(burst_end)} (within {config.window_minutes} minutes), targeting "
                        f"account(s): {', '.join(unique_users)}."
                    ),
                    recommended_actions=[
                        f"Drop inbound SSH traffic from {ip_str} immediately (e.g., ufw deny from {ip_str}).",
                        "Confirm fail2ban sshd jail is active with aggressive ban windows for repeat offenders.",
                        "Restrict SSH port 22 access to VPN/bastion allowlists and enforce PermitRootLogin no.",
                    ],
                )
            )
            continue

        # Repeated failed logins (slow-and-low or persistent probing)
        if ip_str not in high_severity_ips and total_fails >= config.repeated_fail_threshold:
            findings.append(
                IncidentFinding(
                    incident_id="",
                    rule_id="RULE-005",
                    category="Repeated Failed Logins",
                    title=f"Repeated Authentication Failures from {ip_str}",
                    severity="MEDIUM",
                    risk_score=55,
                    mitre_attack="T1110 (Brute Force - Low Rate)",
                    source_ips=[ip_str],
                    targeted_users=unique_users,
                    first_seen=_format_ts(first_ts),
                    last_seen=_format_ts(last_ts),
                    duration_seconds=duration,
                    event_count=len(context_df),
                    failed_count=total_fails,
                    success_count=0,
                    evidence_logs=_sample_evidence(group_sorted, config.max_evidence_lines),
                    investigation_notes=(
                        f"Source IP {ip_str} recorded {total_fails} failed authentication attempts "
                        f"over {max(duration, 1)}s against {', '.join(unique_users)}. Although below "
                        f"the high-velocity burst threshold ({config.brute_force_threshold} in "
                        f"{config.window_minutes}m), repeated failures warrant monitoring for slow brute-force."
                    ),
                    recommended_actions=[
                        f"Monitor {ip_str} across correlated firewall/IDS logs and verify whether it is an expected host.",
                        "Apply rate limiting or temporary fail2ban jail if failures continue.",
                    ],
                )
            )

    return findings, high_severity_ips


def _detect_distributed_brute_force(
    df: pd.DataFrame, config: DetectionConfig
) -> list[IncidentFinding]:
    """Detect multiple distinct source IPs attacking the same username in a short window."""
    findings: list[IncidentFinding] = []
    failed_df = df[(df["is_failed_login"]) & (df["username"].notna()) & (df["source_ip"].notna())]
    if failed_df.empty:
        return findings

    bucket_freq = f"{config.window_minutes * 3}min"
    bucketed = failed_df.assign(time_bucket=failed_df["timestamp"].dt.floor(bucket_freq))

    for (username, _bucket), group in bucketed.groupby(["username", "time_bucket"]):
        unique_ips = sorted({str(ip) for ip in group["source_ip"].dropna().unique()})
        if (
            len(unique_ips) >= config.distributed_ip_threshold
            and len(group) >= config.distributed_fail_threshold
        ):
            first_ts = group["timestamp"].min()
            last_ts = group["timestamp"].max()
            findings.append(
                IncidentFinding(
                    incident_id="",
                    rule_id="RULE-004",
                    category="Distributed Brute Force",
                    title=f"Distributed Brute-Force Targeting Account '{username}'",
                    severity="HIGH",
                    risk_score=82,
                    mitre_attack="T1110.004 / T1110 (Distributed Credential Attack)",
                    source_ips=unique_ips,
                    targeted_users=[str(username)],
                    first_seen=_format_ts(first_ts),
                    last_seen=_format_ts(last_ts),
                    duration_seconds=int((last_ts - first_ts).total_seconds()),
                    event_count=len(group),
                    failed_count=len(group),
                    success_count=0,
                    evidence_logs=_sample_evidence(group, config.max_evidence_lines),
                    investigation_notes=(
                        f"{len(unique_ips)} distinct source IPs ({', '.join(unique_ips)}) targeted "
                        f"account '{username}' with {len(group)} failed logins within a "
                        f"{config.window_minutes * 3}-minute window, bypassing simple per-IP thresholds."
                    ),
                    recommended_actions=[
                        f"Lock or strictly key-restrict account '{username}' if it is not required for external SSH.",
                        "Block participating attack IPs and check subnet prefixes for coordinated botnet activity.",
                        "Enable adaptive/distributed rate limiting or jump-host access controls.",
                    ],
                )
            )
    return findings


def _detect_anomalous_access(
    df: pd.DataFrame,
    config: DetectionConfig,
    flagged_success_lines: set[int],
) -> list[IncidentFinding]:
    """Detect off-hours logins, direct root logins, and anomalous privilege/persistence events."""
    findings: list[IncidentFinding] = []

    success_df = df[df["is_success_login"]].copy()
    if not success_df.empty:
        # Compute IP frequency across successful logins to spot rare/unusual source IPs
        ip_success_counts = success_df["source_ip"].value_counts().to_dict()

        for _, row in success_df.iterrows():
            line_no = int(row["line_number"])
            if line_no in flagged_success_lines:
                continue

            source_ip = str(row["source_ip"]) if pd.notna(row["source_ip"]) else "unknown"
            if source_ip in config.trusted_ips:
                continue

            username = str(row["username"]) if pd.notna(row["username"]) else "unknown"
            ts: pd.Timestamp = row["timestamp"]
            hour = ts.hour
            is_off_hours = hour < config.business_hour_start or hour >= config.business_hour_end
            is_root = username == "root"
            is_external = not _is_private_ip(source_ip)
            is_password_auth = row["auth_method"] == "password"
            is_rare_ip = ip_success_counts.get(source_ip, 0) == 1

            reasons: list[str] = []
            if is_root:
                reasons.append("direct privileged 'root' SSH login")
            if is_off_hours:
                reasons.append(
                    f"off-hours access at {ts.strftime('%H:%M:%S')} "
                    f"(outside {config.business_hour_start:02d}:00-{config.business_hour_end:02d}:00)"
                )
            if is_external and is_password_auth:
                reasons.append("password-based login from external IP")
            elif is_external and is_rare_ip and (is_off_hours or is_root):
                reasons.append("first-seen external IP")

            # Require a meaningful anomaly signal (don't alert purely on normal daytime key auth)
            if not (is_root or (is_off_hours and (is_external or is_password_auth or is_rare_ip))):
                continue

            severity = "HIGH" if (is_root or (is_off_hours and is_external and is_password_auth)) else "MEDIUM"
            risk_score = 84 if severity == "HIGH" else 62

            single_df = df[df["line_number"] == line_no]
            findings.append(
                IncidentFinding(
                    incident_id="",
                    rule_id="RULE-006",
                    category="Anomalous Access",
                    title=f"Anomalous Login for '{username}' from {source_ip}",
                    severity=severity,
                    risk_score=risk_score,
                    mitre_attack="T1078 (Valid Accounts - Anomalous Login)",
                    source_ips=[source_ip],
                    targeted_users=[username],
                    first_seen=_format_ts(ts),
                    last_seen=_format_ts(ts),
                    duration_seconds=0,
                    event_count=1,
                    failed_count=0,
                    success_count=1,
                    evidence_logs=_sample_evidence(single_df, 5),
                    investigation_notes=(
                        f"Successful {row['auth_method']} login for user '{username}' from {source_ip} "
                        f"at {_format_ts(ts)} triggered anomaly indicators: {'; '.join(reasons)}."
                    ),
                    recommended_actions=[
                        f"Verify with user '{username}' (or on-call engineer) whether login from {source_ip} at {_format_ts(ts)} was authorized.",
                        "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and require sudo from named user accounts.",
                        "Review session commands and subsequent sudo/file changes on the host.",
                    ],
                )
            )

    # Standalone privilege escalation / persistence signals (useradd / sudo failures)
    sudo_fails = df[df["event_type"] == "sudo_auth_failure"]
    if len(sudo_fails) >= 3:
        for username, group in sudo_fails.groupby("username"):
            if len(group) < 3:
                continue
            first_ts = group["timestamp"].min()
            last_ts = group["timestamp"].max()
            findings.append(
                IncidentFinding(
                    incident_id="",
                    rule_id="RULE-007",
                    category="Privilege Escalation Attempt",
                    title=f"Repeated Local Sudo Authentication Failures for '{username}'",
                    severity="HIGH",
                    risk_score=78,
                    mitre_attack="T1548.003 (Sudo and Sudo Caching)",
                    source_ips=["local"],
                    targeted_users=[str(username)],
                    first_seen=_format_ts(first_ts),
                    last_seen=_format_ts(last_ts),
                    duration_seconds=int((last_ts - first_ts).total_seconds()),
                    event_count=len(group),
                    failed_count=len(group),
                    success_count=0,
                    evidence_logs=_sample_evidence(group, config.max_evidence_lines),
                    investigation_notes=(
                        f"User '{username}' triggered {len(group)} sudo authentication failures between "
                        f"{_format_ts(first_ts)} and {_format_ts(last_ts)}, indicating possible local "
                        f"privilege escalation probing."
                    ),
                    recommended_actions=[
                        f"Investigate active processes and shell sessions owned by '{username}'.",
                        "Review /etc/sudoers permissions and validate account integrity.",
                    ],
                )
            )

    return findings


def analyze_logs(
    df: pd.DataFrame, config: Optional[DetectionConfig] = None
) -> AnalysisResult:
    """Run Pandas aggregations and all incident detection rules on parsed auth logs."""
    cfg = config or DetectionConfig()

    ip_summary_df = summarize_by_source_ip(df)
    user_summary_df = summarize_by_user(df)
    time_bucket_df = summarize_by_time_bucket(df, freq=f"{cfg.window_minutes}min")
    hourly_summary_df = summarize_by_hour(df)

    findings: list[IncidentFinding] = []

    if not df.empty:
        comp_findings, comp_ips, flagged_success_lines = _detect_compromise_after_brute_force(
            df, cfg
        )
        findings.extend(comp_findings)

        bf_findings, _ = _detect_brute_force_and_spray(df, cfg, comp_ips)
        findings.extend(bf_findings)

        findings.extend(_detect_distributed_brute_force(df, cfg))
        findings.extend(_detect_anomalous_access(df, cfg, flagged_success_lines))

    # Sort by severity then risk_score descending, then assign sequential incident IDs
    findings.sort(
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99), -f.risk_score, f.first_seen)
    )
    year = int(df["timestamp"].dt.year.iloc[0]) if not df.empty else 2026
    for idx, finding in enumerate(findings, start=1):
        finding.incident_id = f"INC-{year}-{idx:03d}"

    severity_counts = {
        sev: sum(1 for f in findings if f.severity == sev)
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }

    metrics = {
        "total_log_lines": int(len(df)),
        "total_failed_logins": int(df["is_failed_login"].sum()) if not df.empty else 0,
        "total_success_logins": int(df["is_success_login"].sum()) if not df.empty else 0,
        "unique_source_ips": int(df["source_ip"].dropna().nunique()) if not df.empty else 0,
        "unique_usernames": int(df["username"].dropna().nunique()) if not df.empty else 0,
        "time_range_start": _format_ts(df["timestamp"].min()) if not df.empty else "N/A",
        "time_range_end": _format_ts(df["timestamp"].max()) if not df.empty else "N/A",
        "total_incidents": len(findings),
        "severity_counts": severity_counts,
    }

    return AnalysisResult(
        events_df=df,
        ip_summary_df=ip_summary_df,
        user_summary_df=user_summary_df,
        time_bucket_df=time_bucket_df,
        hourly_summary_df=hourly_summary_df,
        findings=findings,
        metrics=metrics,
    )
