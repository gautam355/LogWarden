"""Linux authentication log parser producing structured Pandas DataFrames."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import re
from typing import Iterable, Optional

import pandas as pd

# RFC 3164 syslog header: "Dec 18 01:14:22 prod-web-01 sshd[4821]: <message>"
_RFC3164_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[a-zA-Z0-9_.\-/]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)

# ISO-8601 syslog header: "2026-12-18T01:14:22.123456+00:00 prod-web-01 sshd[4821]: <message>"
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<iso_ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<process>[a-zA-Z0-9_.\-/]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)


@dataclass(frozen=True)
class _EventRule:
    event_type: str
    pattern: re.Pattern[str]
    auth_method: Optional[str] = None
    is_invalid_user: bool = False


_EVENT_RULES: tuple[_EventRule, ...] = (
    _EventRule(
        event_type="failed_password",
        pattern=re.compile(
            r"Failed password for (?P<invalid>invalid user )?(?P<username>\S+) "
            r"from (?P<source_ip>\S+) port (?P<port>\d+)"
        ),
        auth_method="password",
    ),
    _EventRule(
        event_type="accepted_password",
        pattern=re.compile(
            r"Accepted password for (?P<username>\S+) from (?P<source_ip>\S+) port (?P<port>\d+)"
        ),
        auth_method="password",
    ),
    _EventRule(
        event_type="accepted_publickey",
        pattern=re.compile(
            r"Accepted publickey for (?P<username>\S+) from (?P<source_ip>\S+) port (?P<port>\d+)"
        ),
        auth_method="publickey",
    ),
    _EventRule(
        event_type="invalid_user",
        pattern=re.compile(
            r"Invalid user (?P<username>\S+) from (?P<source_ip>\S+)(?: port (?P<port>\d+))?"
        ),
        is_invalid_user=True,
    ),
    _EventRule(
        event_type="max_auth_attempts",
        pattern=re.compile(
            r"maximum authentication attempts exceeded for (?P<invalid>invalid user )?"
            r"(?P<username>\S+) from (?P<source_ip>\S+) port (?P<port>\d+)"
        ),
    ),
    _EventRule(
        event_type="connection_closed",
        pattern=re.compile(
            r"(?:Connection closed|Disconnected) (?:by|from) (?:authenticating|invalid) user "
            r"(?P<username>\S+) (?P<source_ip>\S+) port (?P<port>\d+)"
        ),
    ),
    _EventRule(
        event_type="sudo_command",
        pattern=re.compile(
            r"^\s*(?P<username>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=\S+\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<command>.+)$"
        ),
        auth_method="sudo",
    ),
    _EventRule(
        event_type="sudo_auth_failure",
        pattern=re.compile(
            r"authentication failure;.*ruser=(?P<username>\S*).*user=(?P<target_user>\S+)"
        ),
        auth_method="sudo",
    ),
    _EventRule(
        event_type="sudo_auth_failure",
        pattern=re.compile(
            r"^\s*(?P<username>\S+)\s*:\s*\d+\s+incorrect password attempts"
        ),
        auth_method="sudo",
    ),
    _EventRule(
        event_type="session_opened",
        pattern=re.compile(r"session opened for user (?P<username>[^\s(]+)"),
    ),
    _EventRule(
        event_type="session_closed",
        pattern=re.compile(r"session closed for user (?P<username>[^\s(]+)"),
    ),
    _EventRule(
        event_type="user_added",
        pattern=re.compile(r"new user: name=(?P<username>[^,\s]+)"),
    ),
    _EventRule(
        event_type="user_modified",
        pattern=re.compile(r"add '(?P<username>[^']+)' to group '(?P<group>[^']+)'"),
    ),
)

_COLUMNS = [
    "line_number",
    "timestamp",
    "host",
    "process",
    "pid",
    "event_type",
    "username",
    "target_user",
    "source_ip",
    "port",
    "auth_method",
    "is_invalid_user",
    "is_failed_login",
    "is_success_login",
    "command",
    "message",
    "raw_log",
]


def _parse_syslog_header(
    line: str, default_year: int
) -> Optional[tuple[pd.Timestamp, str, str, Optional[int], str]]:
    """Extract timestamp, host, process, pid, and message from a syslog line."""
    iso_match = _ISO_SYSLOG_RE.match(line)
    if iso_match:
        ts = pd.to_datetime(iso_match.group("iso_ts"), utc=True).tz_localize(None)
        pid = int(iso_match.group("pid")) if iso_match.group("pid") else None
        return (
            ts,
            iso_match.group("host"),
            iso_match.group("process"),
            pid,
            iso_match.group("message"),
        )

    rfc_match = _RFC3164_RE.match(line)
    if rfc_match:
        ts_str = (
            f"{default_year} {rfc_match.group('month')} "
            f"{int(rfc_match.group('day')):02d} {rfc_match.group('time')}"
        )
        ts = pd.Timestamp(datetime.strptime(ts_str, "%Y %b %d %H:%M:%S"))
        pid = int(rfc_match.group("pid")) if rfc_match.group("pid") else None
        return (
            ts,
            rfc_match.group("host"),
            rfc_match.group("process"),
            pid,
            rfc_match.group("message"),
        )

    return None


def _classify_message(message: str) -> dict[str, object]:
    """Match a syslog message against authentication event rules."""
    for rule in _EVENT_RULES:
        match = rule.pattern.search(message)
        if not match:
            continue
        groups = match.groupdict()
        is_invalid = rule.is_invalid_user or bool(groups.get("invalid"))
        port_raw = groups.get("port")
        return {
            "event_type": rule.event_type,
            "username": groups.get("username") or None,
            "target_user": groups.get("target_user") or None,
            "source_ip": groups.get("source_ip") or None,
            "port": int(port_raw) if port_raw else None,
            "auth_method": rule.auth_method,
            "is_invalid_user": is_invalid,
            "command": groups.get("command") or None,
        }

    return {
        "event_type": "other",
        "username": None,
        "target_user": None,
        "source_ip": None,
        "port": None,
        "auth_method": None,
        "is_invalid_user": False,
        "command": None,
    }


def parse_auth_log_lines(
    lines: Iterable[str],
    default_year: Optional[int] = None,
) -> pd.DataFrame:
    """Parse Linux authentication log lines into a normalized Pandas DataFrame."""
    year = default_year or datetime.now().year
    records: list[dict[str, object]] = []

    for line_number, raw in enumerate(lines, start=1):
        line = raw.rstrip("\r\n")
        if not line.strip():
            continue

        header = _parse_syslog_header(line, default_year=year)
        if header is None:
            continue

        ts, host, process, pid, message = header
        parsed = _classify_message(message)
        event_type = parsed["event_type"]

        records.append(
            {
                "line_number": line_number,
                "timestamp": ts,
                "host": host,
                "process": process,
                "pid": pid,
                "event_type": event_type,
                "username": parsed["username"],
                "target_user": parsed["target_user"],
                "source_ip": parsed["source_ip"],
                "port": parsed["port"],
                "auth_method": parsed["auth_method"],
                "is_invalid_user": parsed["is_invalid_user"],
                "is_failed_login": event_type in {"failed_password", "sudo_auth_failure"},
                "is_success_login": event_type in {"accepted_password", "accepted_publickey"},
                "command": parsed["command"],
                "message": message,
                "raw_log": line,
            }
        )

    if not records:
        return pd.DataFrame(columns=_COLUMNS)

    df = pd.DataFrame(records, columns=_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values(["timestamp", "line_number"], kind="mergesort").reset_index(drop=True)
    return df


def parse_auth_log_file(
    log_path: str | Path,
    default_year: Optional[int] = None,
) -> pd.DataFrame:
    """Load and parse a Linux auth.log / secure file from disk."""
    path = Path(log_path)
    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_auth_log_lines(handle, default_year=default_year)
