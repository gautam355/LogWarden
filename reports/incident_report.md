# LogWarden — Security Log Monitoring & Incident Analysis Report

- **Log Source:** `data\sample_auth.log`
- **Analysis Window:** `2026-12-18 02:11:03` to `2026-12-18 14:40:10`
- **Generated At:** `2026-12-17 20:26:27 UTC`

## 1. Executive Summary

| Metric | Value |
| --- | --- |
| Total Parsed Log Events | 66 |
| Failed Authentication Events | 37 |
| Successful Logins | 5 |
| Unique Source IPs | 10 |
| Unique Usernames Observed | 15 |
| Total Incidents Detected | 6 |
| Severity Breakdown | CRITICAL: 1 \| HIGH: 4 \| MEDIUM: 1 \| LOW: 0 |

## 2. Incident Overview

| Incident ID | Severity | Risk Score | Category | Source IP(s) | Targeted User(s) | Events | MITRE ATT&CK |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `INC-2026-001` | **CRITICAL** | 98/100 | Account Compromise | 91.240.118.172 | deploy, sysbackup | 12 | T1110 / T1078 (Brute Force -> Valid Accounts) |
| `INC-2026-002` | **HIGH** | 85/100 | Password Spraying | 45.155.205.93 | backup, git, nagios, oracle... | 14 | T1110.003 (Password Spraying) |
| `INC-2026-003` | **HIGH** | 84/100 | Anomalous Access | 103.149.86.210 | root | 1 | T1078 (Valid Accounts - Anomalous Login) |
| `INC-2026-004` | **HIGH** | 82/100 | Distributed Brute Force | 198.51.100.11, 198.51.100.24, 198.51.100.39 | admin | 6 | T1110.004 / T1110 (Distributed Credential Attack) |
| `INC-2026-005` | **HIGH** | 80/100 | Brute-Force Attack | 185.220.101.47 | admin, root | 13 | T1110.001 (Password Guessing) |
| `INC-2026-006` | **MEDIUM** | 55/100 | Repeated Failed Logins | 203.0.113.77 | devops | 4 | T1110 (Brute Force - Low Rate) |

## 3. Pandas Log Aggregation Summary

### 3.1 Top Source IPs

| Source IP | Total Events | Failed | Success | Unique Users | Failure Rate | First Seen | Last Seen |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `185.220.101.47` | 14 | 11 | 0 | 2 | 100.0% | 2026-12-18 02:11:03 | 2026-12-18 02:12:41 |
| `45.155.205.93` | 14 | 8 | 0 | 8 | 100.0% | 2026-12-18 04:05:10 | 2026-12-18 04:08:24 |
| `91.240.118.172` | 9 | 8 | 1 | 1 | 88.9% | 2026-12-18 05:22:01 | 2026-12-18 05:23:31 |
| `203.0.113.77` | 4 | 4 | 0 | 1 | 100.0% | 2026-12-18 11:15:10 | 2026-12-18 11:55:03 |
| `198.51.100.11` | 3 | 2 | 0 | 1 | 100.0% | 2026-12-18 06:40:05 | 2026-12-18 06:40:51 |
| `198.51.100.24` | 3 | 2 | 0 | 1 | 100.0% | 2026-12-18 06:41:28 | 2026-12-18 06:42:14 |
| `198.51.100.39` | 3 | 2 | 0 | 1 | 100.0% | 2026-12-18 06:43:02 | 2026-12-18 06:44:50 |
| `10.10.20.14` | 2 | 0 | 2 | 1 | 0.0% | 2026-12-18 09:12:08 | 2026-12-18 14:05:22 |
| `10.10.20.22` | 1 | 0 | 1 | 1 | 0.0% | 2026-12-18 10:30:14 | 2026-12-18 10:30:14 |
| `103.149.86.210` | 1 | 0 | 1 | 1 | 0.0% | 2026-12-18 03:14:09 | 2026-12-18 03:14:09 |

### 3.2 Targeted User Accounts

| Username | Total Events | Failed | Success | Unique Source IPs |
| --- | --- | --- | --- | --- |
| `admin` | 13 | 9 | 0 | 4 |
| `root` | 13 | 8 | 1 | 2 |
| `deploy` | 11 | 8 | 1 | 1 |
| `devops` | 4 | 4 | 0 | 1 |
| `backup` | 2 | 1 | 0 | 1 |
| `nagios` | 2 | 1 | 0 | 1 |
| `oracle` | 2 | 1 | 0 | 1 |
| `postgres` | 2 | 1 | 0 | 1 |
| `test` | 2 | 1 | 0 | 1 |
| `ubuntu` | 2 | 1 | 0 | 1 |
| `git` | 1 | 1 | 0 | 1 |
| `www-data` | 1 | 1 | 0 | 1 |
| `arjun` | 6 | 0 | 2 | 1 |
| `ci-runner` | 3 | 0 | 1 | 1 |
| `sysbackup` | 2 | 0 | 0 | 0 |

### 3.3 Active Time Windows (Grouped Timestamps)

| Time Bucket | Total Events | Failed Logins | Success Logins | Unique IPs |
| --- | --- | --- | --- | --- |
| 2026-12-18 02:10 | 14 | 11 | 0 | 1 |
| 2026-12-18 03:10 | 2 | 0 | 1 | 1 |
| 2026-12-18 04:05 | 14 | 8 | 0 | 1 |
| 2026-12-18 05:20 | 13 | 8 | 1 | 1 |
| 2026-12-18 06:40 | 9 | 6 | 0 | 3 |
| 2026-12-18 09:10 | 2 | 0 | 1 | 1 |
| 2026-12-18 10:30 | 3 | 0 | 1 | 1 |
| 2026-12-18 11:15 | 1 | 1 | 0 | 1 |
| 2026-12-18 11:25 | 1 | 1 | 0 | 1 |
| 2026-12-18 11:40 | 1 | 1 | 0 | 1 |
| 2026-12-18 11:55 | 1 | 1 | 0 | 1 |
| 2026-12-18 14:05 | 2 | 0 | 1 | 1 |

## 4. Detailed Incident Findings & Evidence

### INC-2026-001: Brute-Force Followed by Successful Login from 91.240.118.172

- **Severity:** `CRITICAL` (Risk Score: **98/100**)
- **Detection Rule:** `RULE-001` — Account Compromise
- **MITRE ATT&CK:** T1110 / T1078 (Brute Force -> Valid Accounts)
- **Source IP(s):** `91.240.118.172`
- **Targeted Account(s):** `deploy`, `sysbackup`
- **Timeframe:** `2026-12-18 05:22:01` to `2026-12-18 05:24:15` (134s)
- **Event Counts:** 12 total | 8 failed | 1 successful

**Investigation Notes:**
Source IP 91.240.118.172 generated 8 failed login attempt(s) before successfully authenticating as deploy via password at 2026-12-18 05:23:31. Post-authentication privilege escalation or account creation activity was observed (2 persistence event(s) within 30 minutes). This pattern strongly indicates an active credential compromise rather than benign mistyped credentials.

**Supporting Log Evidence:**
```text
[Line  32] Dec 18 05:22:01 prod-web-01 sshd[5102]: Failed password for deploy from 91.240.118.172 port 55101 ssh2
[Line  33] Dec 18 05:22:11 prod-web-01 sshd[5102]: Failed password for deploy from 91.240.118.172 port 55101 ssh2
[Line  34] Dec 18 05:22:22 prod-web-01 sshd[5102]: Failed password for deploy from 91.240.118.172 port 55101 ssh2
[Line  35] Dec 18 05:22:35 prod-web-01 sshd[5110]: Failed password for deploy from 91.240.118.172 port 55312 ssh2
[Line  36] Dec 18 05:22:47 prod-web-01 sshd[5110]: Failed password for deploy from 91.240.118.172 port 55312 ssh2
[Line  39] Dec 18 05:23:18 prod-web-01 sshd[5118]: Failed password for deploy from 91.240.118.172 port 55490 ssh2
[Line  40] Dec 18 05:23:31 prod-web-01 sshd[5125]: Accepted password for deploy from 91.240.118.172 port 55604 ssh2
[Line  42] Dec 18 05:24:15 prod-web-01 sudo[5140]:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/sbin/useradd -m -G sudo sysbackup
[Line  43] Dec 18 05:24:15 prod-web-01 useradd[5142]: new user: name=sysbackup, UID=1009, GID=1009, home=/home/sysbackup, shell=/bin/bash
[Line  44] Dec 18 05:24:15 prod-web-01 useradd[5142]: add 'sysbackup' to group 'sudo'
```

**Recommended Response Actions:**
1. Immediately terminate active SSH sessions for deploy and block 91.240.118.172 at the perimeter firewall/UFW.
2. Force password rotation and revoke/audit authorized SSH keys for compromised account(s): deploy.
3. Audit /etc/passwd, /etc/shadow, /etc/sudoers, and recent cron/systemd persistence artifacts for unauthorized backdoor accounts.
4. Inspect bash history and host telemetry (auditd/journalctl) for commands executed after the successful login.

### INC-2026-002: SSH Password Spraying / User Enumeration from 45.155.205.93

- **Severity:** `HIGH` (Risk Score: **85/100**)
- **Detection Rule:** `RULE-003` — Password Spraying
- **MITRE ATT&CK:** T1110.003 (Password Spraying)
- **Source IP(s):** `45.155.205.93`
- **Targeted Account(s):** `backup`, `git`, `nagios`, `oracle`, `postgres`, `test`, `ubuntu`, `www-data`
- **Timeframe:** `2026-12-18 04:05:12` to `2026-12-18 04:08:24` (192s)
- **Event Counts:** 14 total | 8 failed | 0 successful

**Investigation Notes:**
Source IP 45.155.205.93 attempted authentication against 8 distinct usernames (backup, git, nagios, oracle, postgres, test...) across 8 failed attempts (peak 8 within 5m). Breadth across multiple accounts indicates automated username enumeration or password spraying.

**Supporting Log Evidence:**
```text
[Line  19] Dec 18 04:05:12 prod-web-01 sshd[4810]: Failed password for invalid user postgres from 45.155.205.93 port 39102 ssh2
[Line  21] Dec 18 04:05:40 prod-web-01 sshd[4815]: Failed password for invalid user oracle from 45.155.205.93 port 39441 ssh2
[Line  22] Dec 18 04:06:04 prod-web-01 sshd[4821]: Failed password for git from 45.155.205.93 port 39780 ssh2
[Line  23] Dec 18 04:06:31 prod-web-01 sshd[4829]: Failed password for www-data from 45.155.205.93 port 40112 ssh2
[Line  25] Dec 18 04:07:05 prod-web-01 sshd[4836]: Failed password for invalid user ubuntu from 45.155.205.93 port 40499 ssh2
[Line  27] Dec 18 04:07:36 prod-web-01 sshd[4844]: Failed password for invalid user backup from 45.155.205.93 port 40821 ssh2
[Line  29] Dec 18 04:08:01 prod-web-01 sshd[4850]: Failed password for invalid user test from 45.155.205.93 port 41105 ssh2
[Line  31] Dec 18 04:08:24 prod-web-01 sshd[4858]: Failed password for invalid user nagios from 45.155.205.93 port 41490 ssh2
```

**Recommended Response Actions:**
1. Block 45.155.205.93 via firewall/fail2ban and check threat intelligence reputation feeds.
2. Verify none of the targeted service/system accounts use default or weak passwords.
3. Disable SSH password authentication (PasswordAuthentication no) in favor of SSH keys + MFA.

### INC-2026-003: Anomalous Login for 'root' from 103.149.86.210

- **Severity:** `HIGH` (Risk Score: **84/100**)
- **Detection Rule:** `RULE-006` — Anomalous Access
- **MITRE ATT&CK:** T1078 (Valid Accounts - Anomalous Login)
- **Source IP(s):** `103.149.86.210`
- **Targeted Account(s):** `root`
- **Timeframe:** `2026-12-18 03:14:09` to `2026-12-18 03:14:09` (0s)
- **Event Counts:** 1 total | 0 failed | 1 successful

**Investigation Notes:**
Successful password login for user 'root' from 103.149.86.210 at 2026-12-18 03:14:09 triggered anomaly indicators: direct privileged 'root' SSH login; off-hours access at 03:14:09 (outside 08:00-19:00); password-based login from external IP.

**Supporting Log Evidence:**
```text
[Line  15] Dec 18 03:14:09 prod-web-01 sshd[4502]: Accepted password for root from 103.149.86.210 port 44120 ssh2
```

**Recommended Response Actions:**
1. Verify with user 'root' (or on-call engineer) whether login from 103.149.86.210 at 2026-12-18 03:14:09 was authorized.
2. Set 'PermitRootLogin no' in /etc/ssh/sshd_config and require sudo from named user accounts.
3. Review session commands and subsequent sudo/file changes on the host.

### INC-2026-004: Distributed Brute-Force Targeting Account 'admin'

- **Severity:** `HIGH` (Risk Score: **82/100**)
- **Detection Rule:** `RULE-004` — Distributed Brute Force
- **MITRE ATT&CK:** T1110.004 / T1110 (Distributed Credential Attack)
- **Source IP(s):** `198.51.100.11`, `198.51.100.24`, `198.51.100.39`
- **Targeted Account(s):** `admin`
- **Timeframe:** `2026-12-18 06:40:07` to `2026-12-18 06:44:50` (283s)
- **Event Counts:** 6 total | 6 failed | 0 successful

**Investigation Notes:**
3 distinct source IPs (198.51.100.11, 198.51.100.24, 198.51.100.39) targeted account 'admin' with 6 failed logins within a 15-minute window, bypassing simple per-IP thresholds.

**Supporting Log Evidence:**
```text
[Line  46] Dec 18 06:40:07 prod-web-01 sshd[5301]: Failed password for invalid user admin from 198.51.100.11 port 33201 ssh2
[Line  47] Dec 18 06:40:51 prod-web-01 sshd[5309]: Failed password for invalid user admin from 198.51.100.11 port 33245 ssh2
[Line  49] Dec 18 06:41:30 prod-web-01 sshd[5318]: Failed password for invalid user admin from 198.51.100.24 port 41902 ssh2
[Line  50] Dec 18 06:42:14 prod-web-01 sshd[5325]: Failed password for invalid user admin from 198.51.100.24 port 41977 ssh2
[Line  52] Dec 18 06:43:04 prod-web-01 sshd[5334]: Failed password for invalid user admin from 198.51.100.39 port 48810 ssh2
[Line  53] Dec 18 06:44:50 prod-web-01 sshd[5341]: Failed password for invalid user admin from 198.51.100.39 port 48994 ssh2
```

**Recommended Response Actions:**
1. Lock or strictly key-restrict account 'admin' if it is not required for external SSH.
2. Block participating attack IPs and check subnet prefixes for coordinated botnet activity.
3. Enable adaptive/distributed rate limiting or jump-host access controls.

### INC-2026-005: High-Velocity SSH Brute-Force Attack from 185.220.101.47

- **Severity:** `HIGH` (Risk Score: **80/100**)
- **Detection Rule:** `RULE-002` — Brute-Force Attack
- **MITRE ATT&CK:** T1110.001 (Password Guessing)
- **Source IP(s):** `185.220.101.47`
- **Targeted Account(s):** `admin`, `root`
- **Timeframe:** `2026-12-18 02:11:03` to `2026-12-18 02:12:28` (85s)
- **Event Counts:** 13 total | 11 failed | 0 successful

**Investigation Notes:**
Source IP 185.220.101.47 executed 11 failed login attempts with a peak burst of 11 failures between 2026-12-18 02:11:03 and 2026-12-18 02:12:28 (within 5 minutes), targeting account(s): admin, root.

**Supporting Log Evidence:**
```text
[Line   1] Dec 18 02:11:03 prod-web-01 sshd[4101]: Failed password for root from 185.220.101.47 port 51204 ssh2
[Line   2] Dec 18 02:11:09 prod-web-01 sshd[4101]: Failed password for root from 185.220.101.47 port 51204 ssh2
[Line   3] Dec 18 02:11:15 prod-web-01 sshd[4101]: Failed password for root from 185.220.101.47 port 51204 ssh2
[Line   5] Dec 18 02:11:30 prod-web-01 sshd[4112]: Failed password for root from 185.220.101.47 port 51488 ssh2
[Line   6] Dec 18 02:11:37 prod-web-01 sshd[4112]: Failed password for root from 185.220.101.47 port 51488 ssh2
[Line   9] Dec 18 02:11:57 prod-web-01 sshd[4120]: Failed password for invalid user admin from 185.220.101.47 port 51710 ssh2
[Line  10] Dec 18 02:12:04 prod-web-01 sshd[4120]: Failed password for invalid user admin from 185.220.101.47 port 51710 ssh2
[Line  11] Dec 18 02:12:12 prod-web-01 sshd[4120]: Failed password for invalid user admin from 185.220.101.47 port 51710 ssh2
[Line  12] Dec 18 02:12:19 prod-web-01 sshd[4129]: Failed password for root from 185.220.101.47 port 51902 ssh2
[Line  13] Dec 18 02:12:28 prod-web-01 sshd[4129]: Failed password for root from 185.220.101.47 port 51902 ssh2
```

**Recommended Response Actions:**
1. Drop inbound SSH traffic from 185.220.101.47 immediately (e.g., ufw deny from 185.220.101.47).
2. Confirm fail2ban sshd jail is active with aggressive ban windows for repeat offenders.
3. Restrict SSH port 22 access to VPN/bastion allowlists and enforce PermitRootLogin no.

### INC-2026-006: Repeated Authentication Failures from 203.0.113.77

- **Severity:** `MEDIUM` (Risk Score: **55/100**)
- **Detection Rule:** `RULE-005` — Repeated Failed Logins
- **MITRE ATT&CK:** T1110 (Brute Force - Low Rate)
- **Source IP(s):** `203.0.113.77`
- **Targeted Account(s):** `devops`
- **Timeframe:** `2026-12-18 11:15:10` to `2026-12-18 11:55:03` (2393s)
- **Event Counts:** 4 total | 4 failed | 0 successful

**Investigation Notes:**
Source IP 203.0.113.77 recorded 4 failed authentication attempts over 2393s against devops. Although below the high-velocity burst threshold (5 in 5m), repeated failures warrant monitoring for slow brute-force.

**Supporting Log Evidence:**
```text
[Line  60] Dec 18 11:15:10 prod-web-01 sshd[6401]: Failed password for devops from 203.0.113.77 port 60110 ssh2
[Line  61] Dec 18 11:28:42 prod-web-01 sshd[6429]: Failed password for devops from 203.0.113.77 port 60342 ssh2
[Line  62] Dec 18 11:41:19 prod-web-01 sshd[6455]: Failed password for devops from 203.0.113.77 port 60590 ssh2
[Line  63] Dec 18 11:55:03 prod-web-01 sshd[6488]: Failed password for devops from 203.0.113.77 port 60811 ssh2
```

**Recommended Response Actions:**
1. Monitor 203.0.113.77 across correlated firewall/IDS logs and verify whether it is an expected host.
2. Apply rate limiting or temporary fail2ban jail if failures continue.
