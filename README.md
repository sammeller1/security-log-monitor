# security-log-monitor

Python-based security monitoring tool that parses Linux auth logs, detects suspicious authentication events, and generates structured incident reports.

Built to demonstrate the kind of security automation relevant to endpoint protection and incident response roles.

---

## What it detects

| Event | Severity | Description |
|---|---|---|
| Brute force SSH | HIGH | N+ failed attempts from same IP |
| Post-brute success | CRITICAL | Successful login after prior failures — possible breach |
| Unauthorized sudo | MEDIUM | User attempts command they're not allowed to run |
| New user created | MEDIUM | Account creation events |
| User account deleted | MEDIUM | Account deletion events |
| Invalid user attempts | HIGH | Login attempts for non-existent users |

---

## Quick start

```bash
# Run against real auth log
python3 monitor.py --log /var/log/auth.log

# Run with demo data (no log file needed)
python3 monitor.py --demo

# Save full JSON report
python3 monitor.py --log /var/log/auth.log --report report.json

# Custom brute force threshold
python3 monitor.py --log /var/log/auth.log --threshold 3
```

---

## Sample output

```
============================================================
  SECURITY LOG MONITOR — REPORT
============================================================
  Generated : 2025-05-12T02:20:00+00:00
  Alerts    : 4 total  (CRITICAL: 1  HIGH: 2  MEDIUM: 1)
  Failed SSH: 6  |  Successful: 2  |  Attacking IPs: 2
============================================================

  ALERTS

  🔴 [CRITICAL] Successful login from 192.168.1.100 after 6 failed attempts — possible breach
  🟠 [HIGH] Brute force from 192.168.1.100 — 6 failed attempts
  🟡 [MEDIUM] Unauthorized sudo attempt by user: badactor
  🟡 [MEDIUM] New user account created: backdoor

  TOP ATTACKING IPs

  192.168.1.100      6 attempts  users: root, admin, ubuntu
============================================================
```

---

## JSON report structure

```json
{
  "summary": {
    "total_alerts": 4,
    "critical": 1,
    "high": 2,
    "medium": 1,
    "failed_ssh_attempts": 6,
    "unique_attacking_ips": 2
  },
  "top_attacking_ips": [...],
  "alerts": [...],
  "sudo_commands": [...],
  "user_changes": [...]
}
```

---

## Automate with cron

```bash
# Run hourly, save report
0 * * * * python3 /opt/security-log-monitor/monitor.py \
  --log /var/log/auth.log \
  --report /var/log/security-reports/$(date +\%Y\%m\%d_\%H).json
```

---

## Skills demonstrated

`Python` `Security monitoring` `Log parsing` `Incident detection` `Regex` `Brute force detection` `JSON reporting` `Linux security` `Automation`
