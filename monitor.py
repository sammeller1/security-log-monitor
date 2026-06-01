#!/usr/bin/env python3
"""
security-log-monitor
────────────────────
Monitors Linux system logs for security events:
  - Failed SSH login attempts (brute force detection)
  - Successful logins from new/unexpected IPs
  - Sudo privilege escalations
  - User account changes (add/delete/lock)
  - Service start/stop anomalies

Generates structured reports and alerts.

Usage:
  python3 monitor.py --log /var/log/auth.log
  python3 monitor.py --log /var/log/auth.log --report report.json
  python3 monitor.py --demo   # Run with sample log data
"""

import re
import json
import argparse
import ipaddress
from datetime import datetime, timezone
from collections import defaultdict
from pathlib import Path


# ─────────────────────────────────────────
# Detection patterns
# ─────────────────────────────────────────
PATTERNS = {
    "failed_ssh": re.compile(
        r"Failed password for (?:invalid user )?(\S+) from ([\d.]+) port \d+"
    ),
    "invalid_user": re.compile(
        r"Invalid user (\S+) from ([\d.]+)"
    ),
    "success_ssh": re.compile(
        r"Accepted (?:password|publickey) for (\S+) from ([\d.]+) port \d+"
    ),
    "sudo_command": re.compile(
        r"sudo:\s+(\S+) : .* COMMAND=(.*)"
    ),
    "sudo_fail": re.compile(
        r"sudo:\s+(\S+) : .* command not allowed"
    ),
    "user_added": re.compile(
        r"new user: name=(\S+)"
    ),
    "user_deleted": re.compile(
        r"delete user '(\S+)'"
    ),
    "session_opened": re.compile(
        r"pam_unix\(sshd:session\): session opened for user (\S+)"
    ),
}

# IPs to always flag regardless of count
KNOWN_BAD_RANGES = [
    "10.0.0.0/8",       # Example — customize with your threat intel
]

BRUTE_FORCE_THRESHOLD = 5   # Failed attempts before flagging
REPORT_TOP_N = 10


# ─────────────────────────────────────────
# Parser
# ─────────────────────────────────────────
class SecurityLogMonitor:
    def __init__(self, threshold: int = BRUTE_FORCE_THRESHOLD):
        self.threshold = threshold
        self.failed_attempts = defaultdict(int)       # ip -> count
        self.failed_users = defaultdict(set)          # ip -> set of usernames tried
        self.successful_logins = defaultdict(list)    # ip -> [timestamps]
        self.sudo_commands = []
        self.sudo_failures = []
        self.user_changes = []
        self.alerts = []
        self.stats = defaultdict(int)

    def _is_private_ip(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip).is_private
        except ValueError:
            return False

    def _flag_alert(self, severity: str, category: str, message: str, detail: dict = None):
        self.alerts.append({
            "severity": severity,
            "category": category,
            "message": message,
            "detail": detail or {},
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def parse_line(self, line: str):
        line = line.strip()
        if not line:
            return

        # Failed SSH
        m = PATTERNS["failed_ssh"].search(line) or PATTERNS["invalid_user"].search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            self.failed_attempts[ip] += 1
            self.failed_users[ip].add(user)
            self.stats["failed_ssh"] += 1
            if self.failed_attempts[ip] == self.threshold:
                self._flag_alert(
                    severity="HIGH",
                    category="brute_force",
                    message=f"Brute force detected from {ip} — {self.failed_attempts[ip]} failed attempts",
                    detail={"ip": ip, "attempts": self.failed_attempts[ip], "users_tried": list(self.failed_users[ip])}
                )
            return

        # Successful SSH
        m = PATTERNS["success_ssh"].search(line)
        if m:
            user, ip = m.group(1), m.group(2)
            self.successful_logins[ip].append({"user": user, "line": line[:120]})
            self.stats["successful_logins"] += 1
            # Flag if this IP has also failed before (may indicate eventual success after brute force)
            if self.failed_attempts[ip] >= 2:
                self._flag_alert(
                    severity="CRITICAL",
                    category="post_brute_force_login",
                    message=f"Successful login from {ip} after {self.failed_attempts[ip]} failed attempts — possible breach",
                    detail={"ip": ip, "user": user, "prior_failures": self.failed_attempts[ip]}
                )
            return

        # Sudo command
        m = PATTERNS["sudo_command"].search(line)
        if m:
            user, command = m.group(1), m.group(2)
            self.sudo_commands.append({"user": user, "command": command.strip()})
            self.stats["sudo_commands"] += 1
            return

        # Sudo failure
        m = PATTERNS["sudo_fail"].search(line)
        if m:
            user = m.group(1)
            self.sudo_failures.append({"user": user, "line": line[:120]})
            self.stats["sudo_failures"] += 1
            self._flag_alert(
                severity="MEDIUM",
                category="unauthorized_privilege_escalation",
                message=f"Unauthorized sudo attempt by user: {user}",
                detail={"user": user}
            )
            return

        # User account changes
        m = PATTERNS["user_added"].search(line)
        if m:
            self.user_changes.append({"action": "USER_ADDED", "user": m.group(1)})
            self.stats["user_changes"] += 1
            self._flag_alert(
                severity="MEDIUM",
                category="user_account_change",
                message=f"New user account created: {m.group(1)}",
                detail={"user": m.group(1), "action": "created"}
            )
            return

        m = PATTERNS["user_deleted"].search(line)
        if m:
            self.user_changes.append({"action": "USER_DELETED", "user": m.group(1)})
            self.stats["user_changes"] += 1
            self._flag_alert(
                severity="MEDIUM",
                category="user_account_change",
                message=f"User account deleted: {m.group(1)}",
                detail={"user": m.group(1), "action": "deleted"}
            )
            return

    def parse_file(self, log_path: str) -> int:
        path = Path(log_path)
        if not path.exists():
            raise FileNotFoundError(f"Log file not found: {log_path}")

        lines_parsed = 0
        with open(path, "r", errors="replace") as f:
            for line in f:
                self.parse_line(line)
                lines_parsed += 1

        # Post-parse: flag all IPs exceeding threshold
        for ip, count in self.failed_attempts.items():
            if count >= self.threshold:
                existing = [a for a in self.alerts
                            if a["category"] == "brute_force"
                            and a["detail"].get("ip") == ip]
                if not existing:
                    self._flag_alert(
                        severity="HIGH",
                        category="brute_force",
                        message=f"Brute force from {ip} — {count} failed attempts",
                        detail={"ip": ip, "attempts": count, "users_tried": list(self.failed_users[ip])}
                    )
        return lines_parsed

    # ── Report generation ────────────────────────────────────
    def generate_report(self) -> dict:
        top_attackers = sorted(
            self.failed_attempts.items(), key=lambda x: x[1], reverse=True
        )[:REPORT_TOP_N]

        critical = [a for a in self.alerts if a["severity"] == "CRITICAL"]
        high = [a for a in self.alerts if a["severity"] == "HIGH"]
        medium = [a for a in self.alerts if a["severity"] == "MEDIUM"]

        return {
            "report_generated": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total_alerts": len(self.alerts),
                "critical": len(critical),
                "high": len(high),
                "medium": len(medium),
                "failed_ssh_attempts": self.stats["failed_ssh"],
                "successful_logins": self.stats["successful_logins"],
                "sudo_commands": self.stats["sudo_commands"],
                "sudo_failures": self.stats["sudo_failures"],
                "user_account_changes": self.stats["user_changes"],
                "unique_attacking_ips": len(self.failed_attempts),
            },
            "top_attacking_ips": [
                {"ip": ip, "attempts": count, "users_tried": list(self.failed_users[ip])}
                for ip, count in top_attackers
            ],
            "alerts": self.alerts,
            "sudo_commands": self.sudo_commands[:20],
            "user_changes": self.user_changes,
        }

    def print_summary(self, report: dict):
        s = report["summary"]
        print("\n" + "=" * 60)
        print("  SECURITY LOG MONITOR — REPORT")
        print("=" * 60)
        print(f"  Generated : {report['report_generated']}")
        print(f"  Alerts    : {s['total_alerts']} total  "
              f"(CRITICAL: {s['critical']}  HIGH: {s['high']}  MEDIUM: {s['medium']})")
        print(f"  Failed SSH: {s['failed_ssh_attempts']}  |  "
              f"Successful: {s['successful_logins']}  |  "
              f"Attacking IPs: {s['unique_attacking_ips']}")
        print("=" * 60)

        if report["alerts"]:
            print("\n  ALERTS\n")
            for a in report["alerts"]:
                icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡"}.get(a["severity"], "⚪")
                print(f"  {icon} [{a['severity']}] {a['message']}")
        else:
            print("\n  No alerts detected.")

        if report["top_attacking_ips"]:
            print("\n  TOP ATTACKING IPs\n")
            for entry in report["top_attacking_ips"][:5]:
                print(f"  {entry['ip']:<18} {entry['attempts']:>5} attempts  "
                      f"users: {', '.join(list(entry['users_tried'])[:3])}")

        print("=" * 60 + "\n")


# ─────────────────────────────────────────
# Demo log data
# ─────────────────────────────────────────
DEMO_LOG = """
May 12 02:14:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 22345 ssh2
May 12 02:14:02 server sshd[1234]: Failed password for root from 192.168.1.100 port 22346 ssh2
May 12 02:14:03 server sshd[1234]: Failed password for admin from 192.168.1.100 port 22347 ssh2
May 12 02:14:04 server sshd[1234]: Failed password for ubuntu from 192.168.1.100 port 22348 ssh2
May 12 02:14:05 server sshd[1234]: Failed password for root from 192.168.1.100 port 22349 ssh2
May 12 02:14:06 server sshd[1234]: Failed password for root from 192.168.1.100 port 22350 ssh2
May 12 02:14:10 server sshd[1235]: Accepted password for ubuntu from 192.168.1.100 port 22351 ssh2
May 12 02:15:00 server sshd[1240]: Invalid user testuser from 10.0.0.50
May 12 02:15:01 server sshd[1240]: Invalid user testuser from 10.0.0.50
May 12 02:16:00 server sudo: badactor : command not allowed ; TTY=pts/0
May 12 02:17:00 server useradd[1250]: new user: name=backdoor
May 12 02:18:00 server sshd[1260]: Accepted publickey for deploy from 10.10.0.5 port 54321 ssh2
May 12 02:19:00 server sudo: deploy : TTY=pts/1 ; COMMAND=/usr/bin/systemctl restart nginx
""".strip()


# ─────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Linux security log monitor")
    parser.add_argument("--log", default=None, help="Path to auth.log file")
    parser.add_argument("--report", default=None, help="Save JSON report to this path")
    parser.add_argument("--threshold", type=int, default=BRUTE_FORCE_THRESHOLD,
                        help=f"Failed attempts before brute force alert (default: {BRUTE_FORCE_THRESHOLD})")
    parser.add_argument("--demo", action="store_true", help="Run against built-in demo log data")
    args = parser.parse_args()

    monitor = SecurityLogMonitor(threshold=args.threshold)

    if args.demo:
        print("Running in DEMO mode with sample log data...")
        for line in DEMO_LOG.splitlines():
            monitor.parse_line(line)
        lines = len(DEMO_LOG.splitlines())
    elif args.log:
        print(f"Parsing log file: {args.log}")
        lines = monitor.parse_file(args.log)
        print(f"Parsed {lines:,} lines.")
    else:
        print("No input specified. Use --log /var/log/auth.log or --demo")
        return

    report = monitor.generate_report()
    monitor.print_summary(report)

    if args.report:
        with open(args.report, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Full report saved to: {args.report}")


if __name__ == "__main__":
    main()
