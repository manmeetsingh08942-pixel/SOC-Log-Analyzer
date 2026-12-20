
import re
import ipaddress
from collections import Counter


FAILED_LOGIN_KEYWORDS = [
    "failed password",
    "authentication failure",
    "login failed",
    "failed login",
    "invalid user",
    "logon failure"
]


def extract_ip(log_line):
    """Extract a valid IP address from a log line."""

    candidates = re.findall(
        r"(?<![a-zA-Z0-9])(?:\d{1,3}\.){3}\d{1,3}(?![a-zA-Z0-9])",
        log_line
    )

    for candidate in candidates:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue

    return None


def analyze_logs(log_lines, threshold=5):
    """Detect repeated failed login attempts."""

    failed_attempts = []
    ip_counter = Counter()

    for line in log_lines:
        normalized = line.lower()

        if any(keyword in normalized for keyword in FAILED_LOGIN_KEYWORDS):
            ip_address = extract_ip(line)

            failed_attempts.append({
                "log": line.strip(),
                "source_ip": ip_address
            })

            if ip_address:
                ip_counter[ip_address] += 1

    suspicious_ips = []

    for ip, count in ip_counter.items():
        if count >= threshold:
            suspicious_ips.append({
                "ip": ip,
                "failed_attempts": count,
                "severity": "High"
            })

    return {
        "total_logs": len(log_lines),
        "failed_logins": len(failed_attempts),
        "unique_source_ips": len(ip_counter),
        "suspicious_ips": suspicious_ips,
        "failed_login_events": failed_attempts
    }
