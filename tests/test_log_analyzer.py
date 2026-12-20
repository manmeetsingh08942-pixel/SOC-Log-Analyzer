
from src.analyzers.log_analyzer import analyze_logs, extract_ip


def test_extract_ip():
    log = "Failed password for admin from 192.168.1.10"
    assert extract_ip(log) == "192.168.1.10"


def test_failed_login_detection():
    logs = [
        "Failed password for admin from 192.168.1.10",
        "Failed password for root from 192.168.1.10",
        "Accepted password for user from 192.168.1.20"
    ]

    result = analyze_logs(logs)

    assert result["total_logs"] == 3
    assert result["failed_logins"] == 2
    assert result["unique_source_ips"] == 1


def test_suspicious_ip_detection():
    logs = [
        "Failed password for admin from 192.168.1.10",
        "Failed password for root from 192.168.1.10",
        "Failed password for test from 192.168.1.10",
        "Failed password for user from 192.168.1.10",
        "Failed password for guest from 192.168.1.10"
    ]

    result = analyze_logs(logs, threshold=5)

    assert len(result["suspicious_ips"]) == 1
    assert result["suspicious_ips"][0]["severity"] == "High"


def test_invalid_ip():
    assert extract_ip("Failed login from 999.999.999.999") is None
