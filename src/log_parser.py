import re
from datetime import datetime
from typing import Tuple
import pandas as pd


AUTH_REGEX = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<action>Failed password|Accepted password|Accepted publickey)\s+for\s+"
    r"(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

NGINX_REGEX = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]+?)\s+HTTP/[^"]+"\s+(?P<status>\d{3})\s+(?P<bytes>\d+)\s+'
    r'"[^"]*"\s+"(?P<user_agent>[^"]*)"'
)

SUSPICIOUS_WEB_PATTERNS = re.compile(
    r"(union\s+select|\.\./|%2e%2e|/etc/passwd|/etc/shadow|\.env|\.git|"
    r"wp-admin|wp-login|phpmyadmin|drop\s+table|or\s+'1'='1|"
    r"sqlmap|nikto|nmap|backup\.zip|config\.php\.bak|server-status)",
    re.IGNORECASE,
)


def parse_auth_log(raw_text: str) -> pd.DataFrame:
    rows = []
    current_year = datetime.now().year
    for line in raw_text.splitlines():
        match = AUTH_REGEX.search(line.strip())
        if not match:
            continue
        ts = datetime.strptime(f"{current_year} {match.group('timestamp')}", "%Y %b %d %H:%M:%S")
        action = match.group("action")
        user = match.group("user")
        rows.append(
            {
                "timestamp": ts,
                "hour": ts.hour,
                "host": match.group("host"),
                "ip": match.group("ip"),
                "user": user,
                "action": action,
                "is_failed": int(action == "Failed password"),
                "is_invalid_user": int(bool(match.group("invalid"))),
                "is_root": int(user == "root"),
                "is_off_hours": int(ts.hour < 6 or ts.hour >= 22),
                "raw": line.strip(),
            }
        )
    return pd.DataFrame(rows)


def parse_nginx_log(raw_text: str) -> pd.DataFrame:
    rows = []
    for line in raw_text.splitlines():
        match = NGINX_REGEX.search(line.strip())
        if not match:
            continue
        ts_clean = match.group("timestamp").split()[0]
        ts = datetime.strptime(ts_clean, "%d/%b/%Y:%H:%M:%S")
        path = match.group("path")
        ua = match.group("user_agent")
        status = int(match.group("status"))
        rows.append(
            {
                "timestamp": ts,
                "hour": ts.hour,
                "ip": match.group("ip"),
                "method": match.group("method"),
                "path": path,
                "status": status,
                "bytes": int(match.group("bytes")),
                "user_agent": ua,
                "is_error": int(status >= 400),
                "is_suspicious_payload": int(bool(SUSPICIOUS_WEB_PATTERNS.search(f"{path} {ua}"))),
                "is_off_hours": int(ts.hour < 6 or ts.hour >= 22),
                "raw": line.strip(),
            }
        )
    return pd.DataFrame(rows)


def detect_and_parse_logs(raw_text: str, forced_type: str = "Auto-Detect") -> Tuple[str, pd.DataFrame]:
    if forced_type == "Linux Auth (SSH)":
        return "linux_auth", parse_auth_log(raw_text)
    if forced_type == "Nginx Web Access":
        return "nginx_access", parse_nginx_log(raw_text)

    auth_df = parse_auth_log(raw_text)
    nginx_df = parse_nginx_log(raw_text)
    if len(auth_df) >= len(nginx_df) and len(auth_df) > 0:
        return "linux_auth", auth_df
    if len(nginx_df) > 0:
        return "nginx_access", nginx_df
    return "unknown", pd.DataFrame()
