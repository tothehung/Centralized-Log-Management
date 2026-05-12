#!/usr/bin/env python3
"""
inject_now.py — Inject attack events with CURRENT timestamps
so Kibana Detection Rules fire immediately.
"""
import sys
from datetime import datetime, timedelta

try:
    from elasticsearch import Elasticsearch
except ImportError:
    print("[!] pip install 'elasticsearch>=8,<9'")
    sys.exit(1)

PASSWORD = sys.argv[1] if len(sys.argv) > 1 else "changeme_elastic_password"

es = Elasticsearch(
    "https://localhost:9200",
    basic_auth=("elastic", PASSWORD),
    verify_certs=False,
    ssl_show_warn=False,
)

today = datetime.now().strftime("%Y.%m.%d")
now = datetime.utcnow()

print(f"[*] Injecting attack events into logs-{today} ...")

# ── 1. SSH Brute-force: 10 failed logins from same IP in 30 seconds ──────────
print("[*] SSH Brute-force (10 events from 192.168.1.100) ...")
for i in range(10):
    ts = (now - timedelta(seconds=30 - i * 3)).isoformat() + "Z"
    es.index(index=f"logs-{today}", document={
        "@timestamp": ts,
        "message": f"Failed password for root from 192.168.1.100 port {40000+i} ssh2",
        "tags": ["ssh_failed_login", "security_alert", "authentication_failure"],
        "source": {"ip": "192.168.1.100"},
        "source_ip": "192.168.1.100",
        "user": {"name": "root"},
        "log_type": "ssh_auth",
        "host": {"name": "my-server"},
        "alert_level": "warning",
    })
    # Also push to security-alerts index
    es.index(index=f"security-alerts-{today}", document={
        "@timestamp": ts,
        "message": f"Failed password for root from 192.168.1.100 port {40000+i} ssh2",
        "tags": ["ssh_failed_login", "security_alert", "authentication_failure"],
        "source": {"ip": "192.168.1.100"},
        "source_ip": "192.168.1.100",
        "user": {"name": "root"},
        "log_type": "ssh_auth",
        "host": {"name": "my-server"},
        "alert_level": "warning",
    })
print("    [+] 10 SSH brute-force events injected")

# ── 2. SQL Injection: 5 events ───────────────────────────────────────────────
print("[*] SQL Injection (5 events from 192.168.1.101) ...")
sqli_paths = [
    "/products.php?id=1' UNION SELECT null,username,password FROM users--",
    "/api/login?user=' OR '1'='1&pass=test",
    "/api/users?id='; DROP TABLE users;--",
    "/search?q=1' AND SLEEP(5)--",
    "/products.php?id=1' OR 1=1--",
]
for i, path in enumerate(sqli_paths):
    ts = (now - timedelta(seconds=60 - i * 10)).isoformat() + "Z"
    doc = {
        "@timestamp": ts,
        "message": f"GET {path} HTTP/1.1",
        "tags": ["sql_injection", "web_attack", "security_alert"],
        "source": {"ip": "192.168.1.101"},
        "source_ip": "192.168.1.101",
        "log_type": "nginx_access",
        "request_uri": path,
        "alert_level": "critical",
        "host": {"name": "my-server"},
    }
    es.index(index=f"logs-{today}", document=doc)
    es.index(index=f"security-alerts-{today}", document=doc)
print("    [+] 5 SQLi events injected")

# ── 3. XSS: 3 events ─────────────────────────────────────────────────────────
print("[*] XSS (3 events from 192.168.1.102) ...")
xss_paths = [
    "/search?q=<script>alert(document.cookie)</script>",
    "/search?q=<img src=x onerror=alert(1)>",
    "/api/comment?text=<svg onload=alert(1)>",
]
for i, path in enumerate(xss_paths):
    ts = (now - timedelta(seconds=45 - i * 10)).isoformat() + "Z"
    doc = {
        "@timestamp": ts,
        "message": f"GET {path} HTTP/1.1",
        "tags": ["xss", "web_attack", "security_alert"],
        "source": {"ip": "192.168.1.102"},
        "source_ip": "192.168.1.102",
        "log_type": "nginx_access",
        "request_uri": path,
        "alert_level": "critical",
        "host": {"name": "my-server"},
    }
    es.index(index=f"logs-{today}", document=doc)
    es.index(index=f"security-alerts-{today}", document=doc)
print("    [+] 3 XSS events injected")

# ── 4. Privilege Escalation: 3 events ────────────────────────────────────────
print("[*] Privilege Escalation (3 sudo/su events) ...")
priv_msgs = [
    "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
    "Successful su for root by bob",
    "carol : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/passwd",
]
for i, msg in enumerate(priv_msgs):
    ts = (now - timedelta(seconds=30 - i * 10)).isoformat() + "Z"
    doc = {
        "@timestamp": ts,
        "message": msg,
        "tags": ["privilege_escalation"],
        "user": {"name": ["alice", "bob", "carol"][i]},
        "host": {"name": "my-server"},
        "log_type": "ssh_auth",
    }
    es.index(index=f"logs-{today}", document=doc)
    es.index(index=f"security-alerts-{today}", document=doc)
print("    [+] 3 privilege escalation events injected")

# ── 5. Port Scan / UFW BLOCK: 25 events from same IP ─────────────────────────
print("[*] Port Scan / UFW BLOCK (25 events from 185.220.101.34) ...")
for i in range(25):
    ts = (now - timedelta(seconds=8 - i * 0.3)).isoformat() + "Z"
    doc = {
        "@timestamp": ts,
        "message": f"[UFW BLOCK] IN=eth0 OUT=eth1 SRC=185.220.101.34 DST=192.168.1.10 PROTO=TCP SPT={40000+i} DPT={22+i}",
        "tags": ["blocked_connection", "potential_port_scan", "security_alert", "firewall"],
        "source": {"ip": "185.220.101.34"},
        "source_ip": "185.220.101.34",
        "log_type": "firewall",
        "firewall_action": "BLOCK",
        "host": {"name": "my-server"},
        "alert_level": "warning",
    }
    es.index(index=f"logs-{today}", document=doc)
    es.index(index=f"security-alerts-{today}", document=doc)
print("    [+] 25 port scan events injected")

print(f"\n[+] Done! Total: 46 attack events injected with current timestamps.")
print("[*] Wait 1-2 minutes, then check:")
print(f"    Security Alerts: https://localhost:5601/app/security/alerts")
print(f"    Dashboard:       https://localhost:5601/app/dashboards")
print(f"    Discover:        https://localhost:5601/app/discover")
