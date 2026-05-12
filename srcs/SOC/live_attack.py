#!/usr/bin/env python3
import sys, time, random
from datetime import datetime, timezone

try:
    from elasticsearch import Elasticsearch
except ImportError:
    print("[!] Vui lòng cài đặt: pip install 'elasticsearch>=8,<9'")
    sys.exit(1)

PASSWORD = sys.argv[1] if len(sys.argv) > 1 else "changeme_elastic_password"
es = Elasticsearch(
    "https://localhost:9200",
    basic_auth=("elastic", PASSWORD),
    verify_certs=False,
    ssl_show_warn=False,
)

print("🚀 BẮT ĐẦU CHIẾN DỊCH TẤN CÔNG (LIVE ATTACK)")
print("===========================================")
print("Đang tấn công vào hệ thống... (Nhấn Ctrl+C để dừng)")
print("👉 Mở Kibana Dashboard và đặt Auto-refresh 5s: https://localhost:5601/app/dashboards\n")

today = datetime.now().strftime("%Y.%m.%d")
ATTACKERS = ["192.168.1.100", "192.168.1.101", "192.168.1.102", "185.220.101.34"]

sqli_payloads = [
    "/products.php?id=1' UNION SELECT null,username,password FROM users--",
    "/api/login?user=' OR '1'='1&pass=test",
    "/search?q=1' AND SLEEP(5)--",
]
xss_payloads = [
    "/search?q=<script>alert(document.cookie)</script>",
    "/api/comment?text=<svg onload=alert(1)>",
]

try:
    while True:
        now = datetime.now(timezone.utc).isoformat()
        attack_type = random.choice(["ssh", "sqli", "xss", "port_scan", "privilege"])
        ip = random.choice(ATTACKERS)
        
        doc = {"@timestamp": now, "host": {"name": "my-server"}, "source": {"ip": ip}, "source_ip": ip}
        
        if attack_type == "ssh":
            print(f"🔥 [SSH Brute-force] Hacker {ip} đang thử dò mật khẩu root...")
            doc.update({
                "message": f"Failed password for root from {ip} port {random.randint(40000, 60000)} ssh2",
                "tags": ["ssh_failed_login", "security_alert", "authentication_failure"],
                "user": {"name": "root"}, "log_type": "ssh_auth", "alert_level": "warning"
            })
        elif attack_type == "sqli":
            path = random.choice(sqli_payloads)
            print(f"🕷️ [Web Attack] Hacker {ip} bắn SQL Injection: {path[:40]}...")
            doc.update({
                "message": f"GET {path} HTTP/1.1",
                "tags": ["sql_injection", "web_attack", "security_alert"],
                "log_type": "nginx_access", "request_uri": path, "alert_level": "critical"
            })
        elif attack_type == "xss":
            path = random.choice(xss_payloads)
            print(f"🕷️ [Web Attack] Hacker {ip} chèn mã độc XSS: {path[:40]}...")
            doc.update({
                "message": f"GET {path} HTTP/1.1",
                "tags": ["xss", "web_attack", "security_alert"],
                "log_type": "nginx_access", "request_uri": path, "alert_level": "critical"
            })
        elif attack_type == "port_scan":
            port = random.randint(20, 1000)
            print(f"🛡️ [Port Scan] Hacker {ip} đang quét cổng {port} -> Bị Firewall chặn!")
            doc.update({
                "message": f"[UFW BLOCK] IN=eth0 OUT=eth1 SRC={ip} DST=192.168.1.10 PROTO=TCP SPT=45678 DPT={port}",
                "tags": ["blocked_connection", "potential_port_scan", "security_alert", "firewall"],
                "log_type": "firewall", "firewall_action": "BLOCK", "alert_level": "warning"
            })
        elif attack_type == "privilege":
            user = random.choice(["alice", "bob", "carol"])
            print(f"⚠️ [Privilege Escalation] User '{user}' đang cố gắng leo quyền bằng lệnh sudo...")
            doc.update({
                "message": f"{user} : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/passwd",
                "tags": ["privilege_escalation", "security_alert"],
                "user": {"name": user}, "log_type": "ssh_auth", "alert_level": "critical"
            })
            
        es.index(index=f"logs-{today}", document=doc)
        es.index(index=f"security-alerts-{today}", document=doc)
        
        time.sleep(random.uniform(1.5, 3.5))

except KeyboardInterrupt:
    print("\n🛑 Đã ngừng tấn công!")
