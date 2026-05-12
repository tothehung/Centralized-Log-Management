#!/usr/bin/env python3
"""
demo_hmac.py - Demo Phase 11: HMAC Log Integrity Verification (Nguoi 2)
========================================================================
Chay: python srcs/SOC/demo_hmac.py changeme_elastic_password
"""
import sys, hashlib, hmac as hmac_mod, time
from datetime import datetime, timezone

try:
    from elasticsearch import Elasticsearch
except ImportError:
    print("[!] Cai: pip install elasticsearch>=8,<9"); sys.exit(1)

PASSWORD = sys.argv[1] if len(sys.argv) > 1 else "changeme_elastic_password"

# Doc HMAC key tu .env
HMAC_KEY = "default-insecure-key"
try:
    for line in open("srcs/.env"):
        if line.startswith("LOG_HMAC_KEY="):
            HMAC_KEY = line.split("=", 1)[1].strip()
            break
except FileNotFoundError:
    pass

INDEX = f"logs-{datetime.now().strftime('%Y.%m.%d')}"

es = Elasticsearch(
    "https://localhost:9200",
    basic_auth=("elastic", PASSWORD),
    verify_certs=False,
    ssl_show_warn=False,
    request_timeout=10,
)

def sign(doc: dict) -> str:
    """Mo phong ham ky HMAC cua Logstash Ruby filter."""
    payload = "|".join([
        doc.get("@timestamp", ""),
        doc.get("host", {}).get("name", "unknown"),
        doc.get("source", {}).get("ip", ""),
        doc.get("user", {}).get("name", ""),
        doc.get("message", ""),
    ])
    return hmac_mod.new(
        HMAC_KEY.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()

def sep(c="─", n=60): print(c * n)

# ── KIEM TRA KET NOI ─────────────────────────────────────
try:
    info = es.info()
    print(f"[+] Ket noi ES thanh cong (v{info['version']['number']})")
except Exception as e:
    print(f"[!] Loi ket noi: {e}"); sys.exit(1)

print()
sep("═")
print("  DEMO PHASE 11: HMAC LOG INTEGRITY VERIFICATION")
print("  (Nguoi 2 - Ky su Du lieu & Tinh toan ven)")
sep("═")

# ── BUOC 1: TAO VA KY LOG ────────────────────────────────
print("\n[Buoc 1] Tao log event va ky HMAC (mo phong Logstash Ruby filter)")
sep()

ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
doc = {
    "@timestamp"  : ts,
    "host"        : {"name": "victim-server"},
    "source"      : {"ip": "185.220.101.34"},
    "user"        : {"name": "root"},
    "message"     : "Failed password for root from 185.220.101.34 port 45678 ssh2",
    "log_type"    : "ssh_auth",
    "tags"        : ["ssh_failed_login", "security_alert"],
    "alert_level" : "warning",
}

hmac_val = sign(doc)
payload_str = "|".join([
    doc["@timestamp"], doc["host"]["name"],
    doc["source"]["ip"], doc["user"]["name"], doc["message"],
])

print(f"  Timestamp : {ts}")
print(f"  Source IP : {doc['source']['ip']}")
print(f"  User      : {doc['user']['name']}")
print(f"  Message   : {doc['message']}")
print()
print(f"  Payload HMAC: \"{payload_str[:80]}\"")
print(f"  HMAC-SHA256 : {hmac_val}")

doc["integrity"] = {
    "hmac"            : hmac_val,
    "algorithm"       : "SHA256",
    "payload_length"  : len(payload_str),
}

resp   = es.index(index=INDEX, document=doc)
doc_id = resp["_id"]
time.sleep(1)
print(f"\n  [+] Da ghi len ES  index={INDEX}  _id={doc_id}")

# ── BUOC 2: XAC MINH TRUOC KHI GIA MAO (PASS) ───────────
print("\n[Buoc 2] Xac minh tinh toan ven TRUOC khi bi gia mao")
sep()

fetched       = es.get(index=INDEX, id=doc_id)["_source"]
stored_hmac   = fetched.get("integrity", {}).get("hmac", "N/A")
expected_hmac = sign(fetched)

print(f"  Stored HMAC   : {stored_hmac}")
print(f"  Expected HMAC : {expected_hmac}")
print(f"  Match?        : {stored_hmac == expected_hmac}")
if stored_hmac == expected_hmac:
    print("\n  >>> KET QUA: INTEGRITY OK - Log chua bi gia mao! [PASS]")
else:
    print("\n  >>> KET QUA: INTEGRITY FAIL!")

# ── BUOC 3: KE TAN CONG GIA MAO LOG ─────────────────────
print("\n[Buoc 3] Ke tan cong sua noi dung log trong Elasticsearch...")
sep()

original_msg = fetched["message"]
tampered_msg = "** LOG BI XOA BOI HACKER - Bang chung da bi tieu huy **"

es.update(index=INDEX, id=doc_id, doc={"message": tampered_msg})
time.sleep(1)

print(f"  Truoc: \"{original_msg}\"")
print(f"  Sau  : \"{tampered_msg}\"")
print(f"  (Hacker KHONG the tao HMAC moi vi khong biet SECRET KEY!)")

# ── BUOC 4: XAC MINH SAU KHI GIA MAO (FAIL) ────────────
print("\n[Buoc 4] Xac minh tinh toan ven SAU khi bi gia mao")
sep()

tampered_doc  = es.get(index=INDEX, id=doc_id)["_source"]
stored_hmac   = tampered_doc.get("integrity", {}).get("hmac", "N/A")
expected_hmac = sign(tampered_doc)

print(f"  Stored HMAC   : {stored_hmac}")
print(f"  Expected HMAC : {expected_hmac}")
print(f"  Match?        : {stored_hmac == expected_hmac}")
if stored_hmac != expected_hmac:
    print("\n  >>> KET QUA: INTEGRITY FAIL - PHAT HIEN LOG BI TAMPER! [DETECTED]")
    print("       Bang chung goc:   \"Failed password for root from 185.220.101.34...\"")
    print("       Bang chung bi sua: \"** LOG BI XOA BOI HACKER **\"")
    print("       He thong biet day la log gia mao - KHONG the tin tuong!")
else:
    print("\n  >>> KET QUA: INTEGRITY OK (unexpected)")

# ── TONG KET ─────────────────────────────────────────────
print()
sep("═")
print("  KET LUAN - HMAC-SHA256 BAO VE TINH TOAN VEN LOG")
sep()
print("  1. Logstash ky HMAC-SHA256 cho moi dong log truoc khi luu.")
print("  2. Hacker sua duoc message nhung KHONG the tao HMAC moi.")
print("  3. He thong phat hien gia mao bang cach so sanh HMAC.")
print("  4. Dam bao Non-repudiation (Khong the phu nhan) trong phap ly so.")
sep("═")
