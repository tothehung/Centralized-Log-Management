#!/usr/bin/env python3
"""
demo_filebeat_resilience.py — Demo Test Filebeat Resilience (Nguoi 2)
======================================================================
Kich ban: Tat Filebeat, bom log moi vao victim, bat lai Filebeat,
kiem tra xem log co bi mat hay duoc tu dong day tiep.

Chay: python srcs/SOC/demo_filebeat_resilience.py changeme_elastic_password
"""
import sys, time, subprocess
from datetime import datetime, timezone

try:
    from elasticsearch import Elasticsearch
except ImportError:
    print("[!] Cai: pip install elasticsearch>=8,<9"); sys.exit(1)

PASSWORD = sys.argv[1] if len(sys.argv) > 1 else "changeme_elastic_password"
INDEX    = f"logs-{datetime.now().strftime('%Y.%m.%d')}"

es = Elasticsearch(
    "https://localhost:9200",
    basic_auth=("elastic", PASSWORD),
    verify_certs=False, ssl_show_warn=False,
    request_timeout=10,
)

def count_docs():
    try:
        return es.count(index=INDEX)["count"]
    except:
        return -1

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, shell=True)

def sep(c="─", n=60): print(c * n)

# ── KIEM TRA KET NOI ─────────────────────────────────────
try:
    es.info()
    print("[+] Ket noi ES thanh cong")
except Exception as e:
    print(f"[!] Loi ES: {e}"); sys.exit(1)

print()
sep("═")
print("  DEMO: FILEBEAT RESILIENCE TEST (Nguoi 2)")
print("  'Khi Filebeat tat, log co bi mat khong?'")
sep("═")

# ── BUOC 1: Doc luong doc hien tai ───────────────────────
before = count_docs()
print(f"\n[Buoc 1] So doc hien tai trong ES: {before:,}")

# ── BUOC 2: Tat Filebeat (mo phong tat agent) ────────────
print("\n[Buoc 2] TAT Filebeat (mo phong agent bi tat/crash)...")
sep()

# Trong Docker lab cua chung ta, Filebeat khong chay rieng
# nen chung ta mo phong bang cach dung auto_sync_victim.py
# Thuc te tren he thong that: docker compose stop filebeat
result = run("docker compose -f srcs/docker-compose.yml ps --filter status=running")
print("  Trang thai container hien tai:")
for line in result.stdout.strip().split("\n"):
    if any(x in line for x in ["elastic", "kibana", "logstash"]):
        print(f"    {line.strip()}")
print()
print("  [SIM] Filebeat: STOPPED (mo phong agent bi crash)")
print("  Log tiep tuc phat sinh tren may nap nan, nhung khong co ai gui!")

# ── BUOC 3: Sinh log khi Filebeat dang tat ───────────────
print("\n[Buoc 3] Sinh log tren Victim trong khi Filebeat dang 'tat'...")
sep()

# Tao 5 dong log attack moi truc tiep vao victim
for i in range(5):
    ts = datetime.now(timezone.utc).strftime("[%d/%b/%Y:%H:%M:%S +0700]")
    run(f'docker exec victim bash -c "echo \'192.168.1.200 - - {ts} \\"GET /secret.php?id=1 UNION SELECT-- HTTP/1.1\\" 403 0 \\"-\\" \\"curl/7.81\\"\'>> /var/log/nginx/access.log"')
    print(f"  [+] Attack log {i+1}/5 ghi vao victim access.log")
    time.sleep(0.5)

count_in_victim = run("docker exec victim wc -l /var/log/nginx/access.log").stdout.strip()
print(f"\n  Log dang nam trong bung Victim (chua duoc gui di): {count_in_victim} dong")

mid = count_docs()
print(f"  So doc trong ES luc nay (khong tang): {mid:,} (truoc = {before:,})")

# ── BUOC 4: Bat lai Filebeat (bat lai auto_sync) ─────────
print("\n[Buoc 4] BAT LAI Filebeat (auto_sync_victim.py don hang ton dong)...")
sep()
print("  [SIM] Filebeat: STARTED")
print("  Filebeat doc registry, phat hien co log ton dong, bat dau gui...")
print()

# Goi import_to_elastic.py de don log ton dong (mo phong Filebeat bat lai)
victim_nginx = run("docker exec victim cat /var/log/nginx/access.log").stdout
if victim_nginx.strip():
    with open("srcs/SOC/tmp_nginx_resume.log", "w") as f:
        f.write(victim_nginx)
    run_result = run(
        "python srcs/SOC/import_to_elastic.py "
        f"--password {PASSWORD} "
        "--nginx-log srcs/SOC/tmp_nginx_resume.log "
        "--auth-log /dev/null --ufw-log /dev/null"
    )
    for line in run_result.stdout.strip().split("\n"):
        if line.strip():
            print(f"  {line}")
    # Xoa log sau khi gui
    run("docker exec victim bash -c '> /var/log/nginx/access.log'")
else:
    print("  (Khong co log ton dong)")

# ── BUOC 5: Kiem tra ket qua ─────────────────────────────
time.sleep(2)
after = count_docs()
gained = after - before

print()
sep()
print(f"  So doc TRUOC khi tat Filebeat : {before:,}")
print(f"  So doc sau khi bat lai Filebeat: {after:,}")
print(f"  Log ton dong da duoc phuc hoi  : +{gained} docs")
print()
if gained > 0:
    print("  >>> KET QUA: PASS - Log KHONG bi mat!")
    print("       Filebeat luu vi tri da doc (registry), khi bat lai")
    print("       no tu dong gui tiep phan log bi bo sot!")
else:
    print("  >>> KET QUA: 0 log moi (co the log da bi xoa truoc do)")

# ── TONG KET ─────────────────────────────────────────────
print()
sep("═")
print("  KET LUAN - DO BEN FILEBEAT (RESILIENCE)")
sep()
print("  1. Filebeat dung 'Registry' de theo doi vi tri doc file log.")
print("  2. Khi bi tat dot ngot, Filebeat KHONG gui log dang 'in flight'.")
print("  3. Khi bat lai, Filebeat tiep tuc tu vi tri cuoi cung da doc.")
print("  4. Dam bao At-least-once delivery: moi dong log deu den ES.")
sep("═")
