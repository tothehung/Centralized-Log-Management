#!/usr/bin/env python3
import time, subprocess, sys, os

# Lấy mật khẩu từ tham số dòng lệnh
EPASS = sys.argv[1] if len(sys.argv) > 1 else "changeme_elastic_password"

print("=====================================================")
print("VICTIM ĐANG HOẠT ĐỘNG...")
print("Cứ mỗi 2 giây sẽ kiểm tra máy Victim một lần.")
print("Hãy dùng máy ảo (hoặc mở cửa sổ PowerShell khác) để tấn công!")
print("=====================================================")

base_dir = "srcs/SOC"
if not os.path.exists(base_dir):
    base_dir = "." 

try:
    while True:
        pushed = False
        
        # 1. Rút log Nginx (Web Attack)
        nginx_proc = subprocess.run(
            ["docker", "exec", "victim", "cat", "/var/log/nginx/access.log"], 
            capture_output=True, text=True
        )
        if nginx_proc.returncode == 0 and nginx_proc.stdout.strip():
            print("\n Phát hiện Web Attack! Đang tự động đẩy lên Kibana...")
            tmp_file = os.path.join(base_dir, "tmp_nginx.log")
            with open(tmp_file, "w") as f: 
                f.write(nginx_proc.stdout)
            
            # Đẩy lên ES
            subprocess.run(["python", os.path.join(base_dir, "import_to_elastic.py"), "--password", EPASS, "--nginx-log", tmp_file, "--auth-log", "/dev/null", "--ufw-log", "/dev/null"])
            
            # Xóa log cũ trong Victim để chờ đợt mới
            subprocess.run(["docker", "exec", "victim", "sh", "-c", "> /var/log/nginx/access.log"])
            pushed = True

        # 2. Rút log SSH (Brute-force / Privilege)
        ssh_proc = subprocess.run(
            ["docker", "exec", "victim", "cat", "/var/log/auth.log"], 
            capture_output=True, text=True
        )
        if ssh_proc.returncode == 0 and ssh_proc.stdout.strip():
            print("\n Phát hiện SSH Attack / Leo quyền! Đang tự động đẩy lên Kibana...")
            tmp_file = os.path.join(base_dir, "tmp_auth.log")
            with open(tmp_file, "w") as f: 
                f.write(ssh_proc.stdout)
            
            # Đẩy lên ES
            subprocess.run(["python", os.path.join(base_dir, "import_to_elastic.py"), "--password", EPASS, "--auth-log", tmp_file, "--nginx-log", "/dev/null", "--ufw-log", "/dev/null"])
            
            # Xóa log cũ trong Victim
            subprocess.run(["docker", "exec", "victim", "sh", "-c", "> /var/log/auth.log"])
            pushed = True

        # Nếu không có gì thì in dấu chấm cho vui mắt
        if not pushed:
            print(".", end="", flush=True)
            
        time.sleep(2)

except KeyboardInterrupt:
    print("\n🛑 Đã tắt auto canh gác!")
except Exception as e:
    print(f"\n[!] Lỗi: {e}")
