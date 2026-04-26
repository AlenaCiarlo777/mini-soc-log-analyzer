import re
from collections import defaultdict

# Sample log format:
# 192.168.1.10 - FAILED LOGIN - user admin

failed_attempts = defaultdict(int)

def analyze_log(file_path):
    with open(file_path, "r") as file:
        logs = file.readlines()

    for line in logs:
        ip_match = re.search(r"\d+\.\d+\.\d+\.\d+", line)

        if "FAILED LOGIN" in line and ip_match:
            ip = ip_match.group()
            failed_attempts[ip] += 1

    print("\n=== SOC ANALYSIS REPORT ===\n")

    for ip, count in failed_attempts.items():
        if count >= 5:
            print(f"[CRITICAL] Possible brute force attack from {ip} - {count} attempts")
        elif count >= 3:
            print(f"[WARNING] Suspicious activity from {ip} - {count} attempts")
        else:
            print(f"[INFO] Minor failed attempts from {ip} - {count}")

    print("\nAnalysis complete.")

# Run example
if __name__ == "__main__":
    analyze_log("sample_logs.txt")
