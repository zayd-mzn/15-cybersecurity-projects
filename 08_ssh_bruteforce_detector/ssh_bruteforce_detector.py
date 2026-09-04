import subprocess
import json
import time
from collections import defaultdict
from datetime import datetime, timedelta


BANNER = r"""
 ____ ____  _   _    ____ _   _   _    ____  ____  
/ ___/ ___|| | | |  / ___| | | | / \  |  _ \|  _ \ 
\___ \___ \| |_| | | |  _| | | |/ _ \ | |_) | | | |
 ___) |__) |  _  | | |_| | |_| / ___ \|  _ <| |_| |
|____/____/|_| |_|  \____|\___/_/   \_\_| \_\____/ 
        SSH Brute-Force Detector  —  day08
"""


failed_attempts = defaultdict(list)  # ip -> list of failed-login datetimes
threshold = 5  # failures within the window before an IP is banned
window = timedelta(minutes=10)  # sliding time window for counting failures


def read_logs():
    # pull recent sshd journal entries as JSON, one per line
    result = subprocess.run(
        ["journalctl", "-u", "sshd", "--no-pager", "-o", "json", "--since", f"{window.seconds // 60} minutes ago"],
        capture_output=True,
        text=True,
    )

    logs = []
    for line in result.stdout.strip().split("\n"):
        if line:
            entry = json.loads(line)
            logs.append(
                {
                    # journald timestamps are microseconds since epoch
                    "timestamp": int(entry.get("__REALTIME_TIMESTAMP", 0)) / 1000000,
                    "message": entry.get("MESSAGE", ""),
                    "pid": entry.get("_PID"),
                }
            )

    return logs



def extract_ip(message):
    # sshd log lines read "... from <ip> port ..."
    if " from " not in message:
        return None
    after_from = message.split(" from ")[1]
    return after_from.split(" ")[0]


def detect_failed_attempt(message, timestamp):
    if "Failed password" in message:
        ip = extract_ip(message)
        if ip:
            failed_attempts[ip].append(datetime.fromtimestamp(timestamp))


def get_ips_to_ban():
    now = datetime.now()
    # flag IPs whose failures inside the window meet the threshold
    return [
        ip
        for ip, times in failed_attempts.items()
        if sum(1 for t in times if now - t < window) >= threshold
    ]


def ban_ip(ip):
    # drop all inbound SSH traffic from the offending IP
    subprocess.run(
        ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-p", "tcp", "--dport", "22", "-j", "DROP"]
    )
    print(f"  [!] BANNED {ip}")


if __name__ == "__main__":
    print(BANNER)
    print(f"  [*] Monitoring sshd logs  |  threshold={threshold}  window={window}\n")

    banned = set()

    while True:
        logs = read_logs()
        for log in logs:
            detect_failed_attempt(log["message"], log["timestamp"])

        for ip in get_ips_to_ban():
            if ip not in banned:
                ban_ip(ip)
                banned.add(ip)

        print(f"  [*] {datetime.now().strftime('%H:%M:%S')}  —  tracked IPs: {len(failed_attempts)}  |  banned: {len(banned)}", end="\r")
        time.sleep(30)
