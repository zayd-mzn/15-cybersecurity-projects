import re
import os
import subprocess
import json

BANNER = r"""
 ____            _                     _   ____                  
/ ___| _   _ ___| |_ ___ _ __ ___   __| | / ___|  ___ __ _ _ __  
\___ \| | | / __| __/ _ \ '_ ` _ \ / _` | \___ \ / __/ _` | '_ \ 
 ___) | |_| \__ \ ||  __/ | | | | | (_| |  ___) | (_| (_| | | | |
|____/ \__, |___/\__\___|_| |_| |_|\__,_| |____/ \___\__,_|_| |_|
       |___/                                                      
"""
print(BANNER)

# sus keywords that shouldn't appear in systemd services details
SUS_KEYWORDS_REGEX = re.compile(
    r"("
    # Download and pipe to shell
    r"(curl|wget)\b.*\|\s*(ba|z)?sh\b|"
    # Network relays / Reverse shell tools
    r"\b(nc|ncat|netcat|socat)\b|"
    # Direct TCP/UDP socket pseudo-devices
    r"/dev/(tcp|udp)/|"
    # One-liner interpreter execution
    r"\b(python[23]?|perl|ruby|php)\s+-[cre]\b|"
    # Interactive/Inline shell commands
    r"\b(bash|sh|zsh)\s+-[ic]\b|"
    # Encoded payloads
    r"\bbase64\s+-[di]\b|"
    # Temp/shared memory directories
    r"/(tmp|var/tmp|dev/shm)/|"
    # Hidden files or directories (dotfiles)
    r"/\.[a-zA-Z0-9_-]+"
    r")",
    re.IGNORECASE,
)


# 1 - check systemd services
def read_systemd_services():
    result = subprocess.run(
        [
            "systemctl",
            "list-unit-files",
            "--type=service",
            "--no-pager",
            "--output=json",
        ],
        capture_output=True,
        text=True,
    )

    units = json.loads(result.stdout)

    services = []
    for entry in units:
        services.append(
            {
                "service": entry.get("unit_file"),
                "state": entry.get("state"),
                "preset": entry.get("preset"),
            }
        )
    return services


# get more information about the services
def get_service_details(service_name):
    result = subprocess.run(
        [
            "systemctl",
            "show",
            service_name,
            "--property=ExecStart,FragmentPath",
            "--no-pager",
        ],
        capture_output=True,
        text=True,
    )
    details = {}
    for line in result.stdout.strip().split("\n"):
        if "=" in line:
            key, val = line.split("=", 1)
            details[key] = val
    return details


def scan_services():
    services = read_systemd_services()
    flagged = 0

    for item in services:
        if item["state"] in ["enabled", "static"]:
            name = item["service"]
            details = get_service_details(name)

            exec_cmd = details.get("ExecStart", "")
            fragment_path = details.get("FragmentPath", "")

            # check the commands against our list
            exec_match = SUS_KEYWORDS_REGEX.search(exec_cmd)

            # check the paths
            path_match = SUS_KEYWORDS_REGEX.search(fragment_path)

            if exec_match or path_match:
                flagged += 1
                matched_pattern = (
                    exec_match.group(0) if exec_match else path_match.group(0)
                )
                print(f"[!] SUSPICIOUS SERVICE ENTRY:")
                print(f"    ├─ Service:      {name}")
                print(f"    ├─ State:        {item['state']}")
                print(f"    ├─ File path:    {fragment_path}")
                print(f"    ├─ ExecStart:    {exec_cmd}")
                print(f"    └─ Matched Rule: {matched_pattern}\n")

    if flagged == 0:
        print("[+] Service scan complete: No suspicious systemd services found.")


# 2 - check systemd timers
def read_systemd_timers():
    result = subprocess.run(
        ["systemctl", "list-timers", "--all", "--output=json", "--no-pager"],
        capture_output=True,
        text=True,
        check=True,
    )

    timers_data = json.loads(result.stdout)

    lines = []
    for entry in timers_data:
        lines.append(
            {
                "timer": entry.get("unit"),
                "activates": entry.get("activates"),
                "next": entry.get("next"),
                "last": entry.get("last"),
            }
        )
    return lines


def scan_timers():
    timers = read_systemd_timers()
    flagged = 0

    for item in timers:
        timer_name = item["timer"]
        activates_service = item["activates"]

        # inspect timer unit itself
        timer_details = get_service_details(timer_name)
        timer_path = timer_details.get("FragmentPath", "")

        # inspect the service that it activates
        service_details = get_service_details(activates_service)
        service_path = service_details.get("FragmentPath", "")
        service_cmd = service_details.get("ExecStart", "")

        # regex check
        timer_path_match = SUS_KEYWORDS_REGEX.search(timer_path)
        service_path_match = SUS_KEYWORDS_REGEX.search(service_path)
        service_cmd_match = SUS_KEYWORDS_REGEX.search(service_cmd)

        if timer_path_match or service_path_match or service_cmd_match:
            flagged += 1
            reason = (
                service_cmd_match.group(0)
                if service_cmd_match
                else service_path_match.group(0)
                if service_path_match
                else timer_path_match.group(0)
            )
            print(f"[!] SUSPICIOUS TIMER ENTRY:")
            print(f"    ├─ Timer:        {timer_name}")
            print(f"    ├─ Timer file:   {timer_path}")
            print(f"    ├─ Activates:    {activates_service}")
            print(f"    ├─ ExecStart:    {service_cmd}")
            print(f"    └─ Matched Rule: {reason}\n")
    if flagged == 0:
        print("[+] Timer scan complete: No suspicious systemd timers found.")


# 3 - check user crontabs
def read_user_crontabs():
    result = subprocess.run(["crontab", "-l"], capture_output=True, text=True)

    if result.returncode != 0:
        return []

    entries = []
    for line in result.stdout.strip().split("\n"):
        line = line.strip()

        # skip comments, empty lines and env var declarations
        if not line or line.startswith("#") or "=" in line.split()[0]:
            continue

        parts = line.split(maxsplit=5)
        if len(parts) >= 6:
            schedule = "".join(parts[:5])
            commands = parts[5]
            entries.append(
                {
                    "source": "crontab -l",
                    "schedule": schedule,
                    "command": commands,
                    "raw": line,
                }
            )

        elif line.startswith("@"):  # handling special strings
            parts = line.split(maxsplit=1)
            if len(parts) == 2:
                entries.append(
                    {
                        "source": "crontab -l",
                        "schedule": parts[0],
                        "command": parts[1],
                        "raw": line,
                    }
                )
    return entries


# read system wide cron files
def read_system_cron_files():
    # /etc/crontab and /etc/cron.* entries
    cron_locations = [
        "/etc/crontab",
        "/etc/cron.d/",
        "/etc/cron.daily/",
        "/etc/cron.hourly/",
        "/etc/cron.monthly/",
        "/etc/cron.weekly/",
    ]

    entries = []
    for path in cron_locations:
        if not os.path.exists(path):
            continue
        if os.path.isfile(path):
            files = [path]
        else:
            try:
                files = [
                    os.path.join(path, f)
                    for f in os.listdir(path)
                    if not f.startswith(".")
                ]
            except PermissionError:
                continue

        for file_path in files:
            try:
                with open(file_path, "r", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        entries.append(
                            {"source": file_path, "command": line, "raw": line}
                        )
            except (PermissionError, IsADirectoryError):
                continue

    return entries


def scan_cron_jobs():
    all_cron_jobs = read_user_crontabs() + read_system_cron_files()
    flagged = 0

    for item in all_cron_jobs:
        cmd = item.get("command", "")
        source = item.get("source", "")

        match = SUS_KEYWORDS_REGEX.search(cmd)
        if match:
            flagged += 1
            print(f"[!] SUSPICIOUS CRON ENTRY:")
            print(f"    ├─ Source:       {source}")
            print(f"    ├─ Command:      {cmd}")
            print(f"    └─ Matched Rule: {match.group(0)}\n")
    if flagged == 0:
        print("[+] Cron scan complete: No suspicious cron jobs found.")


if __name__ == "__main__":
    print("--- Scanning systemd services ---")
    scan_services()

    print("\n--- Scanning systemd timers ---")
    scan_timers()

    print("\n--- Scanning cron jobs ---")
    scan_cron_jobs()
