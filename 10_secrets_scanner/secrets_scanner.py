import argparse
import math
import os
import re
import sys

# known secret formats matched by regex, keyed by a human-readable name
PATTERNS = {
    "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "GitHub Token": re.compile(r"ghp_[a-zA-Z0-9]{36}"),
    "Slack Token": re.compile(r"xox[baprs]-[0-9a-zA-Z]{10,48}"),
    "Private Key": re.compile(r"-----BEGIN PRIVATE KEY-----"),
    "Generic API Key": re.compile(
        r"(api[_-]?key|secret[_-]?token)['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{16,45})['\"]",
        re.IGNORECASE,
    ),
}
IGNORE_DIRS = {".git", "node_modules", "venv", "__pycache__", "dist", "build"}


def print_banner():
    print(r"""
 ____                     _         ____                                  
/ ___|  ___  ___ _ __ ___| |_ ___  / ___|  ___ __ _ _ __  _ __   ___ _ __ 
\___ \ / _ \/ __| '__/ _ \ __/ __| \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 ___) |  __/ (__| | |  __/ |_\__ \  ___) | (_| (_| | | | | | | |  __/ |   
|____/ \___|\___||_|  \___|\__|___/ |____/ \___\__,_|_| |_|_| |_|\___|_|   
""")


# calculate shanon entropy => higher value = more randomness
def calculate_entropy(s):
    if not s:
        return 0

    # count the frequency of each char
    freq = {}
    for char in s:
        freq[char] = 0
    for char in s:
        freq[char] += 1

    entropy = 0
    length = len(s)

    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def scan_content(path, content):
    lines = content.splitlines()

    # helper to convert char offset to line number
    def offset_to_line(offset):
        return content[:offset].count("\n") + 1

    # based on pattern recognition
    findings = []
    for name, pattern in PATTERNS.items():
        for match in pattern.finditer(content):
            line_num = offset_to_line(match.start())
            findings.append((name, match.group(), line_num))

    # based on entropy
    for line_num, line in enumerate(lines, 1):
        words = re.findall(r'["\']([a-zA-Z0-9_\-.]{20,})["\']', line)
        for word in words:
            if calculate_entropy(word) >= 4.5:
                findings.append(("High Entropy String", word, line_num))

    return findings


def scan_directory(root_dir, extra_ignores=None):
    ignore_dirs = IGNORE_DIRS | set(extra_ignores or [])
    ignore_files = {p for p in (extra_ignores or []) if "." in os.path.basename(p)}
    print(f"Scanning directory : {root_dir}")
    for root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for file in files:
            path = os.path.join(root, file)
            if any(
                path.endswith(f) or os.path.basename(path) == f for f in ignore_files
            ):
                continue
            try:
                with open(path, "rb") as f:
                    raw = f.read()
                if b"\x00" in raw:
                    continue  # a null byte means the file is binary, skip it
                content = raw.decode("utf-8", errors="ignore")
                results = scan_content(path, content)
                if results:
                    print(f"\nAlert in : {path}")
                    for secret_type, val, line_num in results:
                        print(
                            f"  Line {line_num} | Type : {secret_type}, Match : {val[:6]} (truncated)"
                        )
            except Exception as e:
                print(f"[ERROR] Could not read {path}: {e}", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Scan a directory for secrets and high-entropy strings."
    )
    parser.add_argument("path", help="Path to the directory to scan")
    parser.add_argument(
        "--ignore",
        nargs="+",
        metavar="PATH",
        default=[],
        help="Files or directories to ignore (e.g. --ignore .env tests/ config.py)",
    )
    args = parser.parse_args()

    print_banner()
    scan_directory(os.path.expanduser(args.path), extra_ignores=args.ignore)
