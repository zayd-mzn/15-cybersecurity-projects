#!/usr/bin/env python3
import argparse
import signal
import sys
import time
from collections import defaultdict
from datetime import datetime

from scapy.all import (
    DNS,
    DNSQR,
    ICMP,
    IP,
    TCP,
    UDP,
    get_if_list,
    sniff,
    wrpcap,
)

BANNER = r"""
  ____   ____    _    _   _ _   _ _____ ____  
 / ___| / ___|  / \  | \ | | \ | | ____|  _ \ 
 \___ \| |     / _ \ |  \| |  \| |  _| | |_) |
  ___) | |___ / ___ \| |\  | |\  | |___|  _ < 
 |____/ \____/_/   \_\_| \_|_| \_|_____|_| \_\
        SCANNER  —  network packet analyser
"""


# single-letter scapy flag -> readable TCP flag name
TCP_FLAG_MAP = {
    "F": "FIN",
    "S": "SYN",
    "R": "RST",
    "P": "PSH",
    "A": "ACK",
    "U": "URG",
    "E": "ECE",
    "C": "CWR",
}

# ICMP type number -> description
ICMP_TYPE_MAP = {
    0: "Echo Reply",
    8: "Echo Request",
    3: "Dest Unreachable",
    11: "Time Exceeded",
    5: "Redirect",
}

# DNS query-type number -> record name
DNS_QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    15: "MX",
    16: "TXT",
    28: "AAAA",
}


def print_banner():
    print(BANNER)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="scanner_proto",
        description="Wireshark-like network packet capture and analyser.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  sudo python scanner_proto.py
  sudo python scanner_proto.py -i eth0
  sudo python scanner_proto.py -i eth0 -c 100
  sudo python scanner_proto.py -i eth0 -f "tcp port 80"
  sudo python scanner_proto.py -i eth0 -o capture.pcap
  sudo python scanner_proto.py --list-interfaces
  sudo python scanner_proto.py --no-banner -i wlan0
        """,
    )
    parser.add_argument(
        "-i",
        "--interface",
        help="network interface to capture on (default: scapy default)",
    )
    parser.add_argument(
        "-c",
        "--count",
        type=int,
        help="stop after N packets (default: run until Ctrl+C)",
    )
    parser.add_argument(
        "-f",
        "--filter",
        help="BPF capture filter, same syntax as tcpdump (e.g. 'tcp port 443')",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="save captured packets to a .pcap file",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="print available network interfaces and exit",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="suppress the banner",
    )
    return parser


# ── helpers ───────────────────────────────────────────────────────────────────


def parse_tcp_flags(flags) -> str:
    try:
        return " ".join(
            TCP_FLAG_MAP[f] for f in str(flags) if f in TCP_FLAG_MAP
        ) or str(flags)
    except Exception:
        return str(flags)


def detect_protocol(pkt) -> str:
    # order matters: DNS is checked before UDP/TCP since it rides on top of them
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    return "OTHER"


# ── packet display ────────────────────────────────────────────────────────────


def print_packet(pkt, index: int) -> tuple:
    """Print one packet line and return (proto, src, dst, length)."""
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    length = len(pkt)
    proto = detect_protocol(pkt)
    src = "?"
    dst = "?"
    detail = ""

    if pkt.haslayer(IP):
        src = pkt[IP].src
        dst = pkt[IP].dst

    if proto == "TCP":
        flags = parse_tcp_flags(pkt[TCP].flags)
        payload_len = len(pkt[TCP].payload)
        detail = (
            f"{src}:{pkt[TCP].sport} -> {dst}:{pkt[TCP].dport}  "
            f"[{flags}]  seq={pkt[TCP].seq}  ack={pkt[TCP].ack}  "
            f"win={pkt[TCP].window}  len={payload_len}"
        )

    elif proto == "UDP":
        payload_len = len(pkt[UDP].payload)
        detail = f"{src}:{pkt[UDP].sport} -> {dst}:{pkt[UDP].dport}  len={payload_len}"

    elif proto == "ICMP":
        type_str = ICMP_TYPE_MAP.get(pkt[ICMP].type, f"type={pkt[ICMP].type}")
        detail = f"{src} -> {dst}  {type_str}  code={pkt[ICMP].code}"

    elif proto == "DNS":
        transport = pkt[UDP] if pkt.haslayer(UDP) else pkt[TCP]
        sport, dport = transport.sport, transport.dport
        if pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
            qtype_str = DNS_QTYPE_MAP.get(pkt[DNSQR].qtype, str(pkt[DNSQR].qtype))
            detail = f"{src}:{sport} -> {dst}:{dport}  Query {qtype_str} {qname}"
        else:
            detail = (
                f"{src}:{sport} -> {dst}:{dport}  Response  answers={pkt[DNS].ancount}"
            )

    else:
        detail = pkt.summary()[:80]

    print(f"  {index:>5}  {ts}  {proto:<5}  {length:>5} B  {detail}")
    return proto, src, dst, length


# ── summary ───────────────────────────────────────────────────────────────────


def print_summary(stats: dict, start_time: float):
    elapsed = time.time() - start_time
    total = stats["total"]
    rate = total / elapsed if elapsed > 0 else 0

    print(f"\n--- Capture Summary ---")
    print(f"  Duration      : {elapsed:.1f}s")
    print(f"  Total packets : {total}")
    print(f"  Total bytes   : {stats['bytes']:,}")
    print(f"  Avg rate      : {rate:.1f} pkt/s")

    print(f"\n--- Protocol Breakdown ---")
    for proto, count in sorted(stats["by_proto"].items(), key=lambda x: -x[1]):
        pct = count / total * 100 if total else 0
        bar = "#" * int(pct / 5)
        print(f"  {proto:<8}  {count:>6}  {pct:5.1f}%  {bar}")

    print(f"\n--- Top 5 Source IPs ---")
    for ip, count in sorted(stats["by_src"].items(), key=lambda x: -x[1])[:5]:
        print(f"  {ip:<22}  {count} packets")

    print(f"\n--- Top 5 Destination IPs ---")
    for ip, count in sorted(stats["by_dst"].items(), key=lambda x: -x[1])[:5]:
        print(f"  {ip:<22}  {count} packets")


def list_interfaces():
    print(f"\n--- Available Interfaces ---")
    for iface in get_if_list():
        print(f"  {iface}")


# ── capture loop ──────────────────────────────────────────────────────────────


def run_capture(args):
    stats = {
        "total": 0,
        "bytes": 0,
        "by_proto": defaultdict(int),
        "by_src": defaultdict(int),
        "by_dst": defaultdict(int),
    }
    packets = []
    index = [0]  # list so the nested handle() closure can mutate the counter
    start_time = time.time()

    print(f"\n--- Capture Settings ---")
    print(f"  Interface : {args.interface or 'default'}")
    print(f"  Filter    : {args.filter or 'none'}")
    print(f"  Count     : {args.count or 'unlimited'}")
    print(f"  Output    : {args.output or 'none'}")

    print(f"\n--- Packets ---")
    print(f"  {'#':>5}  {'Time':12}  {'Proto':<5}  {'Len':>7}  Details")
    print(f"  {'-' * 5}  {'-' * 12}  {'-' * 5}  {'-' * 7}  {'-' * 40}")

    def handle(pkt):
        index[0] += 1
        proto, src, dst, length = print_packet(pkt, index[0])
        stats["total"] += 1
        stats["bytes"] += length
        stats["by_proto"][proto] += 1
        stats["by_src"][src] += 1
        stats["by_dst"][dst] += 1
        packets.append(pkt)

    def stop(sig, frame):
        print("\n\n  [!] Interrupted — stopping capture...")
        print_summary(stats, start_time)
        if args.output and packets:
            wrpcap(args.output, packets)
            print(f"\n  [+] Saved {len(packets)} packets to {args.output}")
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    kwargs = {}
    if args.interface:
        kwargs["iface"] = args.interface
    if args.filter:
        kwargs["filter"] = args.filter
    if args.count:
        kwargs["count"] = args.count

    try:
        sniff(prn=handle, store=False, **kwargs)
    except PermissionError:
        print("\n  [!] Permission denied — run with sudo.")
        sys.exit(1)

    print_summary(stats, start_time)
    if args.output and packets:
        wrpcap(args.output, packets)
        print(f"\n  [+] Saved {len(packets)} packets to {args.output}")


# ── entry point ───────────────────────────────────────────────────────────────


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.no_banner:
        print_banner()

    if args.list_interfaces:
        list_interfaces()
        sys.exit(0)

    run_capture(args)


if __name__ == "__main__":
    main()
