#!/usr/bin/env python3
"""
NightShade Sniffer
-------------------
A CLI packet capture/analysis tool built on Scapy.

Features:
  - Live capture with BPF-style filters (e.g. "tcp port 80")
  - Per-protocol colorized summaries (Ethernet / IP / TCP / UDP / ICMP / ARP / DNS)
  - Optional raw payload hex+ascii dump
  - Running protocol statistics, printed on exit (Ctrl+C)
  - Save captured traffic to a .pcap file for Wireshark
  - Optional read-mode: analyze an existing .pcap instead of live capture

Usage:
  sudo python sniffer.py                              # sniff default iface, everything
  sudo python sniffer.py -i eth0 -f "tcp port 443"     # filter by BPF expression
  sudo python sniffer.py -c 100 -o capture.pcap        # capture 100 packets, save to file
  sudo python sniffer.py --payload                     # show hex+ascii payload dump
  python sniffer.py --read capture.pcap                # analyze a saved pcap (no root needed)

Requires root / CAP_NET_RAW for live capture (raw sockets), same as any packet sniffer.
"""

import argparse
import sys
import signal
from collections import Counter
from datetime import datetime

try:
    from scapy.all import (
        sniff, wrpcap, rdpcap,
        Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw
    )
except ImportError:
    print("[!] Scapy is not installed. Run: pip install scapy")
    sys.exit(1)


# ---------- ANSI colors (disabled automatically if not a tty) ----------
class Color:
    enabled = sys.stdout.isatty()

    @staticmethod
    def wrap(code, text):
        if not Color.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    @staticmethod
    def cyan(t):    return Color.wrap(36, t)
    @staticmethod
    def green(t):   return Color.wrap(32, t)
    @staticmethod
    def yellow(t):  return Color.wrap(33, t)
    @staticmethod
    def red(t):     return Color.wrap(31, t)
    @staticmethod
    def magenta(t): return Color.wrap(35, t)
    @staticmethod
    def blue(t):    return Color.wrap(34, t)
    @staticmethod
    def bold(t):    return Color.wrap(1, t)


TCP_FLAG_MAP = {
    "F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
    "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR",
}


def decode_tcp_flags(flags):
    names = [TCP_FLAG_MAP.get(ch, ch) for ch in str(flags)]
    return ",".join(names) if names else "-"


def hexdump(data: bytes, length=16):
    """Return a Wireshark-style hex+ascii dump of raw bytes."""
    lines = []
    for i in range(0, len(data), length):
        chunk = data[i:i + length]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        hex_part = hex_part.ljust(length * 3 - 1)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"    {i:04x}  {hex_part}  {ascii_part}")
    return "\n".join(lines)


class SnifferStats:
    def __init__(self):
        self.total = 0
        self.protocols = Counter()
        self.top_talkers = Counter()
        self.start_time = datetime.now()

    def update(self, packet):
        self.total += 1
        if packet.haslayer(TCP):
            self.protocols["TCP"] += 1
        elif packet.haslayer(UDP):
            self.protocols["UDP"] += 1
        elif packet.haslayer(ICMP):
            self.protocols["ICMP"] += 1
        elif packet.haslayer(ARP):
            self.protocols["ARP"] += 1
        else:
            self.protocols["OTHER"] += 1

        if packet.haslayer(IP):
            self.top_talkers[packet[IP].src] += 1

    def summary(self):
        elapsed = (datetime.now() - self.start_time).total_seconds()
        lines = []
        lines.append(Color.bold("\n===== Capture Summary ====="))
        lines.append(f"Total packets : {self.total}")
        lines.append(f"Duration      : {elapsed:.1f}s")
        if elapsed > 0:
            lines.append(f"Rate          : {self.total / elapsed:.1f} pkt/s")
        lines.append("\nProtocol breakdown:")
        for proto, count in self.protocols.most_common():
            pct = (count / self.total * 100) if self.total else 0
            lines.append(f"  {proto:<6} {count:>6}  ({pct:5.1f}%)")
        if self.top_talkers:
            lines.append("\nTop source IPs:")
            for ip_addr, count in self.top_talkers.most_common(5):
                lines.append(f"  {ip_addr:<20} {count} packets")
        return "\n".join(lines)


stats = SnifferStats()
captured_packets = []


def describe_packet(packet, show_payload=False):
    out = []
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    if packet.haslayer(Ether):
        eth = packet[Ether]
        out.append(
            Color.cyan(f"[{ts}] Ethernet") +
            f"  {eth.src} -> {eth.dst}  type=0x{eth.type:04x}"
        )

    if packet.haslayer(ARP):
        arp = packet[ARP]
        op = "request" if arp.op == 1 else "reply" if arp.op == 2 else str(arp.op)
        out.append(
            Color.magenta("  ARP") +
            f"  {op}: who-has {arp.pdst}? tell {arp.psrc} ({arp.hwsrc})"
        )

    if packet.haslayer(IP):
        ip = packet[IP]
        out.append(
            Color.green("  IPv4") +
            f"  {ip.src} -> {ip.dst}  proto={ip.proto} ttl={ip.ttl} len={ip.len}"
        )
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        out.append(
            Color.green("  IPv6") +
            f"  {ip6.src} -> {ip6.dst}  nh={ip6.nh} hlim={ip6.hlim}"
        )

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        flags = decode_tcp_flags(tcp.flags)
        out.append(
            Color.yellow("    TCP") +
            f"  {tcp.sport} -> {tcp.dport}  seq={tcp.seq} ack={tcp.ack} "
            f"flags=[{flags}] win={tcp.window}"
        )
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        out.append(
            Color.yellow("    UDP") +
            f"  {udp.sport} -> {udp.dport}  len={udp.len}"
        )
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        out.append(
            Color.red("    ICMP") +
            f"  type={icmp.type} code={icmp.code}"
        )

    if packet.haslayer(DNS) and packet[DNS].qd is not None:
        try:
            qname = packet[DNS].qd.qname.decode(errors="replace")
            out.append(Color.blue("    DNS") + f"  query: {qname}")
        except Exception:
            pass

    if show_payload and packet.haslayer(Raw):
        payload = bytes(packet[Raw].load)
        if payload:
            out.append("    Payload:")
            out.append(hexdump(payload))

    return "\n".join(out)


def make_handler(show_payload, save_list):
    def handler(packet):
        stats.update(packet)
        if save_list is not None:
            save_list.append(packet)
        print(describe_packet(packet, show_payload=show_payload))
    return handler


def print_summary_and_exit(save_path):
    print(stats.summary())
    if save_path and captured_packets:
        wrpcap(save_path, captured_packets)
        print(Color.green(f"\n[+] Saved {len(captured_packets)} packets to {save_path}"))
    sys.exit(0)


def analyze_pcap(path, show_payload):
    print(Color.bold(f"[*] Reading packets from {path} ..."))
    packets = rdpcap(path)
    for pkt in packets:
        stats.update(pkt)
        print(describe_packet(pkt, show_payload=show_payload))
    print(stats.summary())


def main():
    parser = argparse.ArgumentParser(
        description="NightShade Sniffer - a Scapy-based packet capture/analysis tool"
    )
    parser.add_argument("-i", "--iface", default=None,
                         help="Network interface to sniff on (default: scapy's default)")
    parser.add_argument("-f", "--filter", default=None,
                         help='BPF filter string, e.g. "tcp port 80" or "udp or icmp"')
    parser.add_argument("-c", "--count", type=int, default=0,
                         help="Number of packets to capture (0 = infinite, stop with Ctrl+C)")
    parser.add_argument("-o", "--output", default=None,
                         help="Save captured packets to this .pcap file on exit")
    parser.add_argument("--payload", action="store_true",
                         help="Show hex+ascii dump of raw payload data")
    parser.add_argument("--read", default=None,
                         help="Analyze an existing .pcap file instead of live capture")
    parser.add_argument("--no-color", action="store_true",
                         help="Disable colored output")

    args = parser.parse_args()

    if args.no_color:
        Color.enabled = False

    if args.read:
        analyze_pcap(args.read, args.payload)
        return

    save_list = [] if args.output else None
    global captured_packets
    captured_packets = save_list if save_list is not None else []

    def sigint_handler(sig, frame):
        print_summary_and_exit(args.output)

    signal.signal(signal.SIGINT, sigint_handler)

    print(Color.bold("[*] NightShade Sniffer starting..."))
    print(f"    Interface : {args.iface or '(default)'}")
    print(f"    Filter    : {args.filter or '(none)'}")
    print(f"    Count     : {args.count or 'unlimited'}")
    print("    Press Ctrl+C to stop and see summary.\n")

    handler = make_handler(args.payload, captured_packets)

    try:
        sniff(
            iface=args.iface,
            filter=args.filter,
            prn=handler,
            store=False,
            count=args.count if args.count > 0 else 0,
        )
    except PermissionError:
        print(Color.red("[!] Permission denied. Raw packet capture requires root."))
        print("    Try: sudo python sniffer.py ...")
        sys.exit(1)
    except OSError as e:
        print(Color.red(f"[!] OS error: {e}"))
        print("    Check that the interface name is correct (e.g. eth0, wlan0, en0).")
        sys.exit(1)

    # If count was reached (not Ctrl+C), print summary here too
    print_summary_and_exit(args.output)


if __name__ == "__main__":
    main()
