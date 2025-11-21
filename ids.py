#!/usr/bin/env python3
"""
IDS - Intrusion Detection System (packet sniffer + detectors)

Features:
- Port scan detection (threshold-based)
- TCP scan pattern detection (NULL, FIN, XMAS, SYN-only)
- DDoS/high-traffic detection
- Event logging (alerts + raw packets)
- Console real-time alerts

Run as administrator/root. Uses scapy for packet capture.
"""
from __future__ import annotations

import json
import logging
import os
import platform
import subprocess
import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Deque, Dict, List, Tuple

try:
    from scapy.all import sniff, IP, TCP, Raw
except Exception as e:
    print("Scapy is required. Install with: pip install -r requirements.txt")
    raise

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")
LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
ALERTS_LOG = os.path.join(LOG_DIR, "alerts.log")
PACKETS_LOG = os.path.join(LOG_DIR, "packets.log")


def ensure_logs():
    os.makedirs(LOG_DIR, exist_ok=True)


class IDSConfig:
    def __init__(self, path: str = CONFIG_PATH):
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        self.portscan_threshold = cfg.get("portscan_threshold", 10)
        self.portscan_window = cfg.get("portscan_window", 5)
        self.ddos_threshold = cfg.get("ddos_threshold", 100)
        self.ddos_window = cfg.get("ddos_window", 5)
        self.log_level = cfg.get("log_level", "INFO")
        self.auto_block = cfg.get("auto_block", False)
        self.block_method = cfg.get("block_method", "iptables")


class IDS:
    """Intrusion Detection System core class."""

    def __init__(self, config: IDSConfig):
        ensure_logs()
        self.cfg = config

        # Setup logging
        logging.basicConfig(level=getattr(logging, self.cfg.log_level.upper(), logging.INFO))
        self.alert_logger = logging.getLogger("alerts")
        a_handler = logging.FileHandler(ALERTS_LOG)
        a_handler.setFormatter(logging.Formatter('%(asctime)s - %(message)s'))
        self.alert_logger.addHandler(a_handler)

        self.packet_logger = logging.getLogger("packets")
        p_handler = logging.FileHandler(PACKETS_LOG)
        p_handler.setFormatter(logging.Formatter('%(asctime)s - %(message)s'))
        self.packet_logger.addHandler(p_handler)

        # Activity trackers
        # port_activity[src_ip] = deque of (timestamp, dst_port)
        self.port_activity: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        # ddos_activity[src_ip] = deque of timestamps
        self.ddos_activity: Dict[str, Deque[float]] = defaultdict(deque)

        # lock for thread safety
        self.lock = threading.Lock()

    def alert(self, msg: str):
        """Log an alert to file and print to console."""
        print("[ALERT]", msg)
        self.alert_logger.warning(msg)
        if self.cfg.auto_block:
            # Attempt auto-block in background to avoid blocking sniff loop
            threading.Thread(target=self.auto_block_attacker, args=(msg,), daemon=True).start()

    def auto_block_attacker(self, msg: str):
        # parse IP in msg simple heuristic
        import re

        m = re.search(r"(\d+\.\d+\.\d+\.\d+)", msg)
        if not m:
            return
        ip = m.group(1)
        try:
            # Try both package-relative and script-relative imports
            try:
                from utils.blocker import block_ip
            except Exception:
                from .utils.blocker import block_ip

            block_ip(ip, method=self.cfg.block_method)
            self.alert_logger.info(f"Auto-blocked {ip} using {self.cfg.block_method}")
        except Exception as e:
            self.alert_logger.error(f"Failed to auto-block {ip}: {e}")

    def log_packet(self, pkt) -> None:
        # Minimal packet info
        try:
            src = pkt[IP].src if IP in pkt else "-"
            dst = pkt[IP].dst if IP in pkt else "-"
            proto = pkt.sprintf("%IP.proto%")
            summary = f"{src} -> {dst} proto={proto} len={len(pkt)}"
            self.packet_logger.info(summary)
        except Exception:
            self.packet_logger.info(repr(pkt))

    def handle_tcp(self, pkt) -> None:
        ts = time.time()
        src = pkt[IP].src
        dst = pkt[IP].dst
        sport = int(pkt[TCP].sport)
        dport = int(pkt[TCP].dport)
        flags = int(pkt[TCP].flags)

        # Log raw packet
        self.log_packet(pkt)

        with self.lock:
            # Update port activity
            self.port_activity[src].append((ts, dport))
            # prune old
            window = self.cfg.portscan_window
            while self.port_activity[src] and (ts - self.port_activity[src][0][0]) > window:
                self.port_activity[src].popleft()

            # Check unique ports
            unique_ports = {p for (_t, p) in self.port_activity[src]}
            if len(unique_ports) >= self.cfg.portscan_threshold:
                self.alert(f"Port scan detected from {src} -> {len(unique_ports)} ports in {window}s")

            # Update ddos activity
            self.ddos_activity[src].append(ts)
            ddw = self.cfg.ddos_window
            while self.ddos_activity[src] and (ts - self.ddos_activity[src][0]) > ddw:
                self.ddos_activity[src].popleft()
            if len(self.ddos_activity[src]) >= self.cfg.ddos_threshold:
                self.alert(f"High traffic/DDoS suspected from {src}: {len(self.ddos_activity[src])} packets in {ddw}s")

        # Detect TCP scan types using flag bits
        # Flag bits: FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10, URG=0x20
        FIN = 0x01
        SYN = 0x02
        PSH = 0x08
        URG = 0x20

        if flags == 0:
            self.alert(f"NULL scan detected from {src} to {dst}:{dport}")
        elif flags & FIN and not (flags & (SYN | PSH | URG | 0x10)) and flags == FIN:
            self.alert(f"FIN scan detected from {src} to {dst}:{dport}")
        elif flags == (FIN | PSH | URG):
            self.alert(f"XMAS scan detected from {src} to {dst}:{dport}")
        elif flags == SYN:
            # SYN only -> possible half-open
            self.alert(f"SYN (half-open) packet from {src} to {dst}:{dport}")

    def packet_callback(self, pkt) -> None:
        """Main packet callback for scapy sniff."""
        try:
            if IP in pkt and TCP in pkt:
                self.handle_tcp(pkt)
            else:
                # log other packets
                self.log_packet(pkt)
        except Exception as e:
            logging.exception("Error handling packet: %s", e)

    def start(self, iface: str = None, count: int = 0) -> None:
        """Start sniffing. iface optional."""
        print("Starting IDS sniffing. Requires elevated privileges.")
        sniff(prn=self.packet_callback, store=0, iface=iface, count=count)


def main():
    cfg = IDSConfig()
    ids = IDS(cfg)
    try:
        ids.start()
    except KeyboardInterrupt:
        print("Stopping IDS")


if __name__ == "__main__":
    main()
from scapy.all import sniff, TCP, IP
from collections import defaultdict
import time

# ---------- Data Structures ----------
port_scan_tracker = defaultdict(list)
traffic_counter = defaultdict(list)
LOG_FILE = "ids_logs.txt"

# ---------- Logging Function ----------
def log_alert(message):
    with open(LOG_FILE, "a") as f:
        f.write(f"{time.ctime()} - {message}\n")
    print("[ALERT] ", message)

# ---------- Detection Functions ----------
def detect_port_scan(ip, dport):
    current_time = time.time()
    port_scan_tracker[ip].append((dport, current_time))

    # Keep last 5 seconds record
    port_scan_tracker[ip] = [
        (p, t) for p, t in port_scan_tracker[ip] if current_time - t < 5
    ]

    if len(port_scan_tracker[ip]) > 10:  # threshold
        log_alert(f"Possible PORT SCAN detected from {ip}")

def detect_ddos(ip):
    current_time = time.time()
    traffic_counter[ip].append(current_time)

    # Keep last 5 seconds record
    traffic_counter[ip] = [
        t for t in traffic_counter[ip] if current_time - t < 5
    ]

    if len(traffic_counter[ip]) > 100:  # threshold
        log_alert(f"High traffic detected from {ip} - possible DDoS or brute-force!")

def detect_tcp_flags(packet, ip):
    flags = packet[TCP].flags

    if flags == 0:
        log_alert(f"NULL Scan detected from {ip}")

    elif flags == 1:  # FIN
        log_alert(f"FIN Scan detected from {ip}")

    elif flags == 41:  # FIN+PSH+URG (XMAS)
        log_alert(f"XMAS Scan detected from {ip}")

# ---------- Packet Handler ----------
def packet_callback(packet):
    if IP in packet:
        src_ip = packet[IP].src

        detect_ddos(src_ip)

        if TCP in packet:
            dport = packet[TCP].dport
            detect_port_scan(src_ip, dport)
            detect_tcp_flags(packet, src_ip)

# ---------- Start IDS ----------
print("🔍 Starting Intrusion Detection System...")
print("Monitoring network traffic... Press CTRL+C to stop.\n")

sniff(prn=packet_callback, store=False)
