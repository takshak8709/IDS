# IDS - Simple Intrusion Detection System

This repository contains a lightweight, configurable Intrusion Detection System (IDS) built with Python and Scapy. It detects common network reconnaissance and attack patterns like port scans, TCP NULL/FIN/XMAS/SYN scans, and high-rate traffic (DDoS). It logs alerts and raw packet summaries and offers optional features such as a Flask dashboard and auto-blocking.

**Project layout**

- `ids.py` - Core IDS implementation and packet handlers (sniffing via scapy).
- `config.json` - Thresholds and runtime options.
- `requirements.txt` - Python dependencies.
- `dashboard.py` - Optional Flask web dashboard and API (`/alerts`).
- `utils/blocker.py` - Auto-block helper (iptables / Windows advfirewall).
- `services/ids.service` - Example `systemd` service file for Linux.
- `logs/alerts.log` - Alerts (created at runtime).
- `logs/packets.log` - Packet summaries (created at runtime).

Requirements
- Python 3.8+
- Administrator/root privileges for packet capture and blocking
- `pip install -r requirements.txt`

Installation and usage

1. Install dependencies:

```powershell
pip install -r requirements.txt
```

2. Configure thresholds in `config.json` if desired.

3. Run the IDS (requires elevated privileges):

Windows (PowerShell as Admin):

```powershell
python ids.py
```

Linux / macOS (sudo):

```bash
sudo python3 ids.py
```

Run as a service (Linux systemd)

Place `ids.py` under `/opt/ids/` (or update `ExecStart` path) and copy `services/ids.service` to `/etc/systemd/system/ids.service`:

```bash
sudo cp services/ids.service /etc/systemd/system/ids.service
sudo systemctl daemon-reload
sudo systemctl enable --now ids.service
```

Capture interfaces

- Ethernet / WiFi: pass interface name to `ids.start(iface='eth0')` or set up capture on default interface.
- Monitor mode (Linux): put the WiFi interface into monitor mode (e.g., `sudo ip link set wlan0 down; sudo iwconfig wlan0 mode monitor; sudo ip link set wlan0 up`) then run IDS on that interface.

Notes about privileges

- Scapy requires root/Administrator to sniff packets. On Windows, installNpcap (WinPcap replacement) and run PowerShell as Admin.

Auto-blocking

- Enabled via `config.json` `auto_block: true` and `block_method` set to `iptables` (Linux) or `windows` (Windows). Auto-blocking uses `utils/blocker.py`.

Web dashboard

Run the optional dashboard:

```bash
python dashboard.py
```

It serves a simple UI at `http://0.0.0.0:5000/` and an API at `http://0.0.0.0:5000/alerts`.

Testing

Use `nmap` and `hping3` from a different host on the same network to test the IDS:

- Port scan: `nmap -sS <target>`
- XMAS scan: `nmap -sX <target>`
- NULL scan: `nmap -sN <target>`
- SYN flood: `hping3 --flood <target>`

Security and improvements

- This is a lightweight, educational IDS. For production you should harden logging, add authentication to the dashboard, persist events to a robust datastore, and perform regular updates.
- Consider adding ML-based anomaly detection (collect flows, featurize, train clustering/autoencoder models) to detect stealthy attacks.

License

Open for learning and internal use. Adapt and improve for production deployments.
