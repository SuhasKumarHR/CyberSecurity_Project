# Task 1: Scan Your Local Network for Open Ports

Cyber Security Internship — Elevate Labs (MSME, Govt. of India)

## Objective
Discover which devices are alive on the local network and which TCP ports
are open on them, to understand how exposed the network is.

## What this project does
`port_scanner.py` automates the whole workflow from the task guide:
1. Detects your local `/24` subnet automatically (or you can pass one in).
2. Runs an **Nmap TCP SYN scan** (`-sS`) across that subnet.
3. Parses Nmap's output to list every live host and its open ports.
4. Looks up the **service name** running on each port (e.g. `http`, `ssh`, `smb`).
5. Flags ports from a small "commonly risky" list (FTP, Telnet, SMB, RDP, etc.)
   with a one-line reason why they're worth securing.
6. Saves the results as both `scan_results.txt` and `scan_results.html`.

## Tools used
- **Nmap** — does the actual port scanning.
- **Python 3** (standard library only — no extra packages to install).
- **Wireshark** (optional) — for inspecting the raw packets a scan generates;
  not required to run the script.

## Setup
1. Install Nmap:
   - Windows/Mac: https://nmap.org/download.html
   - Linux: `sudo apt install nmap`
2. Clone this repo and `cd` into it. No `pip install` needed.

## Usage
```bash
# Scan your own local subnet automatically (recommended: run with sudo
# so Nmap can do a fast SYN scan instead of a full TCP connect)
sudo python3 port_scanner.py

# Or scan a specific range
sudo python3 port_scanner.py 192.168.1.0/24
```
Without `sudo`, the script still works but automatically switches to a
`-sT` (TCP connect) scan, since a raw SYN scan needs root/admin privileges.

**Only scan networks you own or have permission to scan.**

## Example output
```
[*] Running: nmap -sS -oX - 192.168.1.0/24
[+] Scan complete. 3 live host(s) found.
[+] Reports saved: scan_results.txt, scan_results.html
```
`scan_results.txt` excerpt:
```
Host: 192.168.1.1
  Port 80/tcp open  http
  Port 443/tcp open  https

Host: 192.168.1.15
  Port 445/tcp open  microsoft-ds  [RISK: SMB - major ransomware/worm target (e.g. WannaCry)]
```
`scan_results.html` shows the same data as a formatted table.

## Concepts explained

**Open port** — a port on which a service is actively listening for
connections. It doesn't mean the machine is vulnerable by itself, but it
does mean there's a reachable entry point an attacker could probe.

**TCP SYN scan (`-sS`)** — Nmap sends a TCP SYN packet (the first step of
the normal 3-way handshake) to a port. If it gets a SYN-ACK back, the port
is open, and Nmap sends a RST instead of completing the handshake. Because
a full connection is never established, this is faster and stealthier than
a full connect scan — but it needs raw-socket access, hence the `sudo`/admin
requirement.

**TCP vs UDP scanning** — TCP scanning relies on the handshake described
above, so results are reliable. UDP has no handshake: Nmap sends a UDP
packet and only knows a port is closed if it gets an ICMP "port
unreachable" reply; no reply is ambiguous (open or filtered), which makes
UDP scans slower and less certain.

**Securing open ports** — close/disable services you don't need, restrict
access with a firewall (allow only trusted IPs), keep services patched,
and put anything sensitive behind a VPN rather than exposing it directly.

**Firewall's role** — a firewall filters traffic by port/IP/protocol,
so it can block access to an open port from the outside world even while
the service itself keeps running locally.

**Why attackers port-scan** — it's the reconnaissance step: it tells them
which services are running and which of those might be outdated or
misconfigured, so they know where to focus the actual attack.

**Wireshark's role** — Nmap tells you *which* ports are open; Wireshark
lets you capture and inspect the actual packets (e.g. the SYN/SYN-ACK/RST
exchange) so you can see and verify *how* the scan works at the packet level.

## Key concepts
Port scanning, TCP SYN scan, IP ranges, network reconnaissance, open ports,
network security basics.

## Files in this repo
- `port_scanner.py` — the scanner script
- `README.md` — this file
- `scan_results.txt` / `scan_results.html` — generated after you run a scan
  (add your own after running it on your network; not included here since
  results are specific to each network)
