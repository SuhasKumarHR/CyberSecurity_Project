#!/usr/bin/env python3
"""
Task 1: Scan Your Local Network for Open Ports
Cyber Security Internship - Elevate Labs

What this does:
  1. Finds live hosts on the given subnet (default: your own /24).
  2. Uses Nmap to discover which TCP ports are open on each host.
  3. Looks up the service name for each open port and flags ports
     that are commonly considered risky if exposed.
  4. Saves the results as a plain-text log and a readable HTML report.

Usage:
  sudo python3 port_scanner.py                # auto-detect local /24 subnet
  sudo python3 port_scanner.py 192.168.1.0/24 # scan a specific range
  python3 port_scanner.py 192.168.1.0/24      # works without sudo too,
                                               # but falls back to a slower
                                               # TCP connect scan (-sT)
                                               # instead of SYN scan (-sS)
"""

import os
import socket
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime

# Common ports that are frequent attack targets when left open
RISKY_PORTS = {
    21: "FTP - often allows anonymous/unencrypted login",
    23: "Telnet - unencrypted remote login, easily sniffed",
    25: "SMTP - can be abused for spam relay if misconfigured",
    135: "MS RPC - common malware/worm target",
    139: "NetBIOS - legacy file sharing, info leakage risk",
    445: "SMB - major ransomware/worm target (e.g. WannaCry)",
    1433: "MSSQL - default DB port, brute-force target",
    3306: "MySQL - default DB port, brute-force target",
    3389: "RDP - frequent target for brute-force/ransomware",
    5900: "VNC - remote desktop, often weak/no auth",
}


def get_local_subnet():
    """Guess the /24 subnet of this machine's primary network interface."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
    finally:
        s.close()
    parts = ip.split(".")
    return f"{'.'.join(parts[:3])}.0/24", ip


def run_nmap(target):
    """Run an Nmap scan and return the XML output as a string."""
    scan_type = "-sS" if os.geteuid() == 0 else "-sT"  # SYN scan needs root
    print(f"[*] Running: nmap {scan_type} -oX - {target}")
    result = subprocess.run(
        ["nmap", scan_type, "-oX", "-", target],
        capture_output=True, text=True, check=True,
    )
    return result.stdout


def parse_results(xml_data):
    """Parse Nmap's XML output into [{ip, ports: [{port, service}]}]."""
    root = ET.fromstring(xml_data)
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        addr = host.find("address").get("addr")
        open_ports = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                if port.find("state").get("state") == "open":
                    portid = int(port.get("portid"))
                    service_el = port.find("service")
                    service = service_el.get("name") if service_el is not None else "unknown"
                    open_ports.append({"port": portid, "service": service})
        hosts.append({"ip": addr, "ports": open_ports})
    return hosts


def save_text_report(hosts, path):
    with open(path, "w") as f:
        f.write(f"Nmap Scan Report - {datetime.now()}\n")
        f.write("=" * 50 + "\n\n")
        for h in hosts:
            f.write(f"Host: {h['ip']}\n")
            if not h["ports"]:
                f.write("  No open ports found.\n\n")
                continue
            for p in h["ports"]:
                risk = RISKY_PORTS.get(p["port"])
                line = f"  Port {p['port']}/tcp open  {p['service']}"
                if risk:
                    line += f"  [RISK: {risk}]"
                f.write(line + "\n")
            f.write("\n")


def save_html_report(hosts, path):
    rows = ""
    for h in hosts:
        if not h["ports"]:
            rows += f"<tr><td>{h['ip']}</td><td colspan='3'>No open ports</td></tr>"
            continue
        for p in h["ports"]:
            risk = RISKY_PORTS.get(p["port"], "-")
            rows += (
                f"<tr><td>{h['ip']}</td><td>{p['port']}</td>"
                f"<td>{p['service']}</td><td>{risk}</td></tr>"
            )
    html = f"""<html><head><title>Network Scan Report</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 30px; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; }}
th {{ background: #2c3e50; color: white; }}
tr:nth-child(even) {{ background: #f2f2f2; }}
</style></head><body>
<h2>Local Network Scan Report</h2>
<p>Generated: {datetime.now()}</p>
<table>
<tr><th>IP Address</th><th>Port</th><th>Service</th><th>Risk Note</th></tr>
{rows}
</table>
</body></html>"""
    with open(path, "w") as f:
        f.write(html)


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else None
    if not target:
        target, my_ip = get_local_subnet()
        print(f"[*] No target given, using detected subnet: {target} (your IP: {my_ip})")

    try:
        xml_data = run_nmap(target)
    except FileNotFoundError:
        print("[!] Nmap is not installed. Get it from https://nmap.org/download.html")
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"[!] Nmap failed: {e.stderr}")
        sys.exit(1)

    hosts = parse_results(xml_data)
    save_text_report(hosts, "scan_results.txt")
    save_html_report(hosts, "scan_results.html")

    print(f"[+] Scan complete. {len(hosts)} live host(s) found.")
    print("[+] Reports saved: scan_results.txt, scan_results.html")


if __name__ == "__main__":
    main()
