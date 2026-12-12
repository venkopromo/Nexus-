#!/usr/bin/env python3
"""
NEXUS NETOPS 5.0 — Local Python / Termux Agent
Zero external dependencies (Python 3 standard library only).
Unlocks real Nmap / TCP port scanning, Wi-Fi LAN device discovery,
Traceroute, SSL Certificate Inspection, HTTP Security Headers Audit,
WHOIS / RDAP lookup, and Wake-on-LAN for NEXUS running on GitHub Pages.
"""

import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

VERSION = "5.0.0"
START_TIME = time.time()

# Built-in OUI MAC Vendor table (common home/mobile/IoT/network brands)
OUI_DB = {
    "00:0C:29": "VMware",
    "00:1A:11": "Google",
    "00:1B:63": "Apple",
    "00:25:9C": "Cisco-Linksys",
    "00:50:56": "VMware",
    "04:D9:F5": "ASUS",
    "08:00:27": "VirtualBox",
    "14:CC:20": "TP-Link",
    "18:D6:C7": "TP-Link",
    "1C:3B:F3": "TP-Link",
    "24:0A:C4": "Espressif (IoT)",
    "28:6C:07": "Xiaomi",
    "2C:F0:5D": "Micro-Star (MSI)",
    "30:AE:A4": "Espressif (IoT)",
    "34:CE:00": "Xiaomi",
    "3C:5A:B4": "Google",
    "40:B0:76": "ASUS",
    "44:D9:E7": "Ubiquiti",
    "48:2C:A0": "Xiaomi",
    "50:C7:BF": "TP-Link",
    "54:AF:97": "TP-Link",
    "58:D5:6E": "D-Link",
    "60:32:B1": "TP-Link",
    "64:70:02": "TP-Link",
    "68:FF:7B": "TP-Link",
    "70:4F:57": "TP-Link",
    "74:DA:38": "Edimax",
    "78:8A:20": "Ubiquiti",
    "7C:8B:CA": "TP-Link",
    "80:2A:A8": "Ubiquiti",
    "84:16:F9": "TP-Link",
    "88:36:6C": "EFM Networks",
    "90:9F:33": "EFM Networks",
    "98:DA:C4": "TP-Link",
    "A0:F3:C1": "TP-Link",
    "A4:2B:B0": "TP-Link",
    "AC:84:C6": "TP-Link",
    "B0:4E:26": "TP-Link",
    "B0:95:75": "TP-Link",
    "B8:27:EB": "Raspberry Pi",
    "BC:30:5B": "Dell",
    "C0:25:E9": "TP-Link",
    "C4:E9:84": "TP-Link",
    "C8:3A:35": "Tenda",
    "CC:2D:E0": "Routerboard (MikroTik)",
    "D4:6E:0E": "TP-Link",
    "D8:0D:17": "TP-Link",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "E8:94:F6": "TP-Link",
    "EC:08:6B": "TP-Link",
    "F0:9F:C2": "Ubiquiti",
    "F4:F2:6D": "TP-Link",
    "F8:1A:67": "TP-Link",
    "00:1E:C2": "Apple",
    "3C:22:FB": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "00:12:FB": "Samsung",
    "24:4B:03": "Samsung",
    "50:01:BB": "Samsung",
    "8C:F5:A3": "Samsung",
    "CC:07:AB": "Samsung",
    "00:E0:FC": "Huawei",
    "20:F3:A3": "Huawei",
    "48:46:FB": "Huawei / Honor",
    "70:8C:B6": "Huawei / Honor",
    "A4:99:47": "Huawei / Honor",
    "00:1B:21": "Intel",
    "3C:97:0E": "Lenovo",
    "54:EE:75": "Lenovo",
    "70:5A:0F": "HP",
    "00:80:77": "Brother Printer",
    "30:05:5C": "Brother Printer",
    "00:1E:8F": "Canon",
    "18:0C:AC": "Canon",
    "44:61:32": "Ecobee / Smart",
    "50:EC:50": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "9C:99:A0": "Xiaomi",
    "1C:77:F6": "OPPO",
    "38:29:5A": "OPPO",
    "A0:91:A2": "OPPO",
    "B4:EF:39": "Honor",
    "D8:C4:97": "Honor",
}

PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP",
    135: "MSRPC", 139: "NetBIOS", 143: "IMAP", 161: "SNMP",
    443: "HTTPS", 445: "SMB", 515: "LPD Printer", 554: "RTSP Camera",
    631: "IPP Printer", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1883: "MQTT IoT", 3000: "Dev/Web", 3306: "MySQL", 3389: "RDP",
    5000: "UPnP/Web", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    8787: "NEXUS Agent", 8888: "HTTP-Alt", 9000: "Admin/Web", 9100: "JetDirect Printer",
}

SCAN_PROFILES = {
    "quick": [21, 22, 23, 53, 80, 139, 443, 445, 554, 1883, 3306, 3389, 5000, 5900, 8080, 8443, 9100],
    "web": [80, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888, 9000],
    "iot": [22, 23, 53, 80, 443, 554, 631, 1883, 5000, 8080, 8883, 9100, 5555],
    "top50": [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 515, 554, 587, 631,
        993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2121, 3000, 3306, 3389, 4443,
        5000, 5060, 5432, 5555, 5900, 6379, 7000, 8000, 8008, 8080, 8081, 8443, 8787,
        8888, 9000, 9090, 9100, 9200, 27017, 32400
    ],
}


def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Неизвестен"
    norm = mac.upper().replace("-", ":")
    parts = norm.split(":")
    if len(parts) < 3:
        return "Неизвестен"
    prefix = ":".join(p.zfill(2) for p in parts[:3])
    if prefix in OUI_DB:
        return OUI_DB[prefix]
    try:
        first_byte = int(parts[0], 16)
        if first_byte & 2:
            return "Рандомизиран MAC (Телефон/Privacy)"
    except ValueError:
        pass
    return "Неизвестен производител"


def get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def guess_subnet(local_ip: str) -> str:
    try:
        net = ipaddress.ip_network(f"{local_ip}/24", strict=False)
        return str(net)
    except Exception:
        return "192.168.1.0/24"


def get_nmap_info():
    path = shutil.which("nmap")
    if not path:
        return False, None
    try:
        out = subprocess.check_output([path, "--version"], text=True, timeout=5, stderr=subprocess.STDOUT)
        first = out.strip().splitlines()[0] if out.strip() else "nmap"
        return True, first
    except Exception:
        return True, "nmap"


def read_arp_table() -> dict:
    """Returns {ip: mac} from OS ARP/neighbor cache."""
    table = {}
    commands = [["ip", "neigh"], ["arp", "-a"]]
    for cmd in commands:
        if not shutil.which(cmd[0]):
            continue
        try:
            out = subprocess.check_output(cmd, text=True, timeout=6, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                mac_m = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
                if ip_m and mac_m:
                    ip = ip_m.group(1)
                    mac = mac_m.group(1).upper().replace("-", ":")
                    if mac != "FF:FF:FF:FF:FF:FF" and mac != "00:00:00:00:00:00":
                        table[ip] = mac
            if table:
                break
        except Exception:
            continue
    return table


def ping_host(ip: str, timeout_s: float = 0.7) -> bool:
    is_win = platform.system().lower() == "windows"
    if is_win:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout_s * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s + 1.0)
        if res.returncode == 0:
            return True
    except Exception:
        pass
    # Fallback quick TCP probe on common local ports (useful when ICMP is blocked or restricted in Termux)
    for port in (80, 443, 22, 445, 8080, 62078):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.22)
        try:
            code = s.connect_ex((ip, port))
            # 0 = open, ECONNREFUSED (111 Linux / 10061 Win) also proves host is alive!
            if code in (0, 111, 10061, 61):
                return True
        except Exception:
            pass
        finally:
            s.close()
    return False


def resolve_hostname(ip: str) -> str:
    try:
        socket.setdefaulttimeout(0.6)
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return ""


def scan_lan(subnet_str: str = "") -> dict:
    local_ip = get_local_ip()
    if not subnet_str:
        subnet_str = guess_subnet(local_ip)
    try:
        net = ipaddress.ip_network(subnet_str, strict=False)
    except ValueError:
        return {"error": f"Невалидна подмрежа: {subnet_str}"}

    if net.num_addresses > 1024:
        return {"error": "Подмрежата е твърде голяма (макс. /22 = 1024 адреса). Използвай /24."}

    has_nmap, _ = get_nmap_info()
    alive_ips = set()
    nmap_macs = {}
    nmap_names = {}
    method = "python-sweep"

    if has_nmap:
        try:
            method = "nmap -sn"
            out = subprocess.check_output(
                ["nmap", "-sn", "-T4", str(net)],
                text=True,
                timeout=45,
                stderr=subprocess.STDOUT,
            )
            cur_ip = None
            for line in out.splitlines():
                m_report = re.search(r"Nmap scan report for (?:(.+?) \()?(\d{1,3}(?:\.\d{1,3}){3})\)?", line)
                if m_report:
                    cur_ip = m_report.group(2)
                    alive_ips.add(cur_ip)
                    if m_report.group(1):
                        nmap_names[cur_ip] = m_report.group(1).strip()
                m_mac = re.search(r"MAC Address:\s+([0-9A-F:]{17})\s*(?:\((.+?)\))?", line, re.I)
                if m_mac and cur_ip:
                    nmap_macs[cur_ip] = (m_mac.group(1).upper(), (m_mac.group(2) or "").strip())
        except Exception:
            has_nmap = False

    if not has_nmap or not alive_ips:
        method = "python-sweep+arp"
        hosts = [str(ip) for ip in net.hosts()]
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
            results = list(ex.map(lambda ip: (ip, ping_host(ip)), hosts))
        for ip, ok in results:
            if ok:
                alive_ips.add(ip)

    arp = read_arp_table()
    for ip in arp:
        try:
            if ipaddress.ip_address(ip) in net:
                alive_ips.add(ip)
        except ValueError:
            pass
    alive_ips.add(local_ip)

    devices = []
    sorted_ips = sorted(alive_ips, key=lambda x: ipaddress.ip_address(x))

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        hostnames = dict(ex.map(lambda ip: (ip, nmap_names.get(ip) or resolve_hostname(ip)), sorted_ips))

    for ip in sorted_ips:
        mac = ""
        vendor = ""
        if ip in nmap_macs:
            mac, vendor = nmap_macs[ip]
        if not mac and ip in arp:
            mac = arp[ip]
        if not vendor:
            vendor = lookup_vendor(mac) if mac else ("Това устройство (Агент)" if ip == local_ip else "Неизвестен")
        devices.append({
            "ip": ip,
            "mac": mac or "—",
            "vendor": vendor,
            "hostname": hostnames.get(ip) or ("this-device" if ip == local_ip else "—"),
            "is_self": ip == local_ip,
        })

    return {
        "subnet": str(net),
        "local_ip": local_ip,
        "method": method,
        "count": len(devices),
        "devices": devices,
    }


def grab_banner(host: str, port: int, timeout_s: float = 1.2) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect((host, port))
        if port in (80, 8080, 8000, 8888, 3000, 5000, 9000):
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        elif port in (443, 8443):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                ss.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
                data = ss.recv(512).decode("utf-8", errors="ignore")
                srv = re.search(r"Server:\s*(.+)", data, re.I)
                return srv.group(1).strip() if srv else (data.splitlines()[0] if data else "")
        data = s.recv(256).decode("utf-8", errors="ignore").strip()
        if data:
            srv = re.search(r"Server:\s*(.+)", data, re.I)
            if srv:
                return srv.group(1).strip()
            return data.splitlines()[0][:100]
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    return ""


def parse_ports(ports_spec: str, profile: str) -> list:
    if ports_spec:
        ports = set()
        for part in ports_spec.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                if a.isdigit() and b.isdigit():
                    start, end = max(1, int(a)), min(65535, int(b))
                    if end - start > 2000:
                        end = start + 2000
                    ports.update(range(start, end + 1))
            elif part.isdigit():
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
        if ports:
            return sorted(ports)
    return SCAN_PROFILES.get(profile, SCAN_PROFILES["quick"])


def scan_ports(target: str, profile: str = "quick", ports_spec: str = "", service_detect: bool = False) -> dict:
    clean = target.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean or not re.match(r"^[a-zA-Z0-9.\-:]+$", clean):
        return {"error": "Невалидна цел (IP или домейн)."}

    ports = parse_ports(ports_spec, profile)
    has_nmap, _ = get_nmap_info()
    t0 = time.time()

    if has_nmap:
        port_arg = ",".join(str(p) for p in ports)
        cmd = ["nmap", "-Pn", "-sT", "-T4", "--open", "-p", port_arg]
        if service_detect:
            cmd.extend(["-sV", "--version-light"])
        cmd.append(clean)
        try:
            out = subprocess.check_output(cmd, text=True, timeout=90, stderr=subprocess.STDOUT)
            open_ports = []
            for line in out.splitlines():
                m = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)$", line.strip())
                if m:
                    pnum = int(m.group(1))
                    open_ports.append({
                        "port": pnum,
                        "proto": m.group(2),
                        "service": m.group(3),
                        "banner": m.group(4).strip() or PORT_NAMES.get(pnum, ""),
                    })
            return {
                "target": clean,
                "engine": "nmap" + (" -sV" if service_detect else ""),
                "checked": len(ports),
                "duration_sec": round(time.time() - t0, 2),
                "open_ports": open_ports,
                "raw": out.strip(),
            }
        except Exception as e:
            # Fall back to Python scanner
            pass

    # Pure Python concurrent TCP scanner
    def probe(p):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.8)
        try:
            if s.connect_ex((clean, p)) == 0:
                banner = grab_banner(clean, p) if service_detect else ""
                return {"port": p, "proto": "tcp", "service": PORT_NAMES.get(p, "unknown"), "banner": banner}
        except Exception:
            pass
        finally:
            s.close()
        return None

    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for item in ex.map(probe, ports):
            if item:
                open_ports.append(item)

    open_ports.sort(key=lambda x: x["port"])
    return {
        "target": clean,
        "engine": "python-tcp" + ("+banner" if service_detect else ""),
        "checked": len(ports),
        "duration_sec": round(time.time() - t0, 2),
        "open_ports": open_ports,
    }


def run_traceroute(target: str) -> dict:
    clean = target.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean or not re.match(r"^[a-zA-Z0-9.\-]+$", clean):
        return {"error": "Невалиден хост."}
    is_win = platform.system().lower() == "windows"
    if is_win:
        cmd = ["tracert", "-d", "-h", "18", "-w", "1000", clean]
    elif shutil.which("traceroute"):
        cmd = ["traceroute", "-n", "-m", "18", "-w", "2", clean]
    elif shutil.which("tracepath"):
        cmd = ["tracepath", "-n", clean]
    else:
        return {"error": "Липсва traceroute/tracepath (в Termux: pkg install tracepath или traceroute)."}
    try:
        out = subprocess.check_output(cmd, text=True, timeout=45, stderr=subprocess.STDOUT)
        return {"target": clean, "output": out.strip()}
    except Exception as e:
        return {"error": f"Грешка при traceroute: {e}"}


def inspect_ssl(host: str, port: int = 443) -> dict:
    clean = host.strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    if not clean:
        return {"error": "Въведи домейн."}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((clean, port), timeout=7) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()

        def flatten(rdn):
            return {k: v for tup in rdn for k, v in tup}

        subj = flatten(cert.get("subject", []))
        iss = flatten(cert.get("issuer", []))
        not_after = cert.get("notAfter", "")
        not_before = cert.get("notBefore", "")
        days_left = None
        if not_after:
            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (exp - datetime.datetime.utcnow()).days
        sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:15]
        return {
            "host": clean,
            "port": port,
            "tls_version": version,
            "cipher": cipher[0] if cipher else "",
            "subject_cn": subj.get("commonName", ""),
            "issuer_org": iss.get("organizationName", iss.get("commonName", "")),
            "valid_from": not_before,
            "valid_to": not_after,
            "days_left": days_left,
            "sans": sans,
        }
    except Exception as e:
        return {"error": f"SSL грешка за {clean}: {e}"}


def audit_http_headers(url: str) -> dict:
    raw = url.strip()
    if not raw:
        return {"error": "Въведи URL."}
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    req = urllib.request.Request(raw, headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.status
            final_url = resp.geturl()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        status = e.code
        final_url = raw
        hdrs = {k.lower(): v for k, v in e.headers.items()}
    except Exception as e:
        return {"error": f"Неуспешна HTTP заявка: {e}"}

    checks = [
        ("strict-transport-security", "HSTS", 20),
        ("content-security-policy", "CSP", 25),
        ("x-frame-options", "X-Frame-Options", 15),
        ("x-content-type-options", "X-Content-Type-Options", 15),
        ("referrer-policy", "Referrer-Policy", 15),
        ("permissions-policy", "Permissions-Policy", 10),
    ]
    score = 0
    present = {}
    missing = []
    for key, label, pts in checks:
        if key in hdrs:
            score += pts
            present[label] = hdrs[key]
        else:
            missing.append(label)

    leaks = {}
    for lk in ("server", "x-powered-by", "x-aspnet-version"):
        if lk in hdrs:
            leaks[lk] = hdrs[lk]

    grade = "A+" if score >= 95 else "A" if score >= 80 else "B" if score >= 65 else "C" if score >= 45 else "D" if score >= 25 else "F"
    return {
        "url": final_url,
        "status": status,
        "score": score,
        "grade": grade,
        "present": present,
        "missing": missing,
        "server_leaks": leaks,
    }


def run_whois(query: str) -> dict:
    clean = query.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean:
        return {"error": "Въведи домейн или IP."}
    if shutil.which("whois"):
        try:
            out = subprocess.check_output(["whois", clean], text=True, timeout=15, stderr=subprocess.STDOUT)
            return {"query": clean, "source": "whois-cli", "output": out[:6000]}
        except Exception:
            pass
    # RDAP fallback
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean))
    rdap_url = f"https://rdap.org/ip/{clean}" if is_ip else f"https://rdap.org/domain/{clean}"
    try:
        req = urllib.request.Request(rdap_url, headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8", errors="ignore"))
        summary = {
            "handle": data.get("handle"),
            "name": data.get("ldhName") or data.get("name"),
            "status": data.get("status", []),
            "events": data.get("events", []),
            "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")],
        }
        return {"query": clean, "source": "rdap.org", "output": json.dumps(summary, indent=2, ensure_ascii=False)}
    except Exception as e:
        return {"error": f"RDAP/WHOIS грешка: {e}"}


def send_wol(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> dict:
    clean = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(clean) != 12:
        return {"error": "Невалиден MAC адрес (пример: AA:BB:CC:DD:EE:FF)."}
    try:
        mac_bytes = bytes.fromhex(clean)
        packet = b"\xff" * 6 + mac_bytes * 16
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(packet, (broadcast, port))
        return {"ok": True, "mac": ":".join(clean[i:i+2].upper() for i in range(0, 12, 2)), "broadcast": broadcast, "port": port}
    except Exception as e:
        return {"error": f"Грешка при Wake-on-LAN: {e}"}


class NexusHandler(BaseHTTPRequestHandler):
    token = ""
    static_dir = os.path.dirname(os.path.abspath(__file__))

    def log_message(self, fmt, *args):
        sys.stdout.write(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {fmt % args}\n")
        sys.stdout.flush()

    def _cors_headers(self):
        origin = self.headers.get("Origin") or "*"
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Nexus-Token")
        # Crucial for Chrome Private Network Access (HTTPS GitHub Pages -> http://127.0.0.1)
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        if not self.token:
            return True
        provided = self.headers.get("X-Nexus-Token", "").strip()
        if provided != self.token:
            self._send_json(401, {"error": "Невалиден или липсващ X-Nexus-Token."})
            return False
        return True

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 1024 * 256))
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors_headers()
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/status":
            if not self._check_auth():
                return
            local_ip = get_local_ip()
            has_nmap, nmap_ver = get_nmap_info()
            self._send_json(200, {
                "ok": True,
                "version": VERSION,
                "os": f"{platform.system()} {platform.release()}",
                "hostname": socket.gethostname(),
                "local_ip": local_ip,
                "subnet": guess_subnet(local_ip),
                "nmap_installed": has_nmap,
                "nmap_version": nmap_ver or "не е инсталиран (активен е Python скенер)",
                "python": platform.python_version(),
                "uptime_sec": int(time.time() - START_TIME),
            })
            return

        # Optional: serve local NEXUS UI directly if files are in the same folder
        if path in ("/", "/index.html", "/nexus-manifest.json", "/nexus-sw.js", "/nexus-icon-192.png", "/nexus-icon-512.png"):
            fname = "index.html" if path == "/" else path.lstrip("/")
            fpath = os.path.join(self.static_dir, fname)
            if os.path.isfile(fpath):
                ctype = (
                    "text/html; charset=utf-8" if fname.endswith(".html") else
                    "application/javascript; charset=utf-8" if fname.endswith(".js") else
                    "application/json; charset=utf-8" if fname.endswith(".json") else
                    "image/png"
                )
                with open(fpath, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self._cors_headers()
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

        self._send_json(404, {"error": "Неизвестен адрес."})

    def do_POST(self):
        if not self._check_auth():
            return
        path = urlparse(self.path).path
        body = self._read_json()

        if path == "/api/lan-scan":
            self._send_json(200, scan_lan(body.get("subnet", "")))
        elif path == "/api/nmap-scan":
            self._send_json(200, scan_ports(
                body.get("target", ""),
                body.get("profile", "quick"),
                body.get("ports", ""),
                bool(body.get("service_detect", False)),
            ))
        elif path == "/api/traceroute":
            self._send_json(200, run_traceroute(body.get("target", "")))
        elif path == "/api/ssl-inspect":
            self._send_json(200, inspect_ssl(body.get("host", ""), int(body.get("port", 443) or 443)))
        elif path == "/api/http-headers":
            self._send_json(200, audit_http_headers(body.get("url", "")))
        elif path == "/api/whois":
            self._send_json(200, run_whois(body.get("query", "")))
        elif path == "/api/wol":
            self._send_json(200, send_wol(body.get("mac", ""), body.get("broadcast", "255.255.255.255")))
        else:
            self._send_json(404, {"error": "Неизвестна API команда."})


def main():
    parser = argparse.ArgumentParser(description="NEXUS NETOPS 5.0 Local Agent")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1; use 0.0.0.0 for LAN)")
    parser.add_argument("--port", type=int, default=8787, help="Port (default: 8787)")
    parser.add_argument("--token", default="", help="Custom API token (auto-generated if omitted)")
    parser.add_argument("--no-auth", action="store_true", help="Disable token check (only for trusted localhost)")
    args = parser.parse_args()

    token = "" if args.no_auth else (args.token or f"NX-{secrets.token_hex(4).upper()}")
    NexusHandler.token = token

    has_nmap, nmap_ver = get_nmap_info()
    local_ip = get_local_ip()

    print("=" * 56)
    print(f"  NEXUS NETOPS AGENT v{VERSION}")
    print("=" * 56)
    print(f"  URL за NEXUS (GitHub Pages): http://{args.host}:{args.port}")
    if args.host == "0.0.0.0":
        print(f"  Локален LAN достъп:          http://{local_ip}:{args.port}/")
    print(f"  API Токен (X-Nexus-Token):   {token or 'ИЗКЛЮЧЕН (--no-auth)'}")
    print(f"  Локална мрежа:               {guess_subnet(local_ip)} (IP: {local_ip})")
    print(f"  Nmap статус:                 {nmap_ver if has_nmap else 'Няма nmap -> активен е Python скенер'}")
    print("=" * 56)
    print("  Остави този прозорец отворен докато ползваш NEXUS.")
    print("  Натисни Ctrl+C за спиране.\n")

    server = ThreadingHTTPServer((args.host, args.port), NexusHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[NEXUS Agent] Спрян.")
        server.server_close()


if __name__ == "__main__":
    main()
