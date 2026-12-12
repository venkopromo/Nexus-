#!/usr/bin/env python3
"""
NEXUS NETOPS 7.0 — Local Python / Termux Agent
Zero external Python dependencies (Python 3 standard library only).
Modules:
  - Tor IP & Country Switcher (SOCKS5 127.0.0.1:9050, ExitNodes by country, NEWNYM)
  - Passive Shodan InternetDB & CVE Scanner (0 packets sent to target)
  - Web OSINT Harvester (emails, phones, links, forms, JS/API endpoints; supports Tor routing)
  - ARP Spoofing / MITM Detector (detects duplicate MAC addresses / gateway anomalies)
  - Local Honeypot Trap (simulates SSH/HTTP/Telnet service, logs scanner IPs & payloads)
  - Real Nmap / TCP Port Scanner + Service Banners
  - Wi-Fi LAN Device Radar (ARP + Nmap/Python Sweep + OUI Vendor)
  - Subdomain Recon (crt.sh), GeoIP Tracker, Web Recon, SSL Inspector, Traceroute, WHOIS, WoL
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
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

VERSION = "7.0.0"
START_TIME = time.time()

OUI_DB = {
    "00:0C:29": "VMware", "00:1A:11": "Google", "00:1B:63": "Apple",
    "00:25:9C": "Cisco-Linksys", "00:50:56": "VMware", "04:D9:F5": "ASUS",
    "08:00:27": "VirtualBox", "14:CC:20": "TP-Link", "18:D6:C7": "TP-Link",
    "1C:3B:F3": "TP-Link", "24:0A:C4": "Espressif (IoT)", "28:6C:07": "Xiaomi",
    "2C:F0:5D": "MSI", "30:AE:A4": "Espressif (IoT)", "34:CE:00": "Xiaomi",
    "3C:5A:B4": "Google", "40:B0:76": "ASUS", "44:D9:E7": "Ubiquiti",
    "48:2C:A0": "Xiaomi", "50:C7:BF": "TP-Link", "54:AF:97": "TP-Link",
    "58:D5:6E": "D-Link", "60:32:B1": "TP-Link", "64:70:02": "TP-Link",
    "68:FF:7B": "TP-Link", "70:4F:57": "TP-Link", "74:DA:38": "Edimax",
    "78:8A:20": "Ubiquiti", "7C:8B:CA": "TP-Link", "80:2A:A8": "Ubiquiti",
    "84:16:F9": "TP-Link", "98:DA:C4": "TP-Link", "A0:F3:C1": "TP-Link",
    "A4:2B:B0": "TP-Link", "AC:84:C6": "TP-Link", "B0:4E:26": "TP-Link",
    "B0:95:75": "TP-Link", "B8:27:EB": "Raspberry Pi", "BC:30:5B": "Dell",
    "C0:25:E9": "TP-Link", "C4:E9:84": "TP-Link", "C8:3A:35": "Tenda",
    "CC:2D:E0": "MikroTik", "D4:6E:0E": "TP-Link", "D8:0D:17": "TP-Link",
    "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi", "E8:94:F6": "TP-Link",
    "EC:08:6B": "TP-Link", "F0:9F:C2": "Ubiquiti", "F4:F2:6D": "TP-Link",
    "F8:1A:67": "TP-Link", "00:1E:C2": "Apple", "3C:22:FB": "Apple",
    "A4:83:E7": "Apple", "F0:18:98": "Apple", "00:12:FB": "Samsung",
    "24:4B:03": "Samsung", "50:01:BB": "Samsung", "8C:F5:A3": "Samsung",
    "CC:07:AB": "Samsung", "00:E0:FC": "Huawei", "20:F3:A3": "Huawei",
    "48:46:FB": "Huawei / Honor", "70:8C:B6": "Huawei / Honor",
    "A4:99:47": "Huawei / Honor", "00:1B:21": "Intel", "3C:97:0E": "Lenovo",
    "54:EE:75": "Lenovo", "70:5A:0F": "HP", "00:80:77": "Brother Printer",
    "30:05:5C": "Brother Printer", "00:1E:8F": "Canon", "18:0C:AC": "Canon",
    "50:EC:50": "Xiaomi", "78:11:DC": "Xiaomi", "9C:99:A0": "Xiaomi",
    "1C:77:F6": "OPPO", "38:29:5A": "OPPO", "A0:91:A2": "OPPO",
    "B4:EF:39": "Honor", "D8:C4:97": "Honor",
}

PORT_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 123: "NTP", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 443: "HTTPS", 445: "SMB", 515: "LPD Printer",
    554: "RTSP Camera", 631: "IPP Printer", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1883: "MQTT IoT", 2222: "Honeypot/SSH-Alt", 3000: "Dev/Web",
    3306: "MySQL", 3389: "RDP", 5000: "UPnP/Web", 5353: "mDNS",
    5432: "PostgreSQL", 5555: "Android ADB", 5900: "VNC", 6379: "Redis",
    8000: "HTTP-Alt", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 8787: "NEXUS Agent",
    8888: "HTTP-Alt", 9000: "Admin/Web", 9050: "Tor SOCKS5", 9100: "JetDirect Printer",
}

SCAN_PROFILES = {
    "quick": [21, 22, 23, 53, 80, 139, 443, 445, 554, 1883, 3306, 3389, 5000, 5900, 8080, 8443, 9100],
    "web": [80, 443, 3000, 5000, 8000, 8080, 8081, 8443, 8888, 9000],
    "iot": [22, 23, 53, 80, 443, 554, 631, 1883, 5000, 8080, 8883, 9100, 5555],
    "top50": [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 515, 554, 587, 631,
        993, 995, 1080, 1433, 1521, 1723, 1883, 2049, 2121, 3000, 3306, 3389, 4443,
        5000, 5060, 5432, 5555, 5900, 6379, 7000, 8000, 8008, 8080, 8081, 8443, 8787,
        8888, 9000, 9050, 9090, 9100, 9200, 27017
    ],
}

ALLOWED_COUNTRIES = {
    "auto", "de", "nl", "ch", "us", "gb", "fr", "bg", "cz", "se", "ca", "jp", "at", "pl", "ro", "fi", "no", "sg"
}


# ===================== TOR IP / COUNTRY MANAGER =====================

class TorManager:
    def __init__(self, socks_port=9050, control_port=9051):
        self.socks_port = socks_port
        self.control_port = control_port
        self.proc = None
        self.country = "auto"
        self.data_dir = os.path.join(tempfile.gettempdir(), "nexus_tor_data")
        self.torrc_path = os.path.join(tempfile.gettempdir(), "nexus_torrc")

    def is_installed(self):
        return bool(shutil.which("tor"))

    def port_open(self, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.4)
        try:
            return s.connect_ex(("127.0.0.1", port)) == 0
        except Exception:
            return False
        finally:
            s.close()

    def is_running(self):
        if self.proc is not None and self.proc.poll() is None:
            return True
        return self.port_open(self.socks_port)

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=4)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None
        return {"ok": True, "running": self.is_running(), "message": "Tor процесът на агента е спрян."}

    def start(self, country="auto"):
        if not self.is_installed():
            return {"error": "Tor не е инсталиран. В Termux изпълни: pkg install -y tor"}
        cc = (country or "auto").strip().lower()
        if cc not in ALLOWED_COUNTRIES:
            cc = "auto"
        if self.proc is not None and self.proc.poll() is None:
            self.stop()
            time.sleep(0.4)

        os.makedirs(self.data_dir, exist_ok=True)
        lines = [
            f"SocksPort 127.0.0.1:{self.socks_port}",
            f"ControlPort 127.0.0.1:{self.control_port}",
            "CookieAuthentication 0",
            f"DataDirectory {self.data_dir}",
            "AvoidDiskWrites 1",
        ]
        if cc != "auto":
            lines.append(f"ExitNodes {{{cc}}}")
            lines.append("StrictNodes 1")

        with open(self.torrc_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

        self.country = cc
        try:
            self.proc = subprocess.Popen(["tor", "-f", self.torrc_path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except Exception as e:
            return {"error": f"Неуспешно стартиране на Tor: {e}"}

        deadline = time.time() + 22
        bootstrapped = False
        while time.time() < deadline:
            if self.proc.poll() is not None:
                rem = self.proc.stdout.read() if self.proc.stdout else ""
                return {"error": f"Tor спря неочаквано: {rem[-300:]}"}
            if self.port_open(self.socks_port):
                time.sleep(1.5)
                bootstrapped = True
                break
            time.sleep(0.5)

        info = self.check_tor_ip() if bootstrapped else {"error": "Tor още се свързва (изчакай 5 сек и натисни Сравни)."}
        return {
            "ok": bootstrapped,
            "running": self.is_running(),
            "country_requested": cc.upper(),
            "socks_proxy": f"socks5h://127.0.0.1:{self.socks_port}",
            "tor_ip": info,
        }

    def new_identity(self):
        if not self.port_open(self.control_port):
            return {"error": "Tor ControlPort (9051) не е активен. Стартирай Tor първо."}
        try:
            with socket.create_connection(("127.0.0.1", self.control_port), timeout=4) as s:
                s.sendall(b'AUTHENTICATE ""\r\nSIGNAL NEWNYM\r\nQUIT\r\n')
                resp = s.recv(512).decode("utf-8", errors="ignore")
            time.sleep(2.0)
            return {
                "ok": "250 OK" in resp,
                "country_requested": self.country.upper(),
                "tor_ip": self.check_tor_ip(),
                "control_reply": resp.strip(),
            }
        except Exception as e:
            return {"error": f"Грешка при NEWNYM: {e}"}

    def socks5_http_get(self, url: str, timeout: int = 18) -> tuple:
        if shutil.which("curl"):
            try:
                out = subprocess.check_output(
                    [
                        "curl", "-sS", "-L", "--max-time", str(timeout),
                        "--socks5-hostname", f"127.0.0.1:{self.socks_port}",
                        "-A", f"NEXUS-NetOps/{VERSION}", url,
                    ],
                    text=True, timeout=timeout + 2, stderr=subprocess.PIPE,
                )
                return 200, out
            except Exception:
                pass

        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port or (443 if scheme == "https" else 80)
        path = (parsed.path or "/") + (("?" + parsed.query) if parsed.query else "")

        sock = socket.create_connection(("127.0.0.1", self.socks_port), timeout=timeout)
        try:
            sock.sendall(b"\x05\x01\x00")
            if sock.recv(2) != b"\x05\x00":
                raise RuntimeError("SOCKS5 handshake неуспешен")
            host_b = host.encode("utf-8")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", port))
            rep = sock.recv(4)
            if len(rep) < 4 or rep[1] != 0:
                raise RuntimeError("Tor SOCKS5 отказа връзката")
            atyp = rep[3]
            if atyp == 1:
                sock.recv(4)
            elif atyp == 3:
                sock.recv(sock.recv(1)[0])
            elif atyp == 4:
                sock.recv(16)
            sock.recv(2)

            if scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)

            sock.sendall((
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NEXUS-NetOps/{VERSION}\r\n"
                f"Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
            ).encode("utf-8"))
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            raw = b"".join(chunks).decode("utf-8", errors="ignore")
            head, _, body = raw.partition("\r\n\r\n")
            m_code = re.search(r"HTTP/\S+\s+(\d+)", head)
            return (int(m_code.group(1)) if m_code else 200), body
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def check_tor_ip(self):
        if not self.port_open(self.socks_port):
            return {"error": "Tor не работи на порт 9050."}
        for url in ("https://ipwho.is/", "https://api.ipify.org?format=json"):
            try:
                _, body = self.socks5_http_get(url, timeout=16)
                js, je = body.find("{"), body.rfind("}")
                if js != -1 and je != -1:
                    d = json.loads(body[js:je + 1])
                    if d.get("ip"):
                        return {
                            "ip": d.get("ip"), "country": d.get("country", "—"),
                            "country_code": d.get("country_code", ""), "city": d.get("city", "—"),
                            "isp": (d.get("connection") or {}).get("isp", "Tor Exit Node"),
                            "asn": (d.get("connection") or {}).get("asn", ""),
                        }
            except Exception:
                continue
        return {"error": "Неуспешна проверка на Tor IP (изчакай 5 сек и опитай пак)."}

    def status(self):
        return {
            "installed": self.is_installed(), "running": self.is_running(),
            "country_requested": self.country.upper(),
            "socks_proxy": f"127.0.0.1:{self.socks_port}", "control_port": self.control_port,
        }


TOR = TorManager()


# ===================== LOCAL HONEYPOT TRAP =====================

class HoneypotTrap:
    """Listens on a non-privileged local port, simulates SSH/HTTP/Telnet banner, and logs intruders/scanners."""

    BANNERS = {
        "ssh": b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
        "http": b"HTTP/1.1 401 Unauthorized\r\nServer: Apache/2.4.52 (Ubuntu)\r\nWWW-Authenticate: Basic realm=\"Router Admin\"\r\nContent-Length: 12\r\n\r\nUnauthorized",
        "telnet": b"\r\nMikroTik v6.49 Login: ",
    }

    def __init__(self):
        self.running = False
        self.port = 2222
        self.mode = "ssh"
        self.sock = None
        self.thread = None
        self.logs = []
        self._lock = threading.Lock()

    def start(self, port: int = 2222, mode: str = "ssh"):
        port = int(port or 2222)
        if port < 1024 or port > 65535:
            return {"error": "Използвай порт между 1024 и 65535 (без root, напр. 2222, 8088, 2323)."}
        if mode not in self.BANNERS:
            mode = "ssh"
        if self.running:
            self.stop()

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
            s.listen(16)
            s.settimeout(1.0)
        except Exception as e:
            return {"error": f"Не може да се отвори порт {port}: {e}"}

        self.sock = s
        self.port = port
        self.mode = mode
        self.running = True
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        return self.status()

    def _handle_client(self, conn, addr):
        ip, rport = addr[0], addr[1]
        payload = ""
        try:
            conn.settimeout(2.5)
            if self.mode in ("ssh", "telnet"):
                conn.sendall(self.BANNERS[self.mode])
            data = conn.recv(512)
            if data:
                payload = data.decode("utf-8", errors="replace").strip()[:200]
            if self.mode == "http":
                conn.sendall(self.BANNERS["http"])
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass
        entry = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "date": datetime.datetime.now().strftime("%Y-%m-%d"),
            "ip": ip,
            "remote_port": rport,
            "trap_port": self.port,
            "mode": self.mode.upper(),
            "payload": payload or "(само сканиране на порт / без данни)",
        }
        with self._lock:
            self.logs.insert(0, entry)
            self.logs = self.logs[:100]

    def _loop(self):
        while self.running and self.sock:
            try:
                conn, addr = self.sock.accept()
                threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True).start()
            except socket.timeout:
                continue
            except Exception:
                break

    def stop(self):
        self.running = False
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
        return self.status()

    def clear_logs(self):
        with self._lock:
            self.logs = []
        return self.status()

    def status(self):
        with self._lock:
            logs_copy = list(self.logs)
        return {
            "ok": True,
            "running": self.running,
            "port": self.port,
            "mode": self.mode,
            "hits": len(logs_copy),
            "logs": logs_copy,
        }


HONEYPOT = HoneypotTrap()


# ===================== NEW v7.0 RECON & DEFENSE FUNCTIONS =====================

def passive_internetdb_scan(target: str) -> dict:
    """Zero-packet passive port, CPE, tag & CVE lookup via Shodan InternetDB."""
    clean = target.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean:
        return {"error": "Въведи IP или домейн."}
    ip = clean
    if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean):
        try:
            ip = socket.gethostbyname(clean)
        except Exception as e:
            return {"error": f"Не може да се резолвне домейнът {clean}: {e}"}
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.is_private or ip_obj.is_loopback:
            return {"error": f"{ip} е локално/частно IP. Пасивният InternetDB работи само за публични IP адреси и сайтове."}
    except ValueError:
        return {"error": f"Невалидно IP: {ip}"}

    url = f"https://internetdb.shodan.io/{ip}"
    req = urllib.request.Request(url, headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            d = json.loads(r.read().decode("utf-8", errors="ignore"))
        return {
            "query": clean,
            "ip": d.get("ip", ip),
            "ports": d.get("ports", []),
            "hostnames": d.get("hostnames", []),
            "cpes": d.get("cpes", []),
            "vulns": d.get("vulns", []),
            "tags": d.get("tags", []),
            "packets_sent_to_target": 0,
        }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {
                "query": clean, "ip": ip, "ports": [], "hostnames": [],
                "cpes": [], "vulns": [], "tags": [], "packets_sent_to_target": 0,
                "note": "Няма публично индексирани отворени портове за това IP в InternetDB.",
            }
        return {"error": f"InternetDB HTTP {e.code}"}
    except Exception as e:
        return {"error": f"Грешка при пасивната проверка: {e}"}


def osint_web_harvester(url: str, use_tor: bool = False) -> dict:
    """Extracts public emails, phones, forms, scripts, API paths, and meta tags from a URL (optionally via Tor)."""
    raw = url.strip()
    if not raw:
        return {"error": "Въведи URL адрес."}
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw

    via = "direct"
    try:
        if use_tor:
            if not TOR.is_running():
                return {"error": "Tor не е стартиран. Първо пусни Tor от таба IP / Tor (или махни отметката за Tor)."}
            via = "tor-socks5"
            status, html = TOR.socks5_http_get(raw, timeout=20)
        else:
            req = urllib.request.Request(raw, headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
            with urllib.request.urlopen(req, timeout=14) as r:
                status = r.status
                html = r.read(450000).decode("utf-8", errors="ignore")
    except Exception as e:
        return {"error": f"Неуспешно зареждане ({via}): {e}"}

    title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:140] if title_m else "—"

    emails = sorted(set(re.findall(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", html)))[:40]
    # Filter obvious image/file false positives like icon@2x.png
    emails = [e for e in emails if not re.search(r"\.(png|jpg|jpeg|gif|svg|webp|css|js)$", e, re.I)]

    phones = sorted(set(m.strip() for m in re.findall(r"(?:\+\d{1,3}[\s\-]?)?(?:\(?\d{2,4}\)?[\s\-]?){2,4}\d{2,4}", html) if len(re.sub(r"\D", "", m)) >= 9))[:20]

    links = sorted(set(re.findall(r'href=["\'](https?://[^"\'#\s]+)["\']', html, re.I)))[:40]
    scripts = sorted(set(re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)))[:30]
    api_paths = sorted(set(re.findall(r'["\'](/api/[a-zA-Z0-9/_\-?=&.]+)["\']', html, re.I)))[:25]
    forms = re.findall(r"<form[^>]*>", html, re.I)
    meta_gen = re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html, re.I)

    return {
        "url": raw,
        "via": via,
        "status": status,
        "title": title,
        "generator": meta_gen[0] if meta_gen else "—",
        "forms_count": len(forms),
        "emails": emails,
        "phones": phones,
        "api_paths": api_paths,
        "scripts": scripts,
        "external_links": links,
    }


def arp_mitm_guard() -> dict:
    """Checks OS ARP/neighbor table for duplicate MAC addresses (classic ARP spoofing / MITM indicator)."""
    arp = read_arp_table()
    mac_to_ips = {}
    for ip, mac in arp.items():
        mac_to_ips.setdefault(mac, []).append(ip)

    alerts = []
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            alerts.append({
                "severity": "HIGH",
                "mac": mac,
                "vendor": lookup_vendor(mac),
                "ips": sorted(ips),
                "reason": "Един и същ MAC адрес отговаря за множество IP адреси — възможен ARP Spoofing / MITM (или виртуален/мулти-IP рутер).",
            })

    gateway = ""
    if shutil.which("ip"):
        try:
            out = subprocess.check_output(["ip", "route"], text=True, timeout=4, stderr=subprocess.DEVNULL)
            m = re.search(r"default via (\d{1,3}(?:\.\d{1,3}){3})", out)
            if m:
                gateway = m.group(1)
        except Exception:
            pass

    entries = [
        {"ip": ip, "mac": mac, "vendor": lookup_vendor(mac), "is_gateway": ip == gateway}
        for ip, mac in sorted(arp.items())
    ]

    return {
        "ok": True,
        "local_ip": get_local_ip(),
        "gateway_ip": gateway or "незасечен",
        "gateway_mac": arp.get(gateway, "—") if gateway else "—",
        "arp_count": len(entries),
        "alerts": alerts,
        "status": "WARNING" if alerts else "CLEAN",
        "entries": entries,
    }


# ===================== CORE NETWORK & RECON HELPERS =====================

def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Неизвестен"
    parts = mac.upper().replace("-", ":").split(":")
    if len(parts) < 3:
        return "Неизвестен"
    prefix = ":".join(p.zfill(2) for p in parts[:3])
    if prefix in OUI_DB:
        return OUI_DB[prefix]
    try:
        if int(parts[0], 16) & 2:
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
        return str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
    except Exception:
        return "192.168.1.0/24"


def get_nmap_info():
    path = shutil.which("nmap")
    if not path:
        return False, None
    try:
        out = subprocess.check_output([path, "--version"], text=True, timeout=5, stderr=subprocess.STDOUT)
        return True, (out.strip().splitlines()[0] if out.strip() else "nmap")
    except Exception:
        return True, "nmap"


def read_arp_table() -> dict:
    table = {}
    for cmd in (["ip", "neigh"], ["arp", "-a"]):
        if not shutil.which(cmd[0]):
            continue
        try:
            out = subprocess.check_output(cmd, text=True, timeout=6, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                ip_m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                mac_m = re.search(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line)
                if ip_m and mac_m:
                    mac = mac_m.group(1).upper().replace("-", ":")
                    if mac not in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
                        table[ip_m.group(1)] = mac
            if table:
                break
        except Exception:
            continue
    return table


def ping_host(ip: str, timeout_s: float = 0.7) -> bool:
    is_win = platform.system().lower() == "windows"
    cmd = ["ping", "-n", "1", "-w", str(int(timeout_s * 1000)), ip] if is_win else ["ping", "-c", "1", "-W", "1", ip]
    try:
        if subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s + 1.0).returncode == 0:
            return True
    except Exception:
        pass
    for port in (80, 443, 22, 445, 8080, 62078):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.22)
        try:
            if s.connect_ex((ip, port)) in (0, 111, 10061, 61):
                return True
        except Exception:
            pass
        finally:
            s.close()
    return False


def resolve_hostname(ip: str) -> str:
    try:
        socket.setdefaulttimeout(0.6)
        return socket.gethostbyaddr(ip)[0]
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
        return {"error": "Подмрежата е твърде голяма (макс. /22). Използвай /24."}

    has_nmap, _ = get_nmap_info()
    alive_ips = set()
    nmap_macs, nmap_names = {}, {}
    method = "python-sweep+arp"

    if has_nmap:
        try:
            method = "nmap -sn"
            out = subprocess.check_output(["nmap", "-sn", "-T4", str(net)], text=True, timeout=45, stderr=subprocess.STDOUT)
            cur_ip = None
            for line in out.splitlines():
                mr = re.search(r"Nmap scan report for (?:(.+?) \()?(\d{1,3}(?:\.\d{1,3}){3})\)?", line)
                if mr:
                    cur_ip = mr.group(2)
                    alive_ips.add(cur_ip)
                    if mr.group(1):
                        nmap_names[cur_ip] = mr.group(1).strip()
                mm = re.search(r"MAC Address:\s+([0-9A-F:]{17})\s*(?:\((.+?)\))?", line, re.I)
                if mm and cur_ip:
                    nmap_macs[cur_ip] = (mm.group(1).upper(), (mm.group(2) or "").strip())
        except Exception:
            has_nmap = False

    if not has_nmap or not alive_ips:
        method = "python-sweep+arp"
        with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
            for ip, ok in ex.map(lambda i: (i, ping_host(i)), [str(x) for x in net.hosts()]):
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

    sorted_ips = sorted(alive_ips, key=lambda x: ipaddress.ip_address(x))
    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as ex:
        hostnames = dict(ex.map(lambda i: (i, nmap_names.get(i) or resolve_hostname(i)), sorted_ips))

    devices = []
    for ip in sorted_ips:
        mac, vendor = nmap_macs.get(ip, ("", ""))
        if not mac and ip in arp:
            mac = arp[ip]
        if not vendor:
            vendor = lookup_vendor(mac) if mac else ("Това устройство (Агент)" if ip == local_ip else "Неизвестен")
        devices.append({
            "ip": ip, "mac": mac or "—", "vendor": vendor,
            "hostname": hostnames.get(ip) or ("this-device" if ip == local_ip else "—"),
            "is_self": ip == local_ip,
        })

    return {"subnet": str(net), "local_ip": local_ip, "method": method, "count": len(devices), "devices": devices}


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
            return srv.group(1).strip() if srv else data.splitlines()[0][:100]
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
                    ports.update(range(start, min(end, start + 2000) + 1))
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
        cmd = ["nmap", "-Pn", "-sT", "-T4", "--open", "-p", ",".join(str(p) for p in ports)]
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
                        "port": pnum, "proto": m.group(2), "service": m.group(3),
                        "banner": m.group(4).strip() or PORT_NAMES.get(pnum, ""),
                    })
            return {
                "target": clean, "engine": "nmap" + (" -sV" if service_detect else ""),
                "checked": len(ports), "duration_sec": round(time.time() - t0, 2),
                "open_ports": open_ports,
            }
        except Exception:
            pass

    def probe(p):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.8)
        try:
            if s.connect_ex((clean, p)) == 0:
                return {"port": p, "proto": "tcp", "service": PORT_NAMES.get(p, "unknown"), "banner": grab_banner(clean, p) if service_detect else ""}
        except Exception:
            pass
        finally:
            s.close()
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        open_ports = sorted([x for x in ex.map(probe, ports) if x], key=lambda i: i["port"])
    return {
        "target": clean, "engine": "python-tcp" + ("+banner" if service_detect else ""),
        "checked": len(ports), "duration_sec": round(time.time() - t0, 2),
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
        return {"error": "Липсва traceroute/tracepath (в Termux: pkg install tracepath)."}
    try:
        return {"target": clean, "output": subprocess.check_output(cmd, text=True, timeout=45, stderr=subprocess.STDOUT).strip()}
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
                cert, cipher, version = ssock.getpeercert(), ssock.cipher(), ssock.version()
        flat = lambda rdn: {k: v for tup in rdn for k, v in tup}
        subj, iss = flat(cert.get("subject", [])), flat(cert.get("issuer", []))
        not_after = cert.get("notAfter", "")
        days_left = (datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z") - datetime.datetime.utcnow()).days if not_after else None
        return {
            "host": clean, "port": port, "tls_version": version,
            "cipher": cipher[0] if cipher else "", "subject_cn": subj.get("commonName", ""),
            "issuer_org": iss.get("organizationName", iss.get("commonName", "")),
            "valid_from": cert.get("notBefore", ""), "valid_to": not_after,
            "days_left": days_left,
            "sans": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:15],
        }
    except Exception as e:
        return {"error": f"SSL грешка: {e}"}


def audit_http_headers(url: str) -> dict:
    raw = url.strip()
    if not raw:
        return {"error": "Въведи URL."}
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    req = urllib.request.Request(raw, headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status, final_url = resp.status, resp.geturl()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            raw_cookies = resp.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        status, final_url = e.code, raw
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        raw_cookies = e.headers.get_all("Set-Cookie") or []
    except Exception as e:
        return {"error": f"Неуспешна HTTP заявка: {e}"}

    checks = [
        ("strict-transport-security", "HSTS", 20), ("content-security-policy", "CSP", 25),
        ("x-frame-options", "X-Frame-Options", 15), ("x-content-type-options", "X-Content-Type-Options", 15),
        ("referrer-policy", "Referrer-Policy", 15), ("permissions-policy", "Permissions-Policy", 10),
    ]
    score, present, missing = 0, {}, []
    for key, label, pts in checks:
        if key in hdrs:
            score += pts
            present[label] = hdrs[key]
        else:
            missing.append(label)

    leaks = {k: hdrs[k] for k in ("server", "x-powered-by", "x-aspnet-version", "via") if k in hdrs}
    tech = []
    srv_all = (hdrs.get("server", "") + " " + hdrs.get("x-powered-by", "")).lower()
    if "cloudflare" in srv_all or "cf-ray" in hdrs:
        tech.append("Cloudflare CDN/WAF")
    if "nginx" in srv_all:
        tech.append("Nginx")
    if "apache" in srv_all:
        tech.append("Apache")
    if "github" in srv_all:
        tech.append("GitHub Pages")
    if "php" in srv_all:
        tech.append("PHP")

    cookie_issues = []
    for ck in raw_cookies[:6]:
        name, low = ck.split("=", 1)[0].strip(), ck.lower()
        miss = [f for f in ("secure", "httponly", "samesite") if f not in low]
        if miss:
            cookie_issues.append(f"{name}: липсва {', '.join(miss)}")

    parsed = urlparse(final_url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    extras = {}
    for ep in ("/robots.txt", "/.well-known/security.txt"):
        try:
            with urllib.request.urlopen(urllib.request.Request(base + ep, headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"}), timeout=4) as rx:
                if rx.status == 200:
                    extras[ep] = rx.read(900).decode("utf-8", errors="ignore").strip()
        except Exception:
            pass

    grade = "A+" if score >= 95 else "A" if score >= 80 else "B" if score >= 65 else "C" if score >= 45 else "D" if score >= 25 else "F"
    return {
        "url": final_url, "status": status, "score": score, "grade": grade,
        "present": present, "missing": missing, "server_leaks": leaks,
        "tech": tech, "cookie_issues": cookie_issues, "extras": extras,
    }


def find_subdomains(domain: str) -> dict:
    clean = domain.strip().replace("https://", "").replace("http://", "").split("/")[0].lower()
    if not clean or "." not in clean:
        return {"error": "Въведи валиден домейн."}
    try:
        req = urllib.request.Request(f"https://crt.sh/?q=%25.{clean}&output=json", headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
        with urllib.request.urlopen(req, timeout=20) as r:
            rows = json.loads(r.read().decode("utf-8", errors="ignore"))
        subs = set()
        for row in rows:
            for item in str(row.get("name_value", "")).splitlines():
                item = item.strip().lower().lstrip("*.")
                if item.endswith("." + clean) or item == clean:
                    subs.add(item)
        ordered = sorted(subs)[:120]
        return {"domain": clean, "count": len(subs), "shown": len(ordered), "subdomains": ordered}
    except Exception as e:
        return {"error": f"crt.sh грешка: {e}"}


def geo_lookup(target: str) -> dict:
    clean = target.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean:
        return {"error": "Въведи IP или домейн."}
    ip = clean
    try:
        ip = socket.gethostbyname(clean)
    except Exception:
        pass
    try:
        req = urllib.request.Request(f"https://ipwho.is/{ip}", headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10) as r:
            d = json.loads(r.read().decode("utf-8", errors="ignore"))
        if d.get("success") is False:
            return {"error": d.get("message", "GeoIP грешка.")}
        return {
            "query": clean, "ip": d.get("ip", ip), "reverse_dns": resolve_hostname(ip) or "—",
            "country": d.get("country", "—"), "country_code": d.get("country_code", ""),
            "region": d.get("region", "—"), "city": d.get("city", "—"),
            "lat": d.get("latitude"), "lon": d.get("longitude"),
            "isp": (d.get("connection") or {}).get("isp", "—"),
            "org": (d.get("connection") or {}).get("org", "—"),
            "asn": (d.get("connection") or {}).get("asn", "—"),
            "timezone": (d.get("timezone") or {}).get("id", "—"),
        }
    except Exception as e:
        return {"error": f"GeoIP грешка: {e}"}


def run_whois(query: str) -> dict:
    clean = query.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if not clean:
        return {"error": "Въведи домейн или IP."}
    if shutil.which("whois"):
        try:
            return {"query": clean, "source": "whois-cli", "output": subprocess.check_output(["whois", clean], text=True, timeout=15, stderr=subprocess.STDOUT)[:6000]}
        except Exception:
            pass
    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean))
    rdap_url = f"https://rdap.org/ip/{clean}" if is_ip else f"https://rdap.org/domain/{clean}"
    try:
        req = urllib.request.Request(rdap_url, headers={"User-Agent": f"NEXUS-NetOps/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8", errors="ignore"))
        summary = {
            "handle": data.get("handle"), "name": data.get("ldhName") or data.get("name"),
            "status": data.get("status", []), "events": data.get("events", []),
            "nameservers": [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")],
        }
        return {"query": clean, "source": "rdap.org", "output": json.dumps(summary, indent=2, ensure_ascii=False)}
    except Exception as e:
        return {"error": f"RDAP/WHOIS грешка: {e}"}


def send_wol(mac: str, broadcast: str = "255.255.255.255", port: int = 9) -> dict:
    clean = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(clean) != 12:
        return {"error": "Невалиден MAC адрес."}
    try:
        packet = b"\xff" * 6 + bytes.fromhex(clean) * 16
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.sendto(packet, (broadcast, port))
        return {"ok": True, "mac": ":".join(clean[i:i+2].upper() for i in range(0, 12, 2)), "broadcast": broadcast, "port": port}
    except Exception as e:
        return {"error": f"Wake-on-LAN грешка: {e}"}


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
        if self.headers.get("X-Nexus-Token", "").strip() != self.token:
            self._send_json(401, {"error": "Невалиден или липсващ X-Nexus-Token."})
            return False
        return True

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(min(length, 1024 * 256)).decode("utf-8"))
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
                "ok": True, "version": VERSION,
                "os": f"{platform.system()} {platform.release()}",
                "hostname": socket.gethostname(),
                "local_ip": local_ip, "subnet": guess_subnet(local_ip),
                "nmap_installed": has_nmap, "nmap_version": nmap_ver or "Python TCP скенер",
                "tor": TOR.status(),
                "honeypot": {"running": HONEYPOT.running, "port": HONEYPOT.port, "mode": HONEYPOT.mode, "hits": len(HONEYPOT.logs)},
                "python": platform.python_version(),
                "uptime_sec": int(time.time() - START_TIME),
            })
            return

        if path == "/api/tor/status":
            if not self._check_auth():
                return
            st = TOR.status()
            if st["running"]:
                st["tor_ip"] = TOR.check_tor_ip()
            self._send_json(200, st)
            return

        if path == "/api/arp-guard":
            if not self._check_auth():
                return
            self._send_json(200, arp_mitm_guard())
            return

        if path == "/api/honeypot/logs":
            if not self._check_auth():
                return
            self._send_json(200, HONEYPOT.status())
            return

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
            self._send_json(200, scan_ports(body.get("target", ""), body.get("profile", "quick"), body.get("ports", ""), bool(body.get("service_detect", False))))
        elif path == "/api/passive-scan":
            self._send_json(200, passive_internetdb_scan(body.get("target", "")))
        elif path == "/api/osint-harvest":
            self._send_json(200, osint_web_harvester(body.get("url", ""), bool(body.get("use_tor", False))))
        elif path == "/api/honeypot/start":
            self._send_json(200, HONEYPOT.start(int(body.get("port", 2222) or 2222), body.get("mode", "ssh")))
        elif path == "/api/honeypot/stop":
            self._send_json(200, HONEYPOT.stop())
        elif path == "/api/honeypot/clear":
            self._send_json(200, HONEYPOT.clear_logs())
        elif path == "/api/traceroute":
            self._send_json(200, run_traceroute(body.get("target", "")))
        elif path == "/api/ssl-inspect":
            self._send_json(200, inspect_ssl(body.get("host", ""), int(body.get("port", 443) or 443)))
        elif path == "/api/http-headers":
            self._send_json(200, audit_http_headers(body.get("url", "")))
        elif path == "/api/subdomains":
            self._send_json(200, find_subdomains(body.get("domain", "")))
        elif path == "/api/geo":
            self._send_json(200, geo_lookup(body.get("target", "")))
        elif path == "/api/whois":
            self._send_json(200, run_whois(body.get("query", "")))
        elif path == "/api/wol":
            self._send_json(200, send_wol(body.get("mac", ""), body.get("broadcast", "255.255.255.255")))
        elif path == "/api/tor/start":
            self._send_json(200, TOR.start(body.get("country", "auto")))
        elif path == "/api/tor/newnym":
            self._send_json(200, TOR.new_identity())
        elif path == "/api/tor/stop":
            self._send_json(200, TOR.stop())
        elif path == "/api/tor/fetch":
            url = (body.get("url") or "").strip()
            if not re.match(r"^https?://", url, re.I):
                url = "https://" + url
            try:
                code, txt = TOR.socks5_http_get(url, timeout=18)
                self._send_json(200, {"ok": True, "url": url, "status": code, "preview": txt[:3000]})
            except Exception as e:
                self._send_json(200, {"error": f"Tor fetch грешка: {e}"})
        else:
            self._send_json(404, {"error": "Неизвестна API команда."})


def main():
    parser = argparse.ArgumentParser(description="NEXUS NETOPS 7.0 Local Agent")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8787, help="Port (default: 8787)")
    parser.add_argument("--token", default="", help="Custom permanent API token (e.g. --token NX-VENKO2026)")
    parser.add_argument("--no-auth", action="store_true", help="Disable token check")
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
    print(f"  API Токен (X-Nexus-Token):   {token or 'ИЗКЛЮЧЕН'}")
    print(f"  Локална мрежа:               {guess_subnet(local_ip)} (IP: {local_ip})")
    print(f"  Nmap статус:                 {nmap_ver if has_nmap else 'Python TCP скенер'}")
    print(f"  Tor статус:                  {'ИНСТАЛИРАН' if TOR.is_installed() else 'Не е инсталиран (pkg install -y tor)'}")
    print("=" * 56)
    print("  Модули v7.0: Passive CVE, Web OSINT, ARP Guard, Honeypot, Tor, Nmap")
    print("  Остави прозореца отворен докато ползваш NEXUS.\n")

    server = ThreadingHTTPServer((args.host, args.port), NexusHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        HONEYPOT.stop()
        TOR.stop()
        print("\n[NEXUS Agent] Спрян.")
        server.server_close()


if __name__ == "__main__":
    main()
