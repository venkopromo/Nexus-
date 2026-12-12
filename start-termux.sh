#!/data/data/com.termux/files/usr/bin/bash
set -e
echo "=== NEXUS NETOPS 5.0 Termux Launcher ==="
if ! command -v python >/dev/null 2>&1; then
  echo "[*] Инсталиране на Python..."
  pkg update -y && pkg install -y python
fi
if ! command -v nmap >/dev/null 2>&1; then
  echo "[*] Инсталиране на Nmap..."
  pkg install -y nmap
fi
echo "[*] Стартиране на NEXUS Agent на http://127.0.0.1:8787 ..."
python nexus-agent.py
