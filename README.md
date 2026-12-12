# NEXUS NETOPS 5.0 (GitHub Pages + Local Python/Termux Agent)

## 1. Качване в GitHub Pages (уеб приложението)
Качи тези 5 файла в корена на новото си хранилище в GitHub:
- `index.html`
- `nexus-sw.js`
- `nexus-manifest.json`
- `nexus-icon-192.png`
- `nexus-icon-512.png`

Включи **Settings → Pages → Deploy from a branch (`main` / `root`)** и отвори директно адреса:
`https://<твоя-профил>.github.io/<името-на-репото>/`

В Chrome на телефона натисни **Инсталирай NEXUS 5.0 на телефона** (или *Add to Home screen*).

## 2. Стартиране на локалния агент (за Nmap и Wi-Fi устройства)

### Вариант А: На Android телефон с Termux
1. Инсталирай **Termux** (от F-Droid или GitHub).
2. Копирай `nexus-agent.py` (и по желание `start-termux.sh`) в Termux.
3. Изпълни:
```bash
pkg update && pkg install -y python nmap
python nexus-agent.py
```
4. В конзолата ще се покаже API токен (напр. `NX-4A9F12C0`).
5. Отвори NEXUS в GitHub Pages -> **Агент (⚡)** -> постави токена -> **Свържи и тествай**.

### Вариант Б: На лаптоп (Windows / Linux / macOS)
1. Инсталирай Python 3 (и по желание Nmap — ако нямаш Nmap, агентът автоматично ползва вградения Python TCP скенер).
2. Стартирай:
```bash
python nexus-agent.py
```
3. Ако искаш да го отваряш от телефона към лаптопа в същия Wi-Fi:
```bash
python nexus-agent.py --host 0.0.0.0
```
и отвори `http://<IP-на-лаптопа>:8787/` в браузъра на телефона.
