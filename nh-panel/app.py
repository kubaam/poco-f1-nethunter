#!/usr/bin/env python3
"""NetHunter Control Panel — a local web GUI for the Poco F1 internal-only arsenal.
Runs inside the Kali chroot, served on 0.0.0.0:8777. Open http://localhost:8777 in the
phone browser. Each action runs in a detached tmux session so long attacks keep running
and their output is viewable. No external deps beyond flask + tmux.
"""
import json
import os
import re
import shutil
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = 8777

# label -> command run inside a tmux session named by key
ACTIONS = {
    "wifi_scan":   ("Wi-Fi sken (interní)", "wscan wlan0"),
    "eviltwin":    ("Evil Twin (WPA2/WPA3)", "eviltwin \"$SSID\" \"$CH\""),
    "airgeddon":   ("airgeddon", "airgeddon"),
    "wifite":      ("wifite", "wifite"),
    "recon":       ("Recon LAN (nmap)", "nmap -sn $(ip route|awk '/default/{print $3}'|sed 's/[0-9]*$/0\\/24/')"),
    "bettercap":   ("Bettercap MITM", "bettercap"),
    "ble":         ("Bluetooth LE sken", "bettercap -eval 'ble.recon on'"),
    "monitor":     ("Monitor (ext adaptér)", "wmon"),
    "msf":         ("Metasploit", "msfconsole"),
}
SERVICES = ["apache2", "postgresql", "ssh", "dnsmasq", "bluetooth", "dbus"]


def sh(cmd, timeout=15):
    try:
        return subprocess.run(["bash", "-lc", cmd], capture_output=True, text=True,
                              timeout=timeout).stdout.strip()
    except Exception as e:  # noqa: BLE001 - surface any failure to the panel
        return f"err: {e}"


def tmux_run(key, cmd, env=None):
    e = ""
    if env:
        e = " ".join(f'{k}={json.dumps(v)}' for k, v in env.items()) + " "
    sh(f"tmux kill-session -t {key} 2>/dev/null; tmux new-session -d -s {key} '{e}{cmd}; exec bash'")
    return f"spustено v tmux session '{key}' (tmux attach -t {key})"


def status():
    svc = {s: bool(sh(f"pgrep -x {s if s!='ssh' else 'sshd'} >/dev/null && echo 1")) for s in SERVICES}
    sess = sh("tmux ls 2>/dev/null | cut -d: -f1").splitlines()
    ip = sh("ip -o -4 addr show wlan0 2>/dev/null | awk '{print $4}'")
    return {"services": svc, "sessions": sess, "wlan0": ip,
            "kernel": sh("uname -r"), "crypto": sh("getprop ro.crypto.state || echo n/a")}


PAGE = """<!doctype html><html><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>NetHunter Panel</title><style>
body{background:#0d1117;color:#c9d1d9;font-family:system-ui,sans-serif;margin:0;padding:1rem}
h1{color:#39d353;font-size:1.3rem}h2{color:#58a6ff;font-size:1rem;margin-top:1.5rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:.6rem}
button,input{font-size:1rem;padding:.7rem;border-radius:.5rem;border:1px solid #30363d}
button{background:#238636;color:#fff;border:0}button:active{background:#2ea043}
.s{background:#161b22;padding:.5rem;border-radius:.5rem;margin:.3rem 0;font-size:.85rem}
.up{color:#39d353}.down{color:#f85149}pre{background:#161b22;padding:.6rem;border-radius:.5rem;overflow:auto;max-height:40vh;font-size:.75rem}
input{background:#0d1117;color:#c9d1d9;width:48%}
</style></head><body>
<h1>⚡ NetHunter Panel — Poco F1</h1>
<div id=st class=s>…</div>
<h2>Evil Twin cíl</h2>
<input id=ssid placeholder="SSID"><input id=ch placeholder="kanál (6)">
<h2>Útoky</h2><div class=grid id=acts></div>
<h2>Výstup</h2><pre id=out>klikni na akci…</pre>
<script>
const A=__ACTIONS__;
async function refresh(){let r=await fetch('/status');let s=await r.json();
 document.getElementById('st').innerHTML='kernel '+s.kernel+' · crypto '+s.crypto+' · wlan0 '+(s.wlan0||'-')+'<br>'+
 Object.entries(s.services).map(([k,v])=>`<span class="${v?'up':'down'}">${v?'●':'○'} ${k}</span>`).join(' ')+
 '<br>tmux: '+(s.sessions.join(', ')||'-');}
function mk(){let g=document.getElementById('acts');for(const[k,l]of Object.entries(A)){
 let b=document.createElement('button');b.textContent=l;b.onclick=()=>run(k);g.appendChild(b);}}
async function run(k){let ssid=document.getElementById('ssid').value,ch=document.getElementById('ch').value||'6';
 let r=await fetch('/run?a='+k+'&ssid='+encodeURIComponent(ssid)+'&ch='+ch);
 document.getElementById('out').textContent=await r.text();refresh();}
mk();refresh();setInterval(refresh,4000);
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, code, body, ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            self._send(200, PAGE.replace("__ACTIONS__",
                       json.dumps({k: v[0] for k, v in ACTIONS.items()})))
        elif u.path == "/status":
            self._send(200, json.dumps(status()), "application/json")
        elif u.path == "/run":
            a = q.get("a", [""])[0]
            if a not in ACTIONS or not re.fullmatch(r"\w+", a):
                self._send(400, "bad action"); return
            _, cmd = ACTIONS[a]
            env = {"SSID": q.get("ssid", [""])[0], "CH": q.get("ch", ["6"])[0]}
            self._send(200, tmux_run(a, cmd, env), "text/plain")
        else:
            self._send(404, "not found")


if __name__ == "__main__":
    for b in ("tmux",):
        if not shutil.which(b):
            os.system("apt-get install -y tmux >/dev/null 2>&1")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
