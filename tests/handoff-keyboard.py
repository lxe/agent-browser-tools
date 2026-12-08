#!/usr/bin/env python3
"""Browser test: the phone verify view crops/zooms to the focused field when the on-screen keyboard opens.

A tiny header-adding proxy stands in for `tailscale serve`; the keyboard is emulated by shrinking the viewport.
"""
import sys, json, subprocess, time, secrets
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "handoff" / "fixtures"))
from harness import Harness, free_port, LOGIN

import socket, threading, re as _re
def start_proxy(target_port, login, base):
    srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(20)
    def pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d: break
                b.sendall(d)
        except OSError: pass
        finally:
            for s in (a, b):
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass
    def handle(c):
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = c.recv(65536)
            if not d: return
            buf += d
        head, rest = buf.split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        out = [lines[0]]
        upgrade = False
        for l in lines[1:]:
            k = l.split(":", 1)[0].lower()
            if k in ("host", "tailscale-user-login", "connection"):
                if k == "connection" and "upgrade" in l.lower(): upgrade = True; out.append(l)
                continue
            if k == "origin": out.append("Origin: " + base); continue
            out.append(l)
        out.append("Host: 127.0.0.1:%d" % target_port); out.append("Tailscale-User-Login: " + login)
        if not upgrade: out.append("Connection: close")
        u = socket.create_connection(("127.0.0.1", target_port))
        u.sendall(("\r\n".join(out) + "\r\n\r\n").encode() + rest)
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        pipe(u, c)
    def loop():
        while True:
            c, _ = srv.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]
h = Harness(relay_port=free_port(), label="kbd")
import tempfile
OUT = tempfile.mkdtemp(prefix="abh-kbd-") + "/"
try:
    h.start()
    s = h.new_session(h.site + "/login/plain?page=kbd", viewport=(430, 840))
    r, o, e, rc = h.finish(h.cli(s, "verify", "--session", s, "--no-wait"))
    phone = "abh-phone-" + secrets.token_hex(3); h.sessions.append(phone)
    hdr = json.dumps({"Tailscale-User-Login": LOGIN})
    def pab(*c, check=True, show=False):
        argv = [h.ab_bin, "--config", str(h.config), "--profile", str(h.root/"profile-phone"), "--no-auto-connect",
                "--headers", hdr, "--session", phone, "--json", *c]
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60, env=h.env)
        d=json.loads(p.stdout or "{}")
        return d
    def R(*c):
        d=pab(*c); return (d.get("data") or {}).get("result", d.get("error"))
    pport = start_proxy(h.relay_port, LOGIN, h.base)
    purl = r["url"].replace(":%d/" % h.relay_port, ":%d/" % pport)
    pab("open", purl).get("success")
    pab("set", "viewport", "430", "840")
    time.sleep(2.5)
    pab("screenshot", OUT + "kbd-before.png")
    # tap the Password field area: find it from the phone canvas -> use eval to read canvas size
    # click canvas near middle (email field ~ y 110 on page => fraction)
    box = R("eval", "JSON.stringify(document.getElementById('view').getBoundingClientRect())")
    b = json.loads(box)
    # page password field is roughly at page y=165; canvas shows 430x840 page
    sx = b["left"] + b["width"]*0.4; sy = b["top"] + b["height"]*(165/840)
    pab("mouse", "move", str(sx), str(sy)); pab("mouse", "down"); pab("mouse", "up")
    time.sleep(0.5)
    pab("set", "viewport", "430", "480")   # simulate keyboard opening
    time.sleep(1.2)
    after = json.loads(R("eval", "JSON.stringify({w:document.getElementById('view').width,h:document.getElementById('view').height,vh:visualViewport.height})"))
    assert after["w"] == 430 and after["h"] < 840 and after["h"] > 300, after
    pab("screenshot", OUT + "kbd-after.png")
    pab("set", "viewport", "430", "840"); time.sleep(1)
    restored = json.loads(R("eval", "JSON.stringify({w:document.getElementById('view').width,h:document.getElementById('view').height})"))
    assert restored == {"w": 430, "h": 840}, restored
    print(json.dumps({"ok": True, "passed": ["phone:keyboard-crop-zoom"]}))
finally:
    h.stop(); h.cleanup()
