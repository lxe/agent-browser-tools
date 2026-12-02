"""Shared harness for handoff live and fuzz tests.

Everything runs in isolation: a temp agent-browser socket dir, an explicit temp
config (replacing ~/.agent-browser/config.json for these commands), an explicit
temp --profile directory and --no-auto-connect, a unique session name, the
fixture server, and a relay instance on 127.0.0.1 with a test allowlist. Only
sessions created here are closed.
"""
import base64
import io
import json
import os
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HANDOFF = Path(__file__).resolve().parent.parent
LOGIN = "tester@handoff.test"


def find_chrome():
    env = os.environ.get("AGENT_BROWSER_TEST_CHROME")
    if env:
        return env
    for path in (
        "/opt/google/chrome/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/google-chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    cfg_path = Path.home() / ".agent-browser" / "config.json"
    if cfg_path.is_file():
        try:
            exe = json.loads(cfg_path.read_text()).get("executablePath")
            if isinstance(exe, str) and os.path.isfile(exe) and os.access(exe, os.X_OK):
                return exe
        except (OSError, ValueError):
            pass
    for candidate in ("chromium", "chromium-browser", "google-chrome-stable", "google-chrome", "helium-browser"):
        found = shutil.which(candidate)
        if found:
            return found
    return None


CHROME = find_chrome()


def free_port(host="127.0.0.1"):
    with socket.socket() as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def port_in_use(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


class Harness:
    def __init__(self, relay_port=4850, label="live"):
        self.root = Path(tempfile.mkdtemp(prefix="abh-" + label + "-"))
        self.root.chmod(0o700)
        self.relay_port = relay_port
        self.sessions = []
        self.procs = []
        self.ab_bin = shutil.which("agent-browser") or "agent-browser"
        self.sock_dir = self.root / "sock"
        self.sock_dir.mkdir(mode=0o700)
        self.config = self.root / "ab-config.json"
        ab_cfg = {"headed": False}
        if CHROME:
            ab_cfg["executablePath"] = CHROME
        self.config.write_text(json.dumps(ab_cfg))
        self.config.chmod(0o600)
        self.env = os.environ.copy()
        for key in list(self.env):
            if key.startswith("AGENT_BROWSER_"):
                del self.env[key]
        self.env["AGENT_BROWSER_SOCKET_DIR"] = str(self.sock_dir)
        self.env["AGENT_BROWSER_HANDOFF_SOCKET"] = str(self.root / "run" / "control.sock")
        self.base = "http://127.0.0.1:" + str(relay_port)

    # ------------------------------------------------------------ processes
    def start(self):
        if port_in_use(self.relay_port):
            raise RuntimeError("port " + str(self.relay_port) + " is busy")
        fixture = subprocess.Popen([sys.executable, str(HANDOFF / "fixtures" / "serve.py")],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.procs.append(fixture)
        self.fixture_port = json.loads(fixture.stdout.readline())["port"]
        self.site = "http://127.0.0.1:" + str(self.fixture_port)
        self.other = "http://127.0.0.2:" + str(self.fixture_port)
        cfg_dir = self.root / "cfg"
        cfg_dir.mkdir(mode=0o700)
        (cfg_dir / "config.json").write_text(json.dumps({
            "allowed_logins": [LOGIN], "public_host": "127.0.0.1", "public_port": self.relay_port,
            "public_scheme": "http", "agent_browser_bin": self.ab_bin,
            "credential_manager_dir": str(HANDOFF.parent / "credential-manager"),
            "vault_root": str(self.root / "vault"),
        }))
        (cfg_dir / "config.json").chmod(0o600)
        self.relay_log = open(self.root / "relay.log", "w")
        relay = subprocess.Popen(
            [sys.executable, str(HANDOFF / "server.py"), "--port", str(self.relay_port),
             "--config", str(cfg_dir / "config.json"), "--runtime-dir", str(self.root / "run"),
             "--allow-loopback-http"],
            stdout=self.relay_log, stderr=subprocess.STDOUT, env=self.env)
        self.procs.append(relay)
        for _ in range(100):
            if (self.root / "run" / "control.sock").exists() and port_in_use(self.relay_port):
                break
            time.sleep(0.05)
        else:
            raise RuntimeError("relay did not start")
        return self

    def ab_args(self, session):
        return ["--config", str(self.config), "--profile", str(self.root / ("profile-" + session)),
                "--no-auto-connect"]

    def new_session(self, url, viewport=None):
        name = "abh-" + secrets.token_hex(4)
        self.sessions.append(name)
        self.ab(name, "open", url)
        if viewport:
            self.ab(name, "set", "viewport", *map(str, viewport))
        return name

    def ab(self, session, *command, check=True, timeout=60):
        argv = [self.ab_bin, *self.ab_args(session), "--session", session, "--json", *command]
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=self.env)
        try:
            result = json.loads(proc.stdout or "{}")
        except ValueError:
            result = {"success": False, "error": proc.stdout[-300:] + proc.stderr[-300:]}
        if check and not result.get("success"):
            raise RuntimeError("agent-browser " + " ".join(command[:2]) + ": " + str(result.get("error")))
        data = result.get("data") or {}
        if (data.get("lifecycle") or {}).get("relaunchedBrowser"):
            raise RuntimeError("unexpected relaunch")
        return data

    def eval(self, session, js):
        return self.ab(session, "eval", js).get("result")

    def ref_for(self, session, name, role=None):
        """Find an @ref from an interactive snapshot by accessible name."""
        snap = self.ab(session, "snapshot", "-i")
        refs = snap.get("refs") or {}
        for ref, info in refs.items():
            if info.get("name") == name and (role is None or info.get("role") == role):
                return "@" + ref
        raise RuntimeError("no ref named " + name + " in " + json.dumps(refs)[:400])

    def cli(self, session, *args):
        argv = [sys.executable, str(HANDOFF / "handoff-cli.py"), "--ab-args", shlex.join(self.ab_args(session)),
                *args]
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=self.env)
        self.procs.append(proc)
        return proc

    def link(self, proc, timeout=60):
        start = time.time()
        line = proc.stdout.readline().strip()
        if not line.startswith("http"):
            out, err = proc.communicate(timeout=10)
            raise RuntimeError("no link: " + line + out + err[-400:])
        if time.time() - start > timeout:
            raise RuntimeError("link timeout")
        return line

    def finish(self, proc, timeout=60):
        out, err = proc.communicate(timeout=timeout)
        lines = [l for l in out.splitlines() if l.strip()]
        return json.loads(lines[-1]), out, err, proc.returncode

    def results(self, page):
        with urllib.request.urlopen(self.site + "/results?page=" + page, timeout=10) as r:
            return json.loads(r.read())

    def wait_fields(self, page, expected, timeout=8):
        deadline = time.time() + timeout
        got = {}
        while time.time() < deadline:
            got = self.results(page).get("fields", {})
            if all(got.get(k) == v for k, v in expected.items()):
                return got
            time.sleep(0.1)
        return got

    def wait_event(self, page, kind, timeout=8):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for event in self.results(page).get("events", []):
                if event["kind"] == kind:
                    return event
            time.sleep(0.1)
        return None

    def stop(self):
        for name in self.sessions:
            try:
                self.ab(name, "close", check=False, timeout=30)
            except Exception:
                pass
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
        try:
            self.relay_log.close()
        except Exception:
            pass

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def scan_for(self, needles):
        """Return the places where any needle appears (logs, sockets dir files)."""
        hits = []
        for path in self.root.rglob("*"):
            if path.is_file() and "profile-" not in str(path) and "vault" not in path.parts:
                try:
                    data = path.read_bytes()
                except OSError:
                    continue
                for needle in needles:
                    if needle.encode() in data:
                        hits.append(str(path))
        return hits


# ---------------------------------------------------------------- phone client

class Phone:
    """Programmatic stand-in for the phone page (same requests and mapping)."""

    def __init__(self, harness, link, login=LOGIN):
        self.h = harness
        self.rid, self.token = link.split("/h/")[1].split("#")
        self.login = login

    def headers(self, token=None, **extra):
        result = {"Tailscale-User-Login": self.login, "Origin": self.h.base,
                  "Content-Type": "application/json"}
        if token is not False:
            result["Authorization"] = "Bearer " + (token or self.token)
        result.update(extra)
        return result

    def get_page(self):
        req = urllib.request.Request(self.h.base + "/h/" + self.rid, headers={"Tailscale-User-Login": self.login})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()

    def post(self, action, body=None, token=None, **hdr):
        req = urllib.request.Request(self.h.base + "/api/h/" + self.rid + "/" + action,
                                     data=json.dumps(body or {}).encode(), method="POST",
                                     headers=self.headers(token, **hdr))
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    # ---- verification view
    def open_view(self):
        from websockets.sync.client import connect
        status, self.info = self.post("info")
        assert status == 200, (status, self.info)
        self.region = self.info["region"]
        self.ws = connect("ws://127.0.0.1:" + str(self.h.relay_port) + "/api/h/" + self.rid + "/ws",
                          subprotocols=["handoff.v1", "tok." + self.token], origin=self.h.base,
                          additional_headers={"Tailscale-User-Login": self.login}, open_timeout=10,
                          max_size=64 * 1024 * 1024)
        self.expanded = False
        self.frame = None
        self.frames = 0
        return self

    def next_frame(self, timeout=10):
        from PIL import Image
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(self.ws.recv(timeout=max(0.1, deadline - time.time())))
            if msg.get("type") == "ended":
                raise EOFError(msg.get("status"))
            if msg.get("type") != "frame":
                continue
            self.frame = Image.open(io.BytesIO(base64.b64decode(msg["data"]))).convert("RGB")
            self.meta = msg.get("metadata") or {}
            self.frames += 1
            self.ws.send(json.dumps({"type": "ack", "seq": msg["seq"]}))
            return self.frame
        raise TimeoutError("no frame")

    def fresh_frame(self, settle=0.4):
        time.sleep(settle)
        self.next_frame()
        try:
            while True:  # take the newest frame if more arrived
                self.next_frame(timeout=0.3)
        except TimeoutError:
            pass
        return self.frame

    def src(self):
        """Same crop as page.html srcRect()."""
        W, H = self.frame.size
        if self.expanded:
            return (0, 0, W, H)
        dw = self.meta.get("deviceWidth") or W
        dh = self.meta.get("deviceHeight") or H
        ps = self.meta.get("pageScaleFactor") or 1
        kx, ky = W / dw * ps, H / dh * ps
        r = self.region
        x = min(max(0, int(r["x"] * kx)), W - 1)
        y = min(max(0, int(r["y"] * ky)), H - 1)
        w = max(1, min(int(-(-r["width"] * kx // 1)), W - x))
        h = max(1, min(int(-(-r["height"] * ky // 1)), H - y))
        return (x, y, w, h)

    def to_page(self, fx, fy):
        """page.html toPage(): canvas fraction -> page CSS pixels."""
        x, y, w, h = self.src()
        W, H = self.frame.size
        dw = self.meta.get("deviceWidth") or W
        dh = self.meta.get("deviceHeight") or H
        ps = self.meta.get("pageScaleFactor") or 1
        ix, iy = x + fx * w, y + fy * h
        return round(ix * (dw / W) / ps), round(iy * (dh / H) / ps)

    def find_color(self, rgb, tolerance=48):
        """Locate a widget the way a person would: by looking at the visible view.

        Returns its centre as a canvas fraction, or None if not visible.
        """
        x0, y0, w, h = self.src()
        view = self.frame.crop((x0, y0, x0 + w, y0 + h))
        px = view.load()
        xs, ys = [], []
        step = 2
        for yy in range(0, h, step):
            for xx in range(0, w, step):
                r, g, b = px[xx, yy]
                if abs(r - rgb[0]) + abs(g - rgb[1]) + abs(b - rgb[2]) <= tolerance:
                    xs.append(xx)
                    ys.append(yy)
        if len(xs) < 6:
            return None
        xs.sort()
        ys.sort()
        cx = (xs[len(xs) // 10] + xs[-1 - len(xs) // 10]) / 2
        cy = (ys[len(ys) // 10] + ys[-1 - len(ys) // 10]) / 2
        return (cx + 0.5) / w, (cy + 0.5) / h, (xs[0] / w, ys[0] / h, xs[-1] / w, ys[-1] / h)

    def send(self, event):
        self.ws.send(json.dumps(event))

    def mouse(self, kind, fx, fy, **extra):
        x, y = self.to_page(fx, fy)
        self.send({"type": "input_mouse", "eventType": kind, "x": x, "y": y, **extra})
        return x, y

    def tap(self, fx, fy, hold=0.05):
        self.mouse("mouseMoved", fx, fy, buttons=0)
        point = self.mouse("mousePressed", fx, fy, button="left", buttons=1, clickCount=1)
        time.sleep(hold)
        self.mouse("mouseReleased", fx, fy, button="left", buttons=0, clickCount=1)
        return point

    def drag(self, start, end, steps=12, pause=0.02):
        self.mouse("mouseMoved", *start, buttons=0)
        self.mouse("mousePressed", *start, button="left", buttons=1, clickCount=1)
        for i in range(1, steps + 1):
            fx = start[0] + (end[0] - start[0]) * i / steps
            fy = start[1] + (end[1] - start[1]) * i / steps
            self.mouse("mouseMoved", fx, fy, button="left", buttons=1)
            time.sleep(pause)
        self.mouse("mouseReleased", *end, button="left", buttons=0, clickCount=1)

    def type(self, text):
        self.send({"type": "input_insert_text", "text": text})

    def key(self, name):
        self.send({"type": "input_keyboard", "eventType": "keyDown", "key": name, "code": name})
        self.send({"type": "input_keyboard", "eventType": "keyUp", "key": name, "code": name})

    def close_view(self):
        try:
            self.ws.close()
        except Exception:
            pass
