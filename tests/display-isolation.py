#!/usr/bin/env python3
"""Live test for the isolated off-screen display.

Starts a private headless sway on its own socket, launches a real headed browser inside it through the
`agent-browser-chrome` wrapper, and checks the window lives only there, uses a hardware GL renderer,
refuses to fall back to the desktop when the display cannot start, and that `enable`/`disable` only touch
executablePath/headed. If hyprctl exists, the desktop's windows/active window/monitors are compared
before and after. Skipped when sway or a Chrome binary is missing.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "handoff" / "fixtures"))
from harness import CHROME  # noqa: E402

DISPLAY = str(ROOT / "display" / "agent-browser-display.py")
WRAPPER = str(ROOT / "display" / "agent-browser-chrome")


def hypr_snapshot():
    if not shutil.which("hyprctl") or not os.environ.get("HYPRLAND_INSTANCE_SIGNATURE"):
        return None
    out = []
    for args in (["clients", "-j"], ["activewindow", "-j"], ["monitors", "-j"], ["workspaces", "-j"]):
        out.append(subprocess.run(["hyprctl", *args], capture_output=True, text=True, timeout=10).stdout)
    clients = json.loads(out[0])
    return (sorted((c["address"], c["class"], c["workspace"]["id"]) for c in clients),
            json.loads(out[1] or "{}").get("address"),
            sorted((m["name"], m["activeWorkspace"]["id"], m["focused"]) for m in json.loads(out[2])),
            sorted((w["id"], w["windows"]) for w in json.loads(out[3])))


def main():
    if not shutil.which("sway") or not CHROME:
        print(json.dumps({"ok": True, "skipped": "sway or chrome not available"}))
        return
    tmp = Path(tempfile.mkdtemp(prefix="abd-test-"))
    tmp.chmod(0o700)
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_BROWSER_")}
    env.update({
        "AGENT_BROWSER_DISPLAY_STATE_DIR": str(tmp / "state"),
        "AGENT_BROWSER_DISPLAY_BROWSER": CHROME,
        "AGENT_BROWSER_DISPLAY_BIN": DISPLAY,
        "XDG_CONFIG_HOME": str(tmp / "cfg"),
        "AGENT_BROWSER_SOCKET_DIR": str(tmp / "sock"),
    })
    (tmp / "sock").mkdir(mode=0o700)
    passed = []
    before = hypr_snapshot()

    def display(*args, check=True):
        proc = subprocess.run([sys.executable, DISPLAY, *args], capture_output=True, text=True, timeout=60, env=env)
        if check and proc.returncode != 0:
            raise AssertionError(f"display {args}: {proc.stdout}{proc.stderr}")
        return proc

    pointer_bin = tmp / "virtual-pointer"
    built = subprocess.run([str(ROOT / "display" / "build-virtual-pointer.sh"), str(pointer_bin)],
                           capture_output=True, text=True).returncode == 0
    if built:
        env["AGENT_BROWSER_DISPLAY_POINTER"] = str(pointer_bin)
    sock_cfg = tmp / "ab.json"
    sock_cfg.write_text(json.dumps({"headed": True, "executablePath": WRAPPER, "profile": str(tmp / "profile"),
                                    "args": "--window-size=1280,800"}))
    ab = [shutil.which("agent-browser"), "--config", str(sock_cfg), "--session", "iso", "--json"]
    try:
        # 1. Wrapper refuses to open on the desktop when the isolated display cannot start.
        bad_env = dict(env, AGENT_BROWSER_DISPLAY_SWAY="/nonexistent/sway", AGENT_BROWSER_DISPLAY_STATE_DIR=str(tmp / "nostate"))
        proc = subprocess.run([WRAPPER, "--version"], capture_output=True, text=True, timeout=60, env=bad_env)
        assert proc.returncode == 70 and "refusing to open on the desktop" in proc.stderr, (proc.returncode, proc.stderr)
        passed.append("wrapper:refuses-desktop-fallback")

        # 2. Real headed browser lands only in the isolated compositor.
        launch = subprocess.run([*ab, "open", "about:blank"], capture_output=True, text=True, timeout=90, env=env)
        assert json.loads(launch.stdout or "{}").get("success"), launch.stdout + launch.stderr
        time.sleep(1.5)
        status = json.loads(display("status").stdout)
        assert status["running"] and status["wayland_display"] != os.environ.get("WAYLAND_DISPLAY"), status
        assert any(w["app_id"] and "chrome" in w["app_id"].lower() for w in status["windows"]), status
        win = status["windows"][0]["rect"]
        assert win["width"] >= 1200 and win["width"] < status["width"] and win["height"] < status["height"], (win, status)
        passed.append("headed-window:isolated-only")

        # 3. Hardware GL renderer (not software) as a page sees it.
        ev = subprocess.run([*ab, "eval",
                             "(()=>{const g=document.createElement('canvas').getContext('webgl');const e=g&&g.getExtension('WEBGL_debug_renderer_info');"
                             "return [e?g.getParameter(e.UNMASKED_RENDERER_WEBGL):'none', navigator.userAgent].join(' | ')})()"],
                            capture_output=True, text=True, timeout=60, env=env)
        result = (json.loads(ev.stdout).get("data") or {}).get("result", "")
        assert "Headless" not in result and "SwiftShader" not in result, result
        passed.append("gl:" + result.split(" | ")[0][:60])

        # 3b. Natural input and geometry: a mouse exists and the window is not emulated.
        probe = subprocess.run([*ab, "eval",
                                "JSON.stringify({fine:matchMedia('(pointer:fine)').matches,hover:matchMedia('(hover:hover)').matches,"
                                "inner:[innerWidth,innerHeight],outer:[outerWidth,outerHeight],screen:[screen.width,screen.height]})"],
                               capture_output=True, text=True, timeout=60, env=env)
        geo = json.loads((json.loads(probe.stdout).get("data") or {}).get("result", "{}"))
        if built:
            assert status.get("pointer") is True, status
            assert geo["fine"] and geo["hover"], geo
        assert geo["outer"][0] <= geo["screen"][0] and geo["outer"][1] <= geo["screen"][1], geo
        assert geo["inner"][0] <= geo["outer"][0] and geo["inner"][1] <= geo["outer"][1], geo
        passed.append("natural:pointer+geometry" if built else "natural:geometry (pointer helper not built)")

        # 4. Screenshot of the isolated screen works.
        shot = json.loads(display("shot", str(tmp / "shot.png")).stdout)
        assert Path(shot["path"]).stat().st_size > 1000
        passed.append("grim:shot")

        # 5. enable/disable only touch executablePath/headed and keep everything else.
        cfg = tmp / "abcfg.json"
        cfg.write_text(json.dumps({"headed": False, "executablePath": CHROME, "args": "--keep-me", "session": "main"}))
        home_bin = Path.home() / ".local" / "bin"
        en = json.loads(display("enable", "--config", str(cfg)).stdout)
        after = json.loads(cfg.read_text())
        assert en["status"] == "enabled" and after["args"] == "--keep-me" and after["session"] == "main" and after["headed"] is True, after
        assert after["executablePath"] == str(home_bin / "agent-browser-chrome"), after
        saved = json.loads((tmp / "cfg" / "agent-browser-handoff" / "display.json").read_text())
        assert "width" not in saved and "height" not in saved, saved  # defaults must not be frozen into the file
        display("disable", "--config", str(cfg))
        restored = json.loads(cfg.read_text())
        assert restored == {"headed": False, "executablePath": CHROME, "args": "--keep-me", "session": "main"}, restored
        passed.append("enable-disable:roundtrip")
    finally:
        subprocess.run([*ab, "close"], capture_output=True, text=True, timeout=30, env=env)
        display("stop", check=False)
        time.sleep(1)
        subprocess.run(["pkill", "-f", str(tmp / "profile")], capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)
    after_snap = hypr_snapshot()
    if before is not None:
        assert before == after_snap, ("desktop changed", before, after_snap)
        passed.append("hyprland:unchanged")
    print(json.dumps({"ok": True, "passed": passed}, indent=2))


if __name__ == "__main__":
    main()
