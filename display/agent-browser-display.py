#!/usr/bin/env python3
"""Isolated off-screen display for headed agent browsers.

Runs a private, headless Wayland compositor (sway with the headless backend) on its own socket.
It has no keyboard, mouse, seat, or monitor attached, and your desktop compositor never learns it
exists, so a browser window inside it cannot appear on your screen, steal focus, or receive your
input. The browser is a normal headed Chrome/Chromium/Helium on the real GPU.

  agent-browser-display enable [--browser PATH]   point agent-browser at the isolated display
  agent-browser-display disable                   restore the previous agent-browser config
  agent-browser-display status                    show the compositor and its windows
  agent-browser-display shot [PATH]               screenshot the isolated screen (grim)
  agent-browser-display view [--port N] | --stop  VNC view/take-over on loopback (wayvnc)
  agent-browser-display stop                      stop the compositor

`enable` sets agent-browser's executablePath to `agent-browser-chrome`, a wrapper that starts the
compositor on demand and execs the real browser inside it. It never falls back to your desktop:
if the isolated display cannot start, the browser does not launch.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

STRIP_ENV = ("WAYLAND_DISPLAY", "DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE", "SWAYSOCK", "I3SOCK",
             "WAYLAND_SOCKET", "XDG_SESSION_ID")
SOCKET_RE = re.compile(r"wayland-\d+")
WRAPPER_NAME = "agent-browser-chrome"


def runtime_dir():
    return Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")


def state_dir():
    override = os.environ.get("AGENT_BROWSER_DISPLAY_STATE_DIR")
    return Path(override) if override else runtime_dir() / "agent-browser-display"


def config_path():
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "agent-browser-handoff" / "display.json"


def load_raw():
    """The user's saved settings only (no defaults), so new defaults are never frozen into the file."""
    try:
        data = json.loads(config_path().read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def load_cfg():
    cfg = load_raw()
    # A common desktop size, with a floating, non-maximized window: Chromium on Wayland reports shadow insets
    # in window.outerWidth/Height, so a window that fills the whole screen would look taller than the screen.
    cfg.setdefault("width", 1920)
    cfg.setdefault("height", 1080)
    cfg.setdefault("window_width", 1600)
    cfg.setdefault("window_height", 900)
    cfg.setdefault("idle_exit_seconds", 300)
    return cfg


def save_cfg(cfg):
    p = config_path()
    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    p.write_text(json.dumps(cfg, indent=2) + "\n")
    p.chmod(0o600)


def read_state():
    try:
        return json.loads((state_dir() / "state.json").read_text())
    except Exception:
        return None


def pid_is(pid, name):
    try:
        return name in Path(f"/proc/{int(pid)}/comm").read_text()
    except Exception:
        return False


def alive(state):
    if not state:
        return False
    return (pid_is(state.get("pid"), "sway")
            and (runtime_dir() / state.get("wayland_display", "x")).exists())


def sockets():
    try:
        return {p.name for p in runtime_dir().iterdir() if SOCKET_RE.fullmatch(p.name)}
    except OSError:
        return set()


def clean_env(extra=None):
    env = {k: v for k, v in os.environ.items() if k not in STRIP_ENV}
    env.update(extra or {})
    return env


def sway_bin():
    return os.environ.get("AGENT_BROWSER_DISPLAY_SWAY") or shutil.which("sway")


def swaymsg(state, *args):
    env = clean_env({"SWAYSOCK": state["swaysock"]})
    proc = subprocess.run(["swaymsg", *args], capture_output=True, text=True, timeout=10, env=env)
    return proc.stdout


def windows(state):
    try:
        tree = json.loads(swaymsg(state, "-t", "get_tree"))
    except Exception:
        return None
    out = []

    def walk(node):
        if node.get("pid") and (node.get("app_id") or node.get("window_properties")):
            out.append({"app_id": node.get("app_id"), "name": (node.get("name") or "")[:80], "pid": node["pid"],
                        "rect": node.get("rect"), "focused": node.get("focused")})
        for child in node.get("nodes", []) + node.get("floating_nodes", []):
            walk(child)

    walk(tree)
    return out


def pointer_bin():
    override = os.environ.get("AGENT_BROWSER_DISPLAY_POINTER")
    if override:
        return override if os.access(override, os.X_OK) else None
    default = Path.home() / ".local" / "share" / "agent-browser-display" / "virtual-pointer"
    return str(default) if os.access(default, os.X_OK) else None


def start_pointer(state, log):
    """Keep a virtual mouse on the private seat so the browser reports pointer: fine / hover: hover."""
    binary = pointer_bin()
    if not binary:
        return None
    return subprocess.Popen([binary, str(state["width"]), str(state["height"])],
                            env=clean_env({"WAYLAND_DISPLAY": state["wayland_display"]}),
                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)


def serve():
    cfg = load_cfg()
    sd = state_dir()
    sd.mkdir(mode=0o700, parents=True, exist_ok=True)
    if alive(read_state()):
        return 0
    sway = sway_bin()
    if not sway:
        print("sway not found (install sway)", file=sys.stderr)
        return 70
    conf = sd / "sway.conf"
    conf.write_text(
        f"output HEADLESS-1 resolution {int(cfg['width'])}x{int(cfg['height'])} position 0 0\n"
        "focus_follows_mouse no\ndefault_border none\n"
        f"for_window [app_id=\".*\"] floating enable, resize set {int(cfg['window_width'])} {int(cfg['window_height'])}, move position center\n")
    before = sockets()
    extra = {"WLR_BACKENDS": "headless", "WLR_LIBINPUT_NO_DEVICES": "1"}
    nodes = sorted(Path("/dev/dri").glob("renderD*")) if Path("/dev/dri").is_dir() else []
    if nodes:
        extra["WLR_RENDER_DRM_DEVICE"] = str(nodes[0])
    log = open(sd / "sway.log", "w")
    proc = subprocess.Popen([sway, "--unsupported-gpu", "-c", str(conf)], env=clean_env(extra),
                            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)

    def shutdown(*_):
        proc.terminate()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    deadline = time.monotonic() + 15
    display = swaysock = None
    while time.monotonic() < deadline and proc.poll() is None:
        new = sorted(sockets() - before)
        ipc = sorted(runtime_dir().glob(f"sway-ipc.*.{proc.pid}.sock"))
        if new and ipc:
            display, swaysock = new[0], str(ipc[0])
            break
        time.sleep(0.1)
    if not display:
        proc.terminate()
        print("isolated sway did not start; see " + str(sd / "sway.log"), file=sys.stderr)
        return 70
    state = {"pid": proc.pid, "wayland_display": display, "swaysock": swaysock,
             "width": int(cfg["width"]), "height": int(cfg["height"]), "started": int(time.time())}
    tmp = sd / "state.json.tmp"
    tmp.write_text(json.dumps(state))
    tmp.chmod(0o600)
    os.replace(tmp, sd / "state.json")
    idle_since = time.monotonic()
    pointer = start_pointer(state, log)
    try:
        while proc.poll() is None:
            time.sleep(3)
            if pointer is not None and pointer.poll() is not None:
                pointer = start_pointer(state, log)
            wins = windows(state)
            vnc = vnc_pid()
            if wins or vnc or wins is None:
                idle_since = time.monotonic()
            elif time.monotonic() - idle_since > float(cfg["idle_exit_seconds"]):
                proc.terminate()
    finally:
        if pointer is not None:
            pointer.terminate()
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            (sd / "state.json").unlink()
        except OSError:
            pass
    return 0


def ensure(timeout=20):
    state = read_state()
    if alive(state):
        return state
    sd = state_dir()
    sd.mkdir(mode=0o700, parents=True, exist_ok=True)
    log = open(sd / "serve.log", "a")
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "serve"], stdin=subprocess.DEVNULL,
                     stdout=log, stderr=subprocess.STDOUT, start_new_session=True, env=os.environ.copy())
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = read_state()
        if alive(state):
            return state
        time.sleep(0.15)
    return None


def cmd_chrome(args):
    """Exec the real browser inside the isolated display. Never falls back to the desktop."""
    cfg = load_cfg()
    real = os.environ.get("AGENT_BROWSER_DISPLAY_BROWSER") or cfg.get("browser")
    if not real or not os.access(real, os.X_OK):
        print("agent-browser-chrome: no real browser configured (run: agent-browser-display enable)", file=sys.stderr)
        return 70
    if Path(real).name == WRAPPER_NAME or Path(real).resolve() == Path(sys.argv[0]).resolve():
        print("agent-browser-chrome: configured browser points at the wrapper itself", file=sys.stderr)
        return 70
    state = ensure()
    if not state:
        print("agent-browser-chrome: isolated display unavailable; refusing to open on the desktop", file=sys.stderr)
        return 70
    env = clean_env({"WAYLAND_DISPLAY": state["wayland_display"]})
    argv = list(args)
    if not any(a.startswith("--ozone-platform") for a in argv):
        argv.append("--ozone-platform=wayland")
    os.execve(real, [real, *argv], env)


def cmd_status(_):
    state = read_state()
    ok = alive(state)
    out = {"running": ok}
    if ok:
        out.update({k: state[k] for k in ("pid", "wayland_display", "width", "height")})
        out["windows"] = windows(state)
        try:
            inputs = json.loads(swaymsg(state, "-t", "get_inputs") or "[]")
        except Exception:
            inputs = []
        out["pointer"] = any(i.get("type") == "pointer" for i in inputs)
        out["vnc"] = vnc_info()
    cfg = load_cfg()
    out["browser"] = cfg.get("browser")
    print(json.dumps(out, indent=2))
    return 0


def cmd_shot(args):
    state = ensure()
    if not state:
        print("isolated display unavailable", file=sys.stderr)
        return 70
    path = args.path or str(state_dir() / "shot.png")
    proc = subprocess.run(["grim", "-o", "HEADLESS-1", path], env=clean_env({"WAYLAND_DISPLAY": state["wayland_display"]}),
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        print("grim failed: " + proc.stderr.strip(), file=sys.stderr)
        return 1
    print(json.dumps({"status": "ok", "path": path}))
    return 0


def vnc_pid():
    try:
        pid = int((state_dir() / "wayvnc.pid").read_text())
    except Exception:
        return None
    return pid if pid_is(pid, "wayvnc") else None


def vnc_info():
    pid = vnc_pid()
    if not pid:
        return None
    try:
        return json.loads((state_dir() / "wayvnc.json").read_text())
    except Exception:
        return {"pid": pid}


def cmd_view(args):
    if args.stop:
        pid = vnc_pid()
        if pid:
            os.kill(pid, signal.SIGTERM)
        print(json.dumps({"status": "stopped"}))
        return 0
    if not shutil.which("wayvnc"):
        print("wayvnc not found (install wayvnc)", file=sys.stderr)
        return 70
    state = ensure()
    if not state:
        print("isolated display unavailable", file=sys.stderr)
        return 70
    info = vnc_info()
    if info and info.get("port"):
        print(json.dumps({"status": "running", **info}))
        return 0
    sd = state_dir()
    log = open(sd / "wayvnc.log", "w")
    proc = subprocess.Popen(["wayvnc", "-o", "HEADLESS-1", "127.0.0.1", str(args.port)],
                            env=clean_env({"WAYLAND_DISPLAY": state["wayland_display"]}),
                            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    time.sleep(1.2)
    if proc.poll() is not None:
        print("wayvnc failed; see " + str(sd / "wayvnc.log"), file=sys.stderr)
        return 1
    (sd / "wayvnc.pid").write_text(str(proc.pid))
    info = {"pid": proc.pid, "host": "127.0.0.1", "port": args.port, "url": f"vnc://127.0.0.1:{args.port}",
            "note": "loopback only, no authentication; do not expose without a password and TLS"}
    (sd / "wayvnc.json").write_text(json.dumps(info))
    print(json.dumps({"status": "started", **info}))
    return 0


def cmd_stop(_):
    state = read_state()
    pid = vnc_pid()
    if pid:
        os.kill(pid, signal.SIGTERM)
    if alive(state):
        os.kill(state["pid"], signal.SIGTERM)
    print(json.dumps({"status": "stopped"}))
    return 0


def ab_config_path(args):
    return Path(args.config).expanduser() if args.config else Path.home() / ".agent-browser" / "config.json"


def wrapper_path():
    return Path.home() / ".local" / "bin" / WRAPPER_NAME


def cmd_enable(args):
    cfg_file = ab_config_path(args)
    try:
        ab = json.loads(cfg_file.read_text())
    except Exception:
        ab = {}
    cfg = load_raw()
    wrapper = str(wrapper_path())
    current = ab.get("executablePath")
    if current != wrapper:
        cfg["previous"] = {"executablePath": current, "headed": ab.get("headed")}
    browser = args.browser or (current if current and current != wrapper else None) or cfg.get("browser") \
        or shutil.which("google-chrome") or shutil.which("chromium")
    if not browser or not os.access(browser, os.X_OK):
        print("could not determine the real browser; pass --browser /path/to/browser", file=sys.stderr)
        return 1
    if Path(browser).name == WRAPPER_NAME:
        print("--browser must be the real browser, not the wrapper", file=sys.stderr)
        return 1
    cfg["browser"] = browser
    save_cfg(cfg)
    if cfg_file.exists():
        backup = cfg_file.with_name(cfg_file.name + ".pre-isolated")
        if not backup.exists():
            shutil.copy2(cfg_file, backup)
    ab["executablePath"] = wrapper
    ab["headed"] = True
    cfg_file.parent.mkdir(parents=True, exist_ok=True)
    cfg_file.write_text(json.dumps(ab, indent=2) + "\n")
    print(json.dumps({"status": "enabled", "browser": browser, "wrapper": wrapper, "config": str(cfg_file),
                      "note": "all other agent-browser settings (args, profile, session) are unchanged"}))
    return 0


def cmd_disable(args):
    cfg_file = ab_config_path(args)
    cfg = load_raw()
    prev = cfg.get("previous") or {}
    try:
        ab = json.loads(cfg_file.read_text())
    except Exception:
        ab = {}
    for key in ("executablePath", "headed"):
        if prev.get(key) is None:
            ab.pop(key, None)
        else:
            ab[key] = prev[key]
    if not prev and cfg.get("browser"):
        ab["executablePath"] = cfg["browser"]
    cfg_file.write_text(json.dumps(ab, indent=2) + "\n")
    print(json.dumps({"status": "disabled", "executablePath": ab.get("executablePath"), "headed": ab.get("headed")}))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="(internal) run the isolated compositor")
    ch = sub.add_parser("chrome", help="(internal) exec the real browser inside the isolated display")
    ch.add_argument("args", nargs=argparse.REMAINDER)
    sub.add_parser("status")
    sh = sub.add_parser("shot")
    sh.add_argument("path", nargs="?", default="")
    vw = sub.add_parser("view")
    vw.add_argument("--port", type=int, default=5901)
    vw.add_argument("--stop", action="store_true")
    sub.add_parser("stop")
    en = sub.add_parser("enable")
    en.add_argument("--browser", default="")
    en.add_argument("--config", default="", help="agent-browser config path (default ~/.agent-browser/config.json)")
    di = sub.add_parser("disable")
    di.add_argument("--config", default="")
    args = parser.parse_args()
    if args.cmd == "chrome":
        rest = args.args[1:] if args.args[:1] == ["--"] else args.args
        sys.exit(cmd_chrome(rest))
    handler = {"serve": lambda a: serve(), "status": cmd_status, "shot": cmd_shot, "view": cmd_view,
               "stop": cmd_stop, "enable": cmd_enable, "disable": cmd_disable}[args.cmd]
    sys.exit(handler(args))


if __name__ == "__main__":
    main()
