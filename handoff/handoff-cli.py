#!/usr/bin/env python3
"""Cohesive tailnet human-handoff CLI for Agent Browser.

Automates repeatable browser workflows (mobile viewport, SPA waits, autofill ->
encrypted vault -> tailnet handoff escalation, protected email-OTP extraction
inside the daemon, and full-screen mobile verification proxy):

  agent-browser-handoff open [--session main] https://example.com [--new-tab] [--wait] [--ephemeral]
  agent-browser-handoff login [--session main] [--url URL] [--name ENTRY] [--submit]
  agent-browser-handoff otp [--session main] [--sender NAME] [--from-tab N] [--submit]
  agent-browser-handoff click [--session main] TARGET [--timeout 12]
  agent-browser-handoff verify [--session main] [--ref @e7 | --selector CSS | --full]
  agent-browser-handoff credential [--session main] --field @e3:Email --field @e5:Password
  agent-browser-handoff sync-profile [--from helium:Default] [--to PATH] [--dry-run]
  agent-browser-handoff wait [--session main] [--from-url URL] [--timeout 15]
  agent-browser-handoff status [--session main]
"""
import argparse
import asyncio
import datetime
import http.client
import importlib.util
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit


def _load_cdp_bridge():
    for candidate in (
        Path(__file__).resolve().parent / "cdp_bridge.py",
        Path.home() / ".local" / "share" / "agent-browser-handoff" / "cdp_bridge.py",
    ):
        if candidate.is_file():
            spec = importlib.util.spec_from_file_location("cdp_bridge", candidate)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    return None


cdp_bridge = _load_cdp_bridge()

EXIT = {"filled": 0, "done": 0, "vault_login": 0, "autofilled": 0, "cancelled": 2, "expired": 3}
ENV_SECRET_RE = re.compile(r"PASSWORD|SECRET|TOKEN|KEY|HEADERS|CREDENTIAL")
MOBILE_VIEWPORT = ("430", "840")
DEFAULT_SESSION = "main"
DEFAULT_PERSISTENT_PROFILE = Path.home() / ".agent-browser" / "profiles" / "helium-agent"
PROFILE_EXCLUDE_DIRS = frozenset({
    "Cache", "Code Cache", "GPUCache", "Service Worker", "blob_storage",
    "File System", "GCM Store", "optimization_guide", "ShaderCache",
    "component_crx_cache", "WebStorage", "DawnWebGPUCache", "DawnGraphiteCache",
    "GrShaderCache", "Sessions", "Sessions_Encrypted", "Shared Dictionary",
    "Platform Notifications", "BudgetDatabase", "Site Characteristics Database",
    "Crash Reports",
})
PROFILE_EXCLUDE_FILES = frozenset({
    "History", "History-journal", "Favicons", "Favicons-journal",
    "Top Sites", "Top Sites-journal", "Visited Links",
    "LOCK", "SingletonLock", "SingletonCookie", "SingletonSocket",
    "DevToolsActivePort", ".sync-meta.json",
})

# Read-only DOM scan: never reads input values (only non-empty booleans) and
# returns structure/labels for visible login inputs and submit buttons across
# the top document, open shadow DOMs, and same-origin iframes.
DETECT_LOGIN_JS = r"""(() => {
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 10 || r.height < 10) return false;
    const cs = el.ownerDocument.defaultView.getComputedStyle(el);
    if (cs.visibility === 'hidden' || cs.display === 'none') return false;
    const ac = (el.getAttribute && (el.getAttribute('autocomplete') || '')).toLowerCase();
    // Clerk / shadcn input-otp overlays an opacity:0 <input autocomplete="one-time-code"> over visual slots.
    if (ac === 'one-time-code') return true;
    return parseFloat(cs.opacity || '1') > 0;
  };
  const collectDeep = (root, selector) => {
    const out = [];
    const walk = node => {
      if (!node || !node.querySelectorAll) return;
      for (const el of node.querySelectorAll(selector)) out.push(el);
      for (const el of node.querySelectorAll('*')) {
        if (el.shadowRoot) walk(el.shadowRoot);
      }
    };
    walk(root);
    return out;
  };
  const findById = (root, doc, id) => {
    if (!id) return null;
    if (root && typeof root.getElementById === 'function') {
      const hit = root.getElementById(id);
      if (hit) return hit;
    } else if (root && typeof root.querySelector === 'function') {
      try {
        const hit = root.querySelector('#' + CSS.escape(id));
        if (hit) return hit;
      } catch (e) {}
    }
    return doc.getElementById(id);
  };
  const labelFor = el => {
    const doc = el.ownerDocument;
    const root = (typeof el.getRootNode === 'function' ? el.getRootNode() : doc) || doc;
    if (el.getAttribute('aria-label')) return el.getAttribute('aria-label').trim();
    const lby = el.getAttribute('aria-labelledby');
    if (lby) {
      const t = lby.split(/\s+/).map(id => findById(root, doc, id)?.textContent || '').join(' ').trim();
      if (t) return t;
    }
    if (el.id) {
      const sel = 'label[for="' + CSS.escape(el.id) + '"]';
      const lbl = (root.querySelector && root.querySelector(sel)) || doc.querySelector(sel);
      if (lbl && lbl.textContent.trim()) return lbl.textContent.trim();
    }
    const parentLbl = el.closest('label');
    if (parentLbl && parentLbl.textContent.trim()) return parentLbl.textContent.trim();
    if (el.placeholder) return el.placeholder.trim();
    return (el.name || el.id || '').trim();
  };
  const cssFor = el => {
    if (el.id) return '#' + CSS.escape(el.id);
    if (el.name) return el.tagName.toLowerCase() + '[name="' + CSS.escape(el.name) + '"]';
    if (el.type) return 'input[type="' + CSS.escape(el.type) + '"]';
    return '';
  };
  const classify = doc => {
    const bad = new Set(['hidden','checkbox','radio','file','submit','button','reset','image','range','color','search']);
    const inputs = collectDeep(doc, 'input').filter(el => !el.disabled && !el.readOnly && vis(el) && !bad.has((el.type || 'text').toLowerCase()));
    const fields = [];
    let hasPw = false;
    for (const el of inputs) {
      const type = (el.type || 'text').toLowerCase();
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      const lbl = labelFor(el).replace(/\u00a0/g, ' ').trim();
      const hint = (lbl + ' ' + (el.name || '') + ' ' + (el.id || '') + ' ' + ac).toLowerCase();
      let kind = '';
      if (type === 'password' || ac.includes('password') || /\bpass(word|phrase)\b/.test(hint)) {
        kind = 'password'; hasPw = true;
      } else if (ac === 'one-time-code' || /\b(otp|one[- ]time|verification|passcode|security\s*code|enter\s*code|2fa|mfa|pin)\b/.test(hint)) {
        kind = 'otp';
      } else if (type === 'email' || ac === 'email' || /\bemail\b/.test(hint)) {
        kind = 'email';
      } else if (ac === 'username' || /\b(user(name|id)?|login|account|member)\b/.test(hint)) {
        kind = 'username';
      }
      if (!kind) continue;
      const inShadow = (typeof el.getRootNode === 'function' ? el.getRootNode() : doc) !== doc;
      const cleanLabel = (lbl || (kind === 'password' ? 'Password' : kind === 'email' ? 'Email' : kind === 'otp' ? 'Code' : 'Username')).slice(0, 60);
      fields.push({ label: cleanLabel, kind, selector: inShadow ? '' : cssFor(el), inShadow, hasValue: el.value.length > 0 });
    }
    const buttons = [];
    for (const b of collectDeep(doc, 'button, input[type=submit]')) {
      if (!vis(b) || b.disabled) continue;
      const text = (b.tagName === 'INPUT' ? b.value : b.textContent || '').replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim();
      const exactAction = /^(sign\s*in|log\s*in|continue|next|submit|verify|confirm)$/i.test(text);
      if (exactAction || (b.type === 'submit' && !/create\s+account|register|sign\s*up|cancel|forgot/i.test(text))) {
        const inShadow = (typeof b.getRootNode === 'function' ? b.getRootNode() : doc) !== doc;
        buttons.push({ label: text.slice(0, 60) || 'Sign in', selector: inShadow ? '' : cssFor(b), inShadow, priority: exactAction ? 2 : 1 });
      }
    }
    buttons.sort((a, b) => b.priority - a.priority);
    const score = (hasPw ? 10 : 0) + fields.length * 2 + (buttons.length ? 1 : 0);
    return { fields, submit: buttons[0] || null, score };
  };
  let best = { frameSelector: null, ...classify(document) };
  for (const fr of collectDeep(document, 'iframe')) {
    if (!vis(fr)) continue;
    let doc = null;
    try { doc = fr.contentDocument; } catch (e) { doc = null; }
    if (!doc) continue;
    try { if (doc.defaultView.origin !== window.origin) continue; } catch (e) { continue; }
    const res = classify(doc);
    if (res.score > best.score) {
      const fSel = fr.id ? 'iframe#' + CSS.escape(fr.id)
        : (fr.name ? 'iframe[name="' + CSS.escape(fr.name) + '"]'
        : (fr.title ? 'iframe[title="' + CSS.escape(fr.title) + '"]' : 'iframe'));
      best = { frameSelector: fSel, ...res };
    }
  }
  return best;
})()"""

# Read-only post-submit state summary (never reads input values; traverses open shadow DOMs).
PAGE_STATE_JS = r"""(() => {
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    return r.width > 4 && r.height > 4;
  };
  const collectDeep = (root, selector) => {
    const out = [];
    const walk = node => {
      if (!node || !node.querySelectorAll) return;
      for (const el of node.querySelectorAll(selector)) out.push(el);
      for (const el of node.querySelectorAll('*')) {
        if (el.shadowRoot) walk(el.shadowRoot);
      }
    };
    walk(root);
    return out;
  };
  const docs = [document];
  for (const fr of collectDeep(document, 'iframe')) {
    try { if (fr.contentDocument && fr.contentDocument.defaultView.origin === window.origin) docs.push(fr.contentDocument); }
    catch (e) {}
  }
  const headings = [], buttons = [], errors = [];
  let hasPw = false, hasOtp = false;
  for (const doc of docs) {
    for (const h of collectDeep(doc, 'h1,h2,h3')) {
      if (!vis(h)) continue;
      const t = h.textContent.replace(/\s+/g, ' ').trim();
      if (t && !headings.includes(t) && headings.length < 4) headings.push(t.slice(0, 120));
    }
    for (const b of collectDeep(doc, 'button, input[type=submit]')) {
      if (!vis(b) || b.disabled) continue;
      const t = (b.tagName === 'INPUT' ? b.value : b.textContent).replace(/\s+/g, ' ').trim();
      if (t && !buttons.includes(t) && buttons.length < 5) buttons.push(t.slice(0, 60));
    }
    for (const inp of collectDeep(doc, 'input')) {
      if (!vis(inp) || inp.disabled) continue;
      const type = (inp.type || 'text').toLowerCase();
      const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
      const hint = (type + ' ' + ac + ' ' + (inp.name || '') + ' ' + (inp.id || '') + ' ' + (inp.getAttribute('aria-label') || '')).toLowerCase();
      if (type === 'password') hasPw = true;
      if (ac === 'one-time-code' || /\b(otp|code|passcode|2fa|mfa|pin)\b/.test(hint)) hasOtp = true;
    }
    for (const err of collectDeep(doc, '[role=alert], .error, .alert-danger, [aria-invalid=true]')) {
      if (!vis(err)) continue;
      const t = err.textContent.replace(/\s+/g, ' ').trim();
      if (t && t.length < 180 && !errors.includes(t)) errors.push(t);
    }
  }
  const bodyLen = (document.body?.innerText || '').trim().length;
  const shadowLen = headings.join(' ').length + buttons.join(' ').length;
  return {
    url: location.href,
    title: document.title,
    headings,
    buttons,
    hasPasswordInput: hasPw,
    hasOtpInput: hasOtp,
    error: errors[0] || null,
    textLen: Math.max(bodyLen, shadowLen),
  };
})()"""


def control_socket():
    override = os.environ.get("AGENT_BROWSER_HANDOFF_SOCKET")
    if override:
        return Path(override), True
    runtime = os.environ.get("XDG_RUNTIME_DIR") or "/run/user/" + str(os.getuid())
    return Path(runtime) / "agent-browser-handoff" / "control.sock", False


def config_path():
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "agent-browser-handoff" / "config.json"


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def control(method, path, payload=None, timeout=60):
    sock, _ = control_socket()
    conn = UnixConnection(sock, timeout)
    try:
        body = json.dumps(payload).encode() if payload is not None else None
        headers = {"Content-Type": "application/json", "Host": "localhost"} if body else {"Host": "localhost"}
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = json.loads(response.read() or b"{}")
        return response.status, data
    finally:
        conn.close()


def service_healthy():
    sock, _ = control_socket()
    if not sock.exists():
        return False
    try:
        st, data = control("GET", "/health", timeout=2)
        return st == 200 and bool(data.get("ok"))
    except Exception:
        return False


def ensure_service():
    if service_healthy():
        return
    _, overridden = control_socket()
    if not overridden:
        subprocess.run(["systemctl", "--user", "start", "agent-browser-handoff.service"],
                       check=False, capture_output=True, timeout=30)
        for _ in range(50):
            if service_healthy():
                return
            time.sleep(0.1)
    fail("service_unavailable")


def fail(code, status="error", exit_code=1):
    print(json.dumps({"status": status, "error": code}), flush=True)
    sys.exit(exit_code)


class Browser:
    def __init__(self, session, ab_args):
        self.session = session
        self.ab_args = ab_args
        self.binary = os.environ.get("AGENT_BROWSER_HANDOFF_BIN", "agent-browser")

    def run(self, *command, session=True, check=True, allow_launch=False, timeout=60):
        argv = [self.binary, *self.ab_args] + (["--session", self.session] if session else []) + ["--json", *command]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            if check:
                fail("agent_browser_unavailable:" + command[0])
            return None
        try:
            result = json.loads(proc.stdout or "{}")
        except ValueError:
            if check:
                fail("agent_browser_bad_output:" + command[0])
            return None
        if not result.get("success", False):
            if check:
                fail("agent_browser_failed:" + command[0])
            return None
        data = result.get("data") or {}
        lifecycle = data.get("lifecycle") or {}
        if not allow_launch and (lifecycle.get("relaunchedBrowser") or lifecycle.get("launched")):
            fail("session_relaunched")
        return data

    def sessions(self):
        return (self.run("session", "list", session=False, check=False) or {}).get("sessions") or []

    def preflight(self):
        if self.session not in self.sessions():
            fail("unknown_session")
        status = self.run("stream", "status")
        changes = [
            c for c in (((status.get("lifecycle") or {}).get("settings") or {}).get("changes") or [])
            if c.get("effect") != "ignored"
        ]
        if changes:
            fail("launch_options_differ: pass the session's launch flags with --ab-args")
        if not status.get("connected"):
            fail("browser_not_connected")
        return status

    def ensure_viewport(self, mobile):
        if mobile:
            self.run("set", "viewport", *MOBILE_VIEWPORT, check=False)

    def tabs(self):
        return (self.run("tab", "list", check=False) or {}).get("tabs") or []

    def active_target(self):
        active = [t for t in self.tabs() if t.get("active") and t.get("type", "page") == "page"]
        if len(active) != 1 or not isinstance(active[0].get("targetId"), str):
            return None
        return active[0]["targetId"]

    def cdp_url(self):
        url = (self.run("get", "cdp-url", check=False) or {}).get("cdpUrl")
        parts = urlsplit(url or "")
        if parts.scheme != "ws" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            return None
        return url

    async def async_focus(self, target):
        res = await asyncio.to_thread(self.run, "focus", target, check=False)
        if res is None:
            raise RuntimeError("focus_failed")

    def page_state(self):
        return (self.run("eval", PAGE_STATE_JS, check=False) or {}).get("result") or {}

    def wait_interactive(self, timeout=12):
        deadline = time.monotonic() + max(1, timeout)
        state = {}
        while time.monotonic() < deadline:
            state = self.page_state()
            if state.get("textLen", 0) > 40 and (state.get("headings") or state.get("buttons") or state.get("hasPasswordInput") or state.get("hasOtpInput")):
                return state
            time.sleep(0.4)
        return state

    def wait_post_submit(self, before_state, timeout=10, require_url_change=False):
        before_url = before_state.get("url")
        before_sig = (
            before_url,
            before_state.get("title"),
            tuple(before_state.get("headings") or ()),
            before_state.get("hasPasswordInput"),
            before_state.get("hasOtpInput"),
        )
        deadline = time.monotonic() + max(1, timeout)
        last = {}
        changed_at = None
        while time.monotonic() < deadline:
            time.sleep(0.45)
            self.run("frame", "main", check=False)
            last = self.page_state()
            sig = (
                last.get("url"),
                last.get("title"),
                tuple(last.get("headings") or ()),
                last.get("hasPasswordInput"),
                last.get("hasOtpInput"),
            )
            url_ok = (not require_url_change) or (bool(last.get("url")) and last.get("url") != before_url)
            has_ui = bool(
                last.get("headings")
                or last.get("buttons")
                or last.get("hasPasswordInput")
                or last.get("hasOtpInput")
                or last.get("error")
            )
            if url_ok and sig != before_sig and has_ui and last.get("textLen", 0) > 20:
                if changed_at is None:
                    changed_at = time.monotonic()
                elif time.monotonic() - changed_at >= 0.7:
                    return last
            elif not has_ui:
                changed_at = None
        return last


def forwarded_env():
    env = {}
    for key, value in os.environ.items():
        if (key.startswith("AGENT_BROWSER_") and not key.startswith("AGENT_BROWSER_HANDOFF")
                and not ENV_SECRET_RE.search(key) and key not in ("AGENT_BROWSER_SESSION", "AGENT_BROWSER_JSON")):
            env[key] = value
    return env


def parse_field(spec):
    parts = spec.split(":")
    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise argparse.ArgumentTypeError("use REF:LABEL[:KIND], for example @e3:Email")
    kind = ""
    if len(parts) > 2 and parts[-1] in ("text", "username", "email", "password", "secret", "otp"):
        kind = parts.pop()
    return {"target": parts[0], "label": ":".join(parts[1:]), "kind": kind}


def wait_for(rid):
    cancelled = {"flag": False}

    def on_signal(signum, frame):
        cancelled["flag"] = True
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_signal)
    try:
        while True:
            try:
                status, result = control("GET", "/requests/" + rid + "/wait?timeout=25", timeout=40)
            except (OSError, http.client.HTTPException, ValueError):
                return {"status": "error", "error": "service_unavailable"}
            if status != 200:
                return {"status": "error", "error": result.get("error", "wait_failed")}
            if result.get("status") not in ("pending", "filling"):
                return result
    except KeyboardInterrupt:
        try:
            control("POST", "/requests/" + rid + "/cancel", {}, timeout=10)
        except Exception:
            pass
        return {"status": "cancelled", "by": "agent"}


def create(payload):
    try:
        status, result = control("POST", "/requests", payload, timeout=120)
    except (OSError, http.client.HTTPException, ValueError):
        fail("service_unavailable")
    if status != 200 or "url" not in result:
        fail(result.get("error", "create_failed"))
    print(result["url"], flush=True)
    return result["id"]


def finish(result):
    print(json.dumps(result), flush=True)
    status = result.get("status")
    sys.exit(EXIT.get(status, 4 if status != "error" else 1))


def origin_from_url(url):
    parts = urlsplit(url or "")
    if parts.scheme not in ("https", "http") or not parts.hostname:
        fail("origin_not_https")
    host = parts.hostname if ":" not in parts.hostname else "[" + parts.hostname + "]"
    default = 443 if parts.scheme == "https" else 80
    return parts.scheme + "://" + host + ("" if parts.port in (None, default) else ":" + str(parts.port))


def is_loopback_http(url):
    parts = urlsplit(url or "")
    return parts.scheme == "http" and (parts.hostname or "").lower() in ("127.0.0.1", "127.0.0.2", "localhost", "::1")


def _norm_label(text):
    s = (text or "").replace("\u00a0", " ")
    s = re.sub(r"\(required\)|required|\*", " ", s, flags=re.I)
    return re.sub(r"\s+", " ", s).strip().lower()


KIND_REF_RE = {
    "password": re.compile(r"\bpass(word|phrase|code)\b", re.I),
    "email": re.compile(r"\bemail\b", re.I),
    "otp": re.compile(r"\b(otp|one[- ]time|verification|passcode|security\s*code|enter\s*code|code|2fa|mfa|pin)\b", re.I),
    "username": re.compile(r"\b(user(name|id)?|login|account|member|email)\b", re.I),
}


def resolve_refs_from_snapshot(browser, detected_fields, detected_submit):
    snap = browser.run("snapshot", "-i")
    refs = snap.get("refs") or {}
    used = set()
    resolved = []
    seen_labels = set()
    textbox_refs = [
        (ref, _norm_label(info.get("name", "")))
        for ref, info in refs.items()
        if info.get("role") in ("textbox", "combobox")
    ]
    for f in detected_fields:
        want = _norm_label(f["label"])
        kind_pat = KIND_REF_RE.get(f.get("kind", ""))
        target = ""
        # Pass 1: exact normalized label match.
        for ref, name in textbox_refs:
            if ref not in used and name and name == want:
                target = "@" + ref
                used.add(ref)
                break
        # Pass 2: substring / containment match (e.g. "login password" vs "password").
        if not target and want:
            for ref, name in textbox_refs:
                if ref not in used and name and (name in want or want in name):
                    target = "@" + ref
                    used.add(ref)
                    break
        # Pass 3: semantic kind match (crucial when inputs live in Shadow DOM).
        if not target and kind_pat:
            for ref, name in textbox_refs:
                if ref not in used and name and kind_pat.search(name):
                    target = "@" + ref
                    used.add(ref)
                    break
        if not target and not f.get("inShadow"):
            target = f.get("selector") or ""
        if not target:
            continue
        label = f["label"]
        if label in seen_labels:
            label = f"{label} ({len(resolved) + 1})"
        seen_labels.add(label)
        resolved.append({"target": target, "label": label, "kind": f["kind"], "hasValue": bool(f.get("hasValue"))})

    submit_target = None
    if detected_submit:
        want = _norm_label(detected_submit["label"])
        btn_refs = [
            (ref, _norm_label(info.get("name", "")))
            for ref, info in refs.items()
            if info.get("role") == "button"
        ]
        for ref, name in btn_refs:
            if name and name == want:
                submit_target = "@" + ref
                break
        if not submit_target and want:
            for ref, name in btn_refs:
                if name and (want in name or name in want):
                    submit_target = "@" + ref
                    break
        if not submit_target and not detected_submit.get("inShadow") and detected_submit.get("selector"):
            submit_target = detected_submit["selector"]
    return resolved, submit_target


def verify_fields_resolvable(browser, fields):
    """Fail fast before minting a tailnet link if any target cannot be located on the page."""
    for f in fields:
        box = browser.run("get", "box", f["target"], check=False)
        if not isinstance(box, dict) or not box.get("width") or not box.get("height"):
            fail("field_unresolvable:" + f["label"])


def find_vault_entry(url):
    """Query local agent-browser-credentials --find (exact origin first, then same-site)."""
    if not url.startswith("https://"):
        return None
    cli = Path.home() / ".local/bin/agent-browser-credentials"
    if not cli.exists():
        return None
    try:
        proc = subprocess.run([str(cli), "--find", url], capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL)
        if proc.returncode != 0:
            return None
        data = json.loads(proc.stdout or "{}")
    except Exception:
        return None
    exact = data.get("entries") or []
    if exact:
        return exact[0].get("name")
    same_site = data.get("same_site") or []
    if len(same_site) == 1:
        return same_site[0].get("name")
    return None


def attach_post_submit(result, state):
    for key in ("url", "title", "headings", "buttons", "hasPasswordInput", "hasOtpInput", "error"):
        if key in state:
            result[key] = state[key]


def _arg_flag_value(args_list, flag):
    for i, tok in enumerate(args_list or []):
        if tok == flag and i + 1 < len(args_list):
            return args_list[i + 1]
        if tok.startswith(flag + "="):
            return tok.split("=", 1)[1]
    return None


def _is_path_profile(val):
    return isinstance(val, str) and bool(val) and ("/" in val or "\\" in val or "~" in val)


def configured_persistent_profile(ab_args=None):
    """Return the configured persistent profile directory path, if any."""
    cli_prof = _arg_flag_value(ab_args, "--profile")
    if cli_prof is not None:
        return Path(cli_prof).expanduser() if _is_path_profile(cli_prof) else None
    cfg_override = _arg_flag_value(ab_args, "--config") or os.environ.get("AGENT_BROWSER_CONFIG")
    cfg_path = Path(cfg_override).expanduser() if cfg_override else (Path.home() / ".agent-browser" / "config.json")
    try:
        raw = json.loads(cfg_path.read_text())
    except Exception:
        return None
    prof = raw.get("profile")
    return Path(prof).expanduser() if _is_path_profile(prof) else None


def pid_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def profile_lock_pid(profile_dir):
    """Return the live local PID holding Chromium's SingletonLock, or None."""
    try:
        target = os.readlink(Path(profile_dir) / "SingletonLock")
    except OSError:
        return None
    if "-" not in target:
        return None
    host, pid_s = target.rsplit("-", 1)
    if host != socket.gethostname():
        return None
    try:
        pid = int(pid_s)
    except ValueError:
        return None
    return pid if pid_alive(pid) else None


def profile_status(profile_dir):
    p = Path(profile_dir)
    pid = profile_lock_pid(p)
    meta = {}
    meta_path = p / ".sync-meta.json"
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text())
        except Exception:
            meta = {}
    return {
        "path": str(p),
        "exists": p.is_dir(),
        "in_use": pid is not None,
        "holder_pid": pid,
        "synced_at": meta.get("synced_at"),
        "source": meta.get("source"),
    }


def resolve_sync_source(spec):
    cfg_home = Path(os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config"))
    if spec.startswith("helium:"):
        prof = spec.split(":", 1)[1]
        if not prof or "/" in prof or "\\" in prof:
            raise ValueError("invalid_source_profile")
        base = cfg_home / "net.imput.helium"
    elif spec.startswith("chrome:"):
        prof = spec.split(":", 1)[1]
        if not prof or "/" in prof or "\\" in prof:
            raise ValueError("invalid_source_profile")
        base = cfg_home / "google-chrome"
    elif _is_path_profile(spec):
        p = Path(spec).expanduser()
        if (p / "Default").is_dir():
            base, prof = p, "Default"
        else:
            base, prof = p.parent, p.name
    else:
        raise ValueError("invalid_source_spec: use helium:Default, chrome:Default, or a profile path")
    if not (base / prof).is_dir():
        raise FileNotFoundError(str(base / prof))
    return base, prof


def copy_profile_tree(src_base, src_prof, dst_dir):
    dst = Path(dst_dir)
    dst.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(dst, 0o700)
    files, total_bytes = 0, 0
    ls_src = Path(src_base) / "Local State"
    if ls_src.is_file() and not ls_src.is_symlink():
        try:
            shutil.copy2(ls_src, dst / "Local State")
            files += 1
            total_bytes += ls_src.stat().st_size
        except OSError:
            pass
    src_root = Path(src_base) / src_prof
    dst_root = dst / "Default"
    dst_root.mkdir(mode=0o700, exist_ok=True)
    for cur_root, dirnames, filenames in os.walk(src_root, followlinks=False):
        cur_path = Path(cur_root)
        rel = cur_path.relative_to(src_root)
        dirnames[:] = [
            d for d in dirnames
            if d not in PROFILE_EXCLUDE_DIRS
            and not d.endswith(".indexeddb.blob")
            and not (cur_path / d).is_symlink()
        ]
        target_sub = dst_root / rel
        target_sub.mkdir(mode=0o700, parents=True, exist_ok=True)
        for fname in filenames:
            if fname in PROFILE_EXCLUDE_FILES or fname.startswith("Singleton"):
                continue
            sp = cur_path / fname
            try:
                st = sp.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                shutil.copy2(sp, target_sub / fname)
                files += 1
                total_bytes += st.st_size
            except OSError:
                continue
    prefs = dst_root / "Preferences"
    if prefs.is_file():
        try:
            data = json.loads(prefs.read_text())
            if isinstance(data, dict) and isinstance(data.get("profile"), dict) and data["profile"].get("exit_type") == "Crashed":
                data["profile"]["exit_type"] = "Normal"
                prefs.write_text(json.dumps(data))
        except Exception:
            pass
    return files, total_bytes


def sync_profile(source_spec, target_dir, dry_run=False):
    target = Path(target_dir).expanduser()
    holder = profile_lock_pid(target)
    if holder is not None:
        return {"status": "error", "error": "persistent_profile_in_use", "profile": str(target), "holder_pid": holder}
    try:
        src_base, src_prof = resolve_sync_source(source_spec)
    except FileNotFoundError:
        return {"status": "error", "error": "source_profile_not_found", "source": source_spec}
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}
    if target.exists() and target.resolve() == src_base.resolve():
        return {"status": "error", "error": "source_equals_target"}
    source_running = profile_lock_pid(src_base) is not None
    if dry_run:
        return {
            "status": "dry_run",
            "source": str(src_base / src_prof),
            "target": str(target),
            "source_running": source_running,
            "target_exists": target.is_dir(),
        }
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    stage = target.parent / f".{target.name}.sync-{secrets.token_hex(4)}"
    prev = target.parent / f"{target.name}.prev"
    moved_prev = False
    try:
        files, total_bytes = copy_profile_tree(src_base, src_prof, stage)
        synced_at = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        meta = {
            "synced_at": synced_at,
            "source": str(src_base / src_prof),
            "source_spec": source_spec,
            "source_running": source_running,
            "files": files,
            "bytes": total_bytes,
        }
        meta_file = stage / ".sync-meta.json"
        meta_file.write_text(json.dumps(meta, indent=2) + "\n")
        os.chmod(meta_file, 0o600)
        # Re-check lock right before swap.
        holder = profile_lock_pid(target)
        if holder is not None:
            shutil.rmtree(stage, ignore_errors=True)
            return {"status": "error", "error": "persistent_profile_in_use", "profile": str(target), "holder_pid": holder}
        if prev.exists():
            shutil.rmtree(prev, ignore_errors=True)
        if target.exists():
            target.rename(prev)
            moved_prev = True
        stage.rename(target)
        if moved_prev:
            shutil.rmtree(prev, ignore_errors=True)
        return {
            "status": "synced",
            "source": str(src_base / src_prof),
            "target": str(target),
            "synced_at": synced_at,
            "source_running": source_running,
            "files": files,
            "mb": round(total_bytes / (1024 * 1024), 2),
        }
    except Exception as exc:
        shutil.rmtree(stage, ignore_errors=True)
        if moved_prev and not target.exists() and prev.exists():
            try:
                prev.rename(target)
            except OSError:
                pass
        return {"status": "error", "error": "sync_failed:" + type(exc).__name__}


def clone_ephemeral_from_persistent(persistent_dir):
    p = Path(persistent_dir)
    if not (p / "Default").is_dir():
        fail("persistent_profile_missing")
    tmp = Path(tempfile.gettempdir()) / f"agent-browser-profile-{uuid.uuid4()}"
    copy_profile_tree(p, "Default", tmp)
    return tmp


def prepare_launch_profile(args, browser):
    """Guard persistent-profile SingletonLock and optionally clone --ephemeral from it."""
    if args.session in browser.sessions():
        return None
    persistent = configured_persistent_profile(browser.ab_args)
    if getattr(args, "ephemeral", False):
        src = persistent or DEFAULT_PERSISTENT_PROFILE
        tmp = clone_ephemeral_from_persistent(src)
        browser.ab_args = [*browser.ab_args, "--profile", str(tmp)]
        return str(tmp)
    if persistent is not None:
        holder = profile_lock_pid(persistent)
        if holder is not None:
            print(json.dumps({
                "status": "error",
                "error": "persistent_profile_in_use",
                "profile": str(persistent),
                "holder_pid": holder,
                "sessions": browser.sessions(),
                "hint": "Reuse the active persistent session (--new-tab) instead of closing it (closing clears in-memory session cookies), or pass --ephemeral to clone the persistent agent profile.",
            }), flush=True)
            sys.exit(1)
    return None


def cmd_open(args, browser):
    ephemeral_profile = prepare_launch_profile(args, browser)
    if args.new_tab:
        data = browser.run("tab", "new", args.url, allow_launch=True)
    else:
        data = browser.run("open", args.url, allow_launch=True)
    browser.ensure_viewport(args.mobile)
    if args.wait:
        state = browser.wait_interactive(timeout=args.timeout)
        url, title = state.get("url") or args.url, state.get("title") or ""
    else:
        url = (data or {}).get("url") or (browser.run("get", "url", check=False) or {}).get("url") or args.url
        title = (data or {}).get("title") or (browser.run("get", "title", check=False) or {}).get("title") or ""
    out = {
        "status": "open", "session": args.session, "url": url, "title": title,
        "viewport": list(map(int, MOBILE_VIEWPORT)) if args.mobile else None,
    }
    if ephemeral_profile:
        out["ephemeral"] = True
        out["profile"] = ephemeral_profile
    print(json.dumps(out), flush=True)


def cmd_sync_profile(args, ab_args):
    target = Path(args.to).expanduser() if args.to else (configured_persistent_profile(ab_args) or DEFAULT_PERSISTENT_PROFILE)
    res = sync_profile(args.source, target, dry_run=args.dry_run)
    print(json.dumps(res, indent=2), flush=True)
    sys.exit(0 if res.get("status") in ("synced", "dry_run") else 1)


def cmd_wait(args, browser):
    browser.preflight()
    if args.from_url:
        state = browser.wait_post_submit({"url": args.from_url}, timeout=args.timeout, require_url_change=True)
    else:
        state = browser.wait_interactive(timeout=args.timeout)
    out = {"status": "ready"}
    attach_post_submit(out, state)
    print(json.dumps(out), flush=True)


def cmd_click(args, browser):
    browser.preflight()
    before = browser.page_state()
    browser.run("click", args.target)
    after = browser.wait_post_submit(before, timeout=args.timeout)
    out = {"status": "clicked", "target": args.target}
    attach_post_submit(out, after)
    print(json.dumps(out), flush=True)


def cmd_credential(args, browser):
    if args.name and not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", args.name):
        fail("invalid_name")
    browser.preflight()
    origin = origin_from_url(browser.run("get", "url").get("url") or "")
    rid = create({
        "kind": "credential", "session": args.session, "fields": args.field, "origin": origin,
        "name": args.name or "", "timeout": args.timeout, "ab_args": browser.ab_args, "ab_env": forwarded_env(),
    })
    finish(wait_for(rid))


def cmd_login(args, browser):
    if args.name and not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", args.name):
        fail("invalid_name")
    if args.url:
        prepare_launch_profile(args, browser)
        if args.new_tab:
            browser.run("tab", "new", args.url, allow_launch=True)
        else:
            browser.run("open", args.url, allow_launch=True)
        browser.ensure_viewport(args.mobile)
        browser.wait_interactive(timeout=10)
    else:
        browser.preflight()
        if args.mobile:
            browser.ensure_viewport(True)

    # Disable streaming before inspecting or filling credentials.
    browser.run("stream", "disable", check=False)
    before_state = browser.page_state()
    current_url = before_state.get("url") or (browser.run("get", "url").get("url") or "")
    origin = origin_from_url(current_url)

    submit_target = None
    has_pw_field = False
    all_prefilled = False
    if args.field:
        fields = args.field
    else:
        browser.run("frame", "main", check=False)
        detected = (browser.run("eval", DETECT_LOGIN_JS) or {}).get("result") or {}
        if detected.get("frameSelector"):
            browser.run("frame", detected["frameSelector"])
        resolved, submit_target = resolve_refs_from_snapshot(
            browser, detected.get("fields") or [], detected.get("submit")
        )
        if not resolved:
            fail("no_login_fields_detected")
        has_pw_field = any(f["kind"] == "password" for f in resolved)
        all_prefilled = all(f.get("hasValue") for f in resolved)
        fields = [{"target": f["target"], "label": f["label"], "kind": f["kind"]} for f in resolved]

    # Step 1: If browser already autofilled all fields and --submit is set, submit directly.
    if all_prefilled and args.submit and not args.force_handoff:
        btn = args.submit_target or submit_target
        if btn and browser.run("click", btn, check=False) is not None:
            after = browser.wait_post_submit(before_state)
            res = {"status": "autofilled", "fields": [f["label"] for f in fields], "submitted": True}
            attach_post_submit(res, after)
            finish(res)

    # Step 2: Try the local encrypted vault automatically via protected Shadow-DOM-safe direct CDP fill.
    vault_entry = None
    if has_pw_field and not args.no_vault and not args.force_handoff and not args.field and cdp_bridge is not None:
        vault_entry = find_vault_entry(current_url)
        if vault_entry:
            cdp_ws = browser.cdp_url()
            target_id = browser.active_target()
            user_f = next((f for f in fields if f["kind"] in ("email", "username")), None)
            pw_f = next((f for f in fields if f["kind"] == "password"), None)
            fill_res = None
            if cdp_ws and target_id:
                try:
                    fill_res = asyncio.run(cdp_bridge.cdp_vault_fill(
                        cdp_ws, target_id, browser.async_focus,
                        Path.home() / ".agent-browser", vault_entry, origin,
                        username_target=user_f["target"] if user_f else "",
                        username_label=user_f["label"] if user_f else "Username",
                        password_target=pw_f["target"] if pw_f else "",
                        password_label=pw_f["label"] if pw_f else "Password",
                        allow_http_loopback=is_loopback_http(current_url),
                    ))
                except Exception:
                    fill_res = None
            if isinstance(fill_res, dict) and fill_res.get("status") == "filled":
                btn = args.submit_target or submit_target
                clicked = browser.run("click", btn, check=False) if (args.submit and btn) else None
                if not args.submit:
                    res = {"status": "vault_login", "entry": vault_entry, "fields": fill_res.get("fields") or [], "submitted": False}
                    finish(res)
                if clicked is not None:
                    after = browser.wait_post_submit(before_state, timeout=9)
                    progressed = (
                        after.get("url") != before_state.get("url")
                        or not after.get("hasPasswordInput")
                        or after.get("hasOtpInput")
                    ) and not after.get("error")
                    if progressed:
                        res = {"status": "vault_login", "entry": vault_entry, "fields": fill_res.get("fields") or [], "submitted": True}
                        attach_post_submit(res, after)
                        finish(res)

    # Step 3: Fall back to on-demand tailnet human handoff.
    verify_fields_resolvable(browser, fields)
    ensure_service()
    rid = create({
        "kind": "credential", "session": args.session, "fields": fields, "origin": origin,
        "name": args.name or vault_entry or "", "timeout": args.timeout,
        "ab_args": browser.ab_args, "ab_env": forwarded_env(),
    })
    result = wait_for(rid)

    if result.get("status") == "filled" and args.submit:
        btn = args.submit_target or submit_target
        if btn:
            clicked = browser.run("click", btn, check=False)
            result["submitted"] = clicked is not None
            if clicked is not None:
                after = browser.wait_post_submit(before_state)
                attach_post_submit(result, after)
        else:
            result["submitted"] = False
    finish(result)


def cmd_otp(args, browser):
    browser.preflight()
    browser.run("stream", "disable", check=False)
    before_state = browser.page_state()
    current_url = before_state.get("url") or (browser.run("get", "url").get("url") or "")
    origin = origin_from_url(current_url)

    target = args.target
    label = args.label
    submit_target = args.submit_target
    if not target:
        browser.run("frame", "main", check=False)
        detected = (browser.run("eval", DETECT_LOGIN_JS) or {}).get("result") or {}
        if detected.get("frameSelector"):
            browser.run("frame", detected["frameSelector"])
        resolved, det_submit = resolve_refs_from_snapshot(
            browser, detected.get("fields") or [], detected.get("submit")
        )
        otp_field = next((f for f in resolved if f["kind"] == "otp"), resolved[0] if len(resolved) == 1 else None)
        if not otp_field:
            fail("no_otp_field_detected")
        target = otp_field["target"]
        label = label or otp_field["label"]
        if not submit_target:
            submit_target = det_submit
    label = label or "Verification Code"

    # Attempt protected direct-CDP extraction from an open mail tab (zero code exposure).
    if cdp_bridge is None:
        fail("cdp_bridge_unavailable")
    tabs = browser.tabs()
    active_target_id = browser.active_target()
    cdp_ws = browser.cdp_url()
    allow_loop = is_loopback_http(current_url)
    mail_target_id = None
    if active_target_id and cdp_ws:
        if args.from_tab is not None:
            if 0 <= args.from_tab < len(tabs) and tabs[args.from_tab].get("targetId") != active_target_id:
                mail_target_id = tabs[args.from_tab].get("targetId")
        else:
            for t in tabs:
                if t.get("targetId") == active_target_id or t.get("active"):
                    continue
                u = t.get("url") or ""
                if u.startswith("https://mail.google.com/") or (
                    allow_loop and (u.startswith("http://127.0.0.1:") or u.startswith("http://localhost:")) and "/mail" in u
                ):
                    mail_target_id = t.get("targetId")
                    break
        # Open Gmail in a background CDP target without switching agent-browser's active tab or invalidating @refs.
        if not mail_target_id and args.from_tab is None and args.open_gmail and not allow_loop:
            try:
                mail_target_id = asyncio.run(cdp_bridge.cdp_open_background_tab(cdp_ws, "https://mail.google.com/", wait_seconds=8))
            except Exception:
                mail_target_id = None
    if not active_target_id or not cdp_ws:
        result = {"status": "failed", "detail": "cdp_unavailable"}
    elif not mail_target_id:
        result = {"status": "no_mail_tab"}
    else:
        try:
            result = asyncio.run(cdp_bridge.cdp_email_otp(
                cdp_ws, active_target_id, mail_target_id, browser.async_focus,
                origin, args.sender, target, label=label, wait_seconds=args.wait,
                allow_http_loopback=allow_loop,
            ))
        except cdp_bridge.CdpError as exc:
            result = {"status": "failed", "detail": exc.code}

    if result.get("status") != "filled" and args.fallback_handoff:
        verify_fields_resolvable(browser, [{"target": target, "label": label}])
        ensure_service()
        rid = create({
            "kind": "credential", "session": args.session,
            "fields": [{"target": target, "label": label, "kind": "otp"}],
            "origin": origin, "name": "", "timeout": args.timeout,
            "ab_args": browser.ab_args, "ab_env": forwarded_env(),
        })
        result = wait_for(rid)

    if result.get("status") == "filled" and args.submit:
        # Check if the widget auto-submitted on the last digit (e.g. Clerk input-otp).
        time.sleep(0.4)
        cur = browser.page_state()
        auto_progressed = (
            cur.get("url") != before_state.get("url")
            or (before_state.get("hasOtpInput") and not cur.get("hasOtpInput"))
            or cur.get("headings") != before_state.get("headings")
        )
        if auto_progressed:
            result["submitted"] = True
            attach_post_submit(result, cur)
        elif submit_target:
            clicked = browser.run("click", submit_target, check=False)
            result["submitted"] = clicked is not None
            if clicked is not None:
                after = browser.wait_post_submit(before_state)
                attach_post_submit(result, after)
            else:
                after = browser.page_state()
                if before_state.get("hasOtpInput") and not after.get("hasOtpInput"):
                    result["submitted"] = True
                    attach_post_submit(result, after)
    finish(result)


def cmd_verify(args, browser):
    status = browser.preflight()
    if args.mobile:
        browser.ensure_viewport(True)
    if args.full or (not args.ref and not args.selector):
        region = {"x": 0.0, "y": 0.0, "width": 99999.0, "height": 99999.0}
    else:
        target = args.ref or args.selector
        browser.run("scrollintoview", target, check=False)
        box = browser.run("get", "box", target)
        try:
            x, y, w, h = (float(box[k]) for k in ("x", "y", "width", "height"))
        except (KeyError, TypeError, ValueError):
            fail("no_box")
        pad = max(0, args.pad)
        region = {"x": max(0.0, x - pad), "y": max(0.0, y - pad)}
        region["width"] = max(1.0, x + w + pad - region["x"])
        region["height"] = max(1.0, y + h + pad - region["y"])
    enabled_here = False
    if not status.get("enabled") or not status.get("port"):
        browser.run("stream", "enable")
        enabled_here = True
        status = browser.run("stream", "status")
    port = status.get("port")
    if not isinstance(port, int):
        fail("stream_unavailable")
    try:
        rid = create({
            "kind": "verify", "session": args.session, "region": region, "stream_port": port,
            "timeout": args.timeout, "ab_args": browser.ab_args, "ab_env": forwarded_env(),
        })
        result = wait_for(rid)
    finally:
        if enabled_here:
            browser.run("stream", "disable", check=False)
    finish(result)


def cmd_status(args):
    healthy = service_healthy()
    cfg = {}
    p = config_path()
    configured = p.exists()
    if configured:
        try:
            raw = json.loads(p.read_text())
            cfg = {
                "public_url": f"{raw.get('public_scheme', 'https')}://{raw.get('public_host')}:{raw.get('public_port', 8452)}",
                "allowed_logins": raw.get("allowed_logins"),
            }
        except Exception:
            configured = False
    browser = Browser(args.session or "default", shlex.split(args.ab_args))
    sessions = browser.sessions()
    prof_dir = configured_persistent_profile(browser.ab_args) or DEFAULT_PERSISTENT_PROFILE
    out = {
        "service": "active" if healthy else ("idle" if configured else "unconfigured"),
        "mode": "on-demand",
        **cfg,
        "profile": profile_status(prof_dir),
        "sessions": sessions,
    }
    if args.session and args.session in sessions:
        tabs = (browser.run("tab", "list", check=False) or {}).get("tabs") or []
        out["tabs"] = [
            {"index": idx, "tabId": t.get("tabId"), "active": t.get("active"), "url": t.get("url"), "title": t.get("title")}
            for idx, t in enumerate(tabs)
        ]
    print(json.dumps(out, indent=2), flush=True)
    sys.exit(0 if out["service"] in ("active", "idle") else 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ab-args", default=os.environ.get("AGENT_BROWSER_HANDOFF_AB_ARGS", ""),
                        help="agent-browser global flags the session was launched with, as one shell-quoted string")
    sub = parser.add_subparsers(dest="command", required=True)

    op = sub.add_parser("open", help="Open a URL in the persistent session sized for mobile by default")
    op.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    op.add_argument("url")
    op.add_argument("--new-tab", action="store_true", help="Open in a new tab instead of replacing the current tab")
    op.add_argument("--mobile", action=argparse.BooleanOptionalAction, default=True,
                    help="Set 430x840 mobile viewport (default: on; pass --no-mobile for desktop)")
    op.add_argument("--wait", action="store_true", help="Wait until interactive content renders")
    op.add_argument("--ephemeral", action="store_true",
                    help="Clone the persistent agent profile into a temp dir for parallel isolated work (never syncs desktop Helium)")
    op.add_argument("--timeout", type=int, default=12)

    lg = sub.add_parser("login", help="Autofill -> encrypted vault -> tailnet handoff login workflow")
    lg.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    lg.add_argument("--url", default="", help="Optional URL to open before detecting fields")
    lg.add_argument("--new-tab", action="store_true", help="Open --url in a new tab")
    lg.add_argument("--mobile", action=argparse.BooleanOptionalAction, default=True,
                    help="Use 430x840 mobile viewport when opening (default: on)")
    lg.add_argument("--ephemeral", action="store_true",
                    help="Clone the persistent agent profile into a temp dir when opening --url")
    lg.add_argument("--field", action="append", type=parse_field, default=[],
                    metavar="REF:LABEL[:KIND]", help="Override auto-detected fields")
    lg.add_argument("--name", default="", help="Offer saving to the encrypted vault under this entry name")
    lg.add_argument("--submit", action="store_true", help="Click the observed sign-in button and return post-submit state")
    lg.add_argument("--submit-target", default="", help="Explicit ref/selector for submit button with --submit")
    lg.add_argument("--no-vault", action="store_true", help="Skip automatic encrypted vault lookup")
    lg.add_argument("--force-handoff", action="store_true", help="Skip autofill and vault; always send tailnet link")
    lg.add_argument("--timeout", type=int, default=600)

    otp = sub.add_parser("otp", help="Extract a fresh email OTP from an open Gmail tab inside the daemon (zero code exposure)")
    otp.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    otp.add_argument("--sender", default="", help="Expected sender/service keyword (e.g. acme, github)")
    otp.add_argument("--from-tab", type=int, default=None, help="Explicit mail tab index (auto-finds or opens Gmail if omitted)")
    otp.add_argument("--open-gmail", action=argparse.BooleanOptionalAction, default=True,
                     help="Auto-open Gmail in a background tab if no mail tab is open yet (default: on)")
    otp.add_argument("--target", default="", help="Explicit OTP input ref/selector (auto-detected if omitted)")
    otp.add_argument("--label", default="", help="Label for the OTP field")
    otp.add_argument("--wait", type=int, default=20, help="Seconds to poll mail tab for a fresh code")
    otp.add_argument("--submit", action="store_true", help="Click the observed verify button after filling")
    otp.add_argument("--submit-target", default="", help="Explicit ref/selector for verify button")
    otp.add_argument("--fallback-handoff", action=argparse.BooleanOptionalAction, default=True,
                     help="Fall back to a tailnet handoff link if no code is found (default: on)")
    otp.add_argument("--timeout", type=int, default=600)

    ck = sub.add_parser("click", help="Click a target and wait for navigation, redirect, or SPA hydration")
    ck.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    ck.add_argument("target", help="Element ref or CSS selector (e.g. @e41)")
    ck.add_argument("--timeout", type=int, default=12)

    cred = sub.add_parser("credential", help="Owner types sign-in values into explicit fields on their phone")
    cred.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    cred.add_argument("--field", action="append", required=True, type=parse_field,
                      metavar="REF:LABEL[:KIND]", help="KIND is text, username, email, password, secret or otp")
    cred.add_argument("--timeout", type=int, default=600)
    cred.add_argument("--name", default="", help="Offer saving to the encrypted vault under this entry name")

    ver = sub.add_parser("verify", help="Full-screen (or cropped) interactive handoff for CAPTCHAs / 2FA")
    ver.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    group = ver.add_mutually_exclusive_group(required=False)
    group.add_argument("--ref")
    group.add_argument("--selector")
    group.add_argument("--full", action="store_true", help="Show the full viewport (default when no target given)")
    ver.add_argument("--mobile", action=argparse.BooleanOptionalAction, default=False,
                     help="Resize session viewport to 430x840 before streaming")
    ver.add_argument("--pad", type=int, default=24)
    ver.add_argument("--timeout", type=int, default=900)

    wt = sub.add_parser("wait", help="Wait for an SPA page or redirect to render interactive content")
    wt.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    wt.add_argument("--from-url", default="", help="Wait until the URL changes away from this URL and UI renders")
    wt.add_argument("--timeout", type=int, default=15)

    sp = sub.add_parser("sync-profile", help="Explicitly sync desktop Helium/Chrome profile into the persistent agent profile (on demand only)")
    sp.add_argument("--from", dest="source", default="helium:Default",
                    help="Source profile (default: helium:Default; also supports chrome:Default or a directory path)")
    sp.add_argument("--to", default="", help="Target persistent profile directory (default: configured persistent profile)")
    sp.add_argument("--dry-run", action="store_true", help="Report source/target status without modifying files")

    st = sub.add_parser("status", help="Show relay health, tailnet URL, persistent profile status, active sessions, and optional tab list")
    st.add_argument("--session", default="", help="Also list tabs for this session")

    args = parser.parse_args()
    if args.command == "status":
        cmd_status(args)
        return
    if args.command == "sync-profile":
        cmd_sync_profile(args, shlex.split(args.ab_args))
        return
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.session):
        fail("invalid_session")
    browser = Browser(args.session, shlex.split(args.ab_args))
    if args.command == "open":
        cmd_open(args, browser)
        return
    if args.command == "wait":
        cmd_wait(args, browser)
        return
    if args.command == "click":
        cmd_click(args, browser)
        return
    if args.command == "login":
        cmd_login(args, browser)
        return
    if args.command == "otp":
        cmd_otp(args, browser)
        return
    ensure_service()
    if args.command == "credential":
        cmd_credential(args, browser)
    else:
        cmd_verify(args, browser)


if __name__ == "__main__":
    main()
