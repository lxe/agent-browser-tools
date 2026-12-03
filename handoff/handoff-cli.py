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
from urllib.parse import quote, urlsplit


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
    if (r.width <= 4 || r.height <= 4) return false;
    try {
      const cs = el.ownerDocument.defaultView.getComputedStyle(el);
      if (cs.visibility === 'hidden' || cs.display === 'none' || parseFloat(cs.opacity || '1') === 0) return false;
    } catch (e) {}
    return true;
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
  const headings = [], buttons = [], errors = [], accountHints = [];
  let hasPw = false, hasOtp = false, busy = false, elemCount = 0;
  const emailHintRe = /(?:[a-zA-Z0-9._%+-]+|\*{2,}[a-zA-Z0-9._%+-]*)@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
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
    for (const el of collectDeep(doc, 'button, a[href], input, select, textarea, [role=button], [role=link]')) {
      if (vis(el)) elemCount++;
    }
    for (const bEl of collectDeep(doc, '[aria-busy="true"], [role="progressbar"]')) {
      if (vis(bEl)) { busy = true; break; }
    }
    for (const inp of collectDeep(doc, 'input')) {
      if (!inp || inp.disabled) continue;
      const r = inp.getBoundingClientRect();
      if (r.width <= 4 || r.height <= 4) continue;
      const type = (inp.type || 'text').toLowerCase();
      const ac = (inp.getAttribute('autocomplete') || '').toLowerCase();
      if (ac !== 'one-time-code' && !vis(inp)) continue;
      const hint = (type + ' ' + ac + ' ' + (inp.name || '') + ' ' + (inp.id || '') + ' ' + (inp.getAttribute('aria-label') || '')).toLowerCase();
      if (type === 'password') hasPw = true;
      if (ac === 'one-time-code' || /\b(otp|code|passcode|2fa|mfa|pin)\b/.test(hint)) hasOtp = true;
    }
    for (const err of collectDeep(doc, '[role=alert], .error, .alert-danger, [aria-invalid=true]')) {
      if (!vis(err)) continue;
      const t = err.textContent.replace(/\s+/g, ' ').trim();
      if (t && t.length < 180 && !errors.includes(t)) errors.push(t);
    }
    const docText = (doc.body?.innerText || '').slice(0, 4000);
    for (const m of docText.matchAll(emailHintRe)) {
      const h = m[0].toLowerCase();
      if (!accountHints.includes(h) && accountHints.length < 3) accountHints.push(h);
    }
  }
  const bodyText = (document.body?.innerText || '').trim();
  const bodyLen = bodyText.length;
  const shadowLen = headings.join(' ').length + buttons.join(' ').length;
  if (!busy && bodyLen > 0 && bodyLen < 120 && shadowLen < 20 && /^(loading|please wait|redirecting|signing in)\b/i.test(bodyText)) {
    busy = true;
  }
  return {
    url: location.href,
    title: document.title,
    headings,
    buttons,
    hasPasswordInput: hasPw,
    hasOtpInput: hasOtp,
    error: errors[0] || null,
    textLen: Math.max(bodyLen, shadowLen),
    elemCount,
    busy,
    accountHints,
  };
})()"""

PAGE_CONTAINS_TEXT_JS = r"""((needle) => {
  const want = (needle || '').toLowerCase();
  if (!want) return true;
  const checkNode = (root) => {
    if (!root) return false;
    const txt = (root.body ? root.body.innerText : root.textContent) || '';
    if (txt.toLowerCase().includes(want)) return true;
    if (!root.querySelectorAll) return false;
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot && checkNode(el.shadowRoot)) return true;
      if (el.tagName === 'IFRAME') {
        try {
          if (el.contentDocument && el.contentDocument.defaultView.origin === window.origin && checkNode(el.contentDocument)) return true;
        } catch (e) {}
      }
    }
    return false;
  };
  return checkNode(document);
})"""

PAGE_HAS_SELECTOR_JS = r"""((sel) => {
  if (!sel) return true;
  const vis = (el) => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const findIn = (root) => {
    if (!root || !root.querySelector) return false;
    try {
      const hit = root.querySelector(sel);
      if (hit && vis(hit)) return true;
    } catch (e) {}
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot && findIn(el.shadowRoot)) return true;
      if (el.tagName === 'IFRAME') {
        try {
          if (el.contentDocument && el.contentDocument.defaultView.origin === window.origin && findIn(el.contentDocument)) return true;
        } catch (e) {}
      }
    }
    return false;
  };
  return findIn(document);
})"""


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


def fail(code, status="error", exit_code=1, detail=None):
    out = {"status": status, "error": code}
    if detail:
        out["detail"] = str(detail)[:240]
    print(json.dumps(out), flush=True)
    sys.exit(exit_code)


def parse_viewport(spec):
    if not spec:
        return None
    m = re.fullmatch(r"\s*(\d{3,4})\s*[xX,]\s*(\d{3,4})\s*", str(spec))
    if not m:
        raise argparse.ArgumentTypeError("viewport must be WxH, for example 1280x800")
    w, h = int(m.group(1)), int(m.group(2))
    if not (240 <= w <= 3840 and 240 <= h <= 3840):
        raise argparse.ArgumentTypeError("viewport dimensions out of range (240..3840)")
    return (str(w), str(h))


class Browser:
    def __init__(self, session, ab_args):
        self.session = session
        self.ab_args = ab_args
        self.binary = os.environ.get("AGENT_BROWSER_HANDOFF_BIN", "agent-browser")
        self.last_error = ""

    def run(self, *command, session=True, check=True, allow_launch=False, timeout=60):
        self.last_error = ""
        argv = [self.binary, *self.ab_args] + (["--session", self.session] if session else []) + ["--json", *command]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.last_error = type(exc).__name__
            if check:
                fail("agent_browser_unavailable:" + command[0], detail=self.last_error)
            return None
        try:
            result = json.loads(proc.stdout or "{}")
        except ValueError:
            self.last_error = (proc.stderr or proc.stdout or "").strip()[:240]
            if check:
                fail("agent_browser_bad_output:" + command[0], detail=self.last_error or None)
            return None
        if not result.get("success", False):
            self.last_error = str(result.get("error") or proc.stderr or "").strip()[:240]
            if check:
                fail("agent_browser_failed:" + command[0], detail=self.last_error or None)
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

    def ensure_viewport(self, mobile, viewport=None):
        if viewport:
            self.run("set", "viewport", str(viewport[0]), str(viewport[1]), check=False)
            return [int(viewport[0]), int(viewport[1])]
        if mobile:
            self.run("set", "viewport", *MOBILE_VIEWPORT, check=False)
            return list(map(int, MOBILE_VIEWPORT))
        return None

    def tabs(self):
        return (self.run("tab", "list", check=False) or {}).get("tabs") or []

    def active_tab(self):
        active = [t for t in self.tabs() if t.get("active") and t.get("type", "page") == "page"]
        if len(active) != 1:
            return None
        return active[0]

    def active_target(self):
        tab = self.active_tab()
        if not tab or not isinstance(tab.get("targetId"), str):
            return None
        return tab["targetId"]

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

    def smart_click(self, target, check=False):
        """Click target, falling back to a trusted center-box click on upstream ::before/::after hit-test bugs."""
        if self.run("click", target, check=False) is not None:
            return True
        err = self.last_error
        if re.search(r"is covered by <::(before|after)>", err or ""):
            self.run("scrollintoview", target, check=False)
            box = self.run("get", "box", target, check=False)
            if isinstance(box, dict):
                try:
                    x = float(box["x"])
                    y = float(box["y"])
                    w = float(box["width"])
                    h = float(box["height"])
                except (KeyError, TypeError, ValueError):
                    w = h = 0.0
                if w > 0 and h > 0:
                    cx = f"{x + w / 2.0:.1f}"
                    cy = f"{y + h / 2.0:.1f}"
                    if (
                        self.run("mouse", "move", cx, cy, check=False) is not None
                        and self.run("mouse", "down", check=False) is not None
                        and self.run("mouse", "up", check=False) is not None
                    ):
                        return True
        if check:
            fail("agent_browser_failed:click", detail=err or self.last_error or None)
        return False

    def snapshot_text(self, interactive=True):
        args = ("snapshot", "-i") if interactive else ("snapshot",)
        snap = self.run(*args, check=False) or {}
        return snap.get("snapshot") or ""

    def has_text(self, text):
        if not text:
            return True
        expr = f"{PAGE_CONTAINS_TEXT_JS}({json.dumps(text)})"
        return bool((self.run("eval", expr, check=False) or {}).get("result"))

    def has_selector(self, selector):
        if not selector:
            return True
        expr = f"{PAGE_HAS_SELECTOR_JS}({json.dumps(selector)})"
        return bool((self.run("eval", expr, check=False) or {}).get("result"))

    def page_state(self):
        return (self.run("eval", PAGE_STATE_JS, check=False) or {}).get("result") or {}

    def wait_interactive(self, timeout=12, wait_text="", wait_selector=""):
        deadline = time.monotonic() + max(1, timeout)
        state = {}
        first_ready_at = None
        prev_sig = None
        stable_since = None
        while time.monotonic() < deadline:
            state = self.page_state()
            busy = bool(state.get("busy"))
            if wait_text or wait_selector:
                text_ok = self.has_text(wait_text) if wait_text else True
                sel_ok = self.has_selector(wait_selector) if wait_selector else True
                if text_ok and sel_ok and not busy:
                    return state, False
                time.sleep(0.35)
                continue
            has_ui = bool(
                state.get("textLen", 0) > 40
                and (
                    state.get("headings")
                    or state.get("buttons")
                    or state.get("hasPasswordInput")
                    or state.get("hasOtpInput")
                )
                and not busy
            )
            if has_ui:
                now = time.monotonic()
                if first_ready_at is None:
                    first_ready_at = now
                cur_sig = (state.get("url"), state.get("textLen", 0), state.get("elemCount", 0))
                if (
                    prev_sig is not None
                    and cur_sig[0] == prev_sig[0]
                    and abs(cur_sig[1] - prev_sig[1]) <= 16
                    and cur_sig[2] == prev_sig[2]
                ):
                    if stable_since is None:
                        stable_since = now
                    if now - stable_since >= 0.4:
                        return state, False
                else:
                    stable_since = now
                prev_sig = cur_sig
                # Cap stabilization delay so live ticking pages don't stall until deadline.
                if now - first_ready_at >= 2.5:
                    return state, False
            else:
                prev_sig = None
                stable_since = None
            time.sleep(0.35)
        return state, True

    def wait_post_submit(self, before_state, timeout=10, require_url_change=False, wait_text="", wait_selector=""):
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
            time.sleep(0.4)
            self.run("frame", "main", check=False)
            last = self.page_state()
            busy = bool(last.get("busy"))
            if wait_text or wait_selector:
                text_ok = self.has_text(wait_text) if wait_text else True
                sel_ok = self.has_selector(wait_selector) if wait_selector else True
                url_ok = (not require_url_change) or (bool(last.get("url")) and last.get("url") != before_url)
                if url_ok and text_ok and sel_ok and not busy:
                    return last, False
                continue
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
            if url_ok and sig != before_sig and has_ui and not busy and last.get("textLen", 0) > 20:
                if changed_at is None:
                    changed_at = time.monotonic()
                elif time.monotonic() - changed_at >= 0.6:
                    return last, False
            elif not has_ui or busy:
                changed_at = None
        return last, True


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


def find_vault_meta(url):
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
        return exact[0]
    same_site = data.get("same_site") or []
    if len(same_site) == 1:
        return same_site[0]
    return None


def find_vault_entry(url):
    meta = find_vault_meta(url)
    return meta.get("name") if isinstance(meta, dict) else None


def resolve_tab_spec(tabs, spec, exclude_target_id=None):
    """Resolve a tab reference given as t<N>, label, CDP targetId, or 0-based index."""
    if spec is None:
        return None
    raw = str(spec).strip()
    if not raw:
        return None
    for t in tabs:
        tid = t.get("targetId")
        if not tid or tid == exclude_target_id:
            continue
        if raw in (t.get("tabId"), t.get("label"), tid):
            return tid
    if raw.isdigit():
        idx = int(raw)
        if 0 <= idx < len(tabs):
            tid = tabs[idx].get("targetId")
            if tid and tid != exclude_target_id:
                return tid
    return None


def configured_mail_urls():
    p = config_path()
    if p.is_file():
        try:
            raw = json.loads(p.read_text())
            urls = raw.get("mail_urls")
            if isinstance(urls, list):
                clean = [u.strip() for u in urls if isinstance(u, str) and u.strip().startswith("https://")]
                if clean:
                    return clean[:4]
        except Exception:
            pass
    return ["https://mail.google.com/"]


def gmail_url_for_account(email):
    return "https://mail.google.com/mail/u/?authuser=" + quote(email.strip(), safe="@._+-")


def infer_otp_hints(current_url, page_state, explicit_account=""):
    """Collect exact email and domain hints for multi-account Gmail selection (never reads inputs)."""
    emails, domains = [], []

    def add_hint(val):
        v = (val or "").strip().lower()
        if "@" not in v:
            return
        local, dom = v.rsplit("@", 1)
        if dom and "." in dom and dom not in domains:
            domains.append(dom)
        if local and "*" not in local and not local.startswith("•") and v not in emails:
            emails.append(v)

    if explicit_account:
        add_hint(explicit_account)
    meta = find_vault_meta(current_url)
    if isinstance(meta, dict):
        add_hint(meta.get("username") or "")
    for h in (page_state or {}).get("accountHints") or []:
        add_hint(h)
    return emails, domains


def attach_post_submit(result, state, timed_out=False):
    for key in ("url", "title", "headings", "buttons", "hasPasswordInput", "hasOtpInput", "error"):
        if key in state:
            result[key] = state[key]
    if timed_out:
        result["timed_out"] = True


def attach_snapshot(out, browser, args):
    if getattr(args, "snapshot_i", False):
        out["snapshot"] = browser.snapshot_text(interactive=True)
    elif getattr(args, "snapshot", False):
        out["snapshot"] = browser.snapshot_text(interactive=False)


def ensure_active_target(browser, target_id):
    if target_id and browser.active_target() != target_id:
        browser.run("tab", target_id, check=False)


def detect_otp_target(browser):
    browser.run("frame", "main", check=False)
    detected = (browser.run("eval", DETECT_LOGIN_JS) or {}).get("result") or {}
    if detected.get("frameSelector"):
        browser.run("frame", detected["frameSelector"])
    resolved, det_submit = resolve_refs_from_snapshot(
        browser, detected.get("fields") or [], detected.get("submit")
    )
    otp_field = next((f for f in resolved if f["kind"] == "otp"), resolved[0] if len(resolved) == 1 else None)
    return otp_field, det_submit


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
        tab_cmd = ["tab", "new"]
        if args.label:
            tab_cmd.extend(["--label", args.label])
        tab_cmd.append(args.url)
        data = browser.run(*tab_cmd, allow_launch=True)
    else:
        data = browser.run("open", args.url, allow_launch=True)
    vp = browser.ensure_viewport(args.mobile, args.viewport)
    should_wait = bool(args.wait or args.wait_text or args.wait_selector)
    timed_out = False
    if should_wait:
        state, timed_out = browser.wait_interactive(
            timeout=args.timeout, wait_text=args.wait_text, wait_selector=args.wait_selector
        )
        url, title = state.get("url") or args.url, state.get("title") or ""
    else:
        url = (data or {}).get("url") or (browser.run("get", "url", check=False) or {}).get("url") or args.url
        title = (data or {}).get("title") or (browser.run("get", "title", check=False) or {}).get("title") or ""
    active = browser.active_tab() or {}
    out = {
        "status": "open", "session": args.session, "url": url, "title": title,
        "viewport": vp,
    }
    if active.get("tabId"):
        out["tabId"] = active["tabId"]
    if args.label or active.get("label"):
        out["label"] = args.label or active.get("label")
    if timed_out:
        out["timed_out"] = True
    if ephemeral_profile:
        out["ephemeral"] = True
        out["profile"] = ephemeral_profile
    attach_snapshot(out, browser, args)
    print(json.dumps(out), flush=True)


def cmd_sync_profile(args, ab_args):
    target = Path(args.to).expanduser() if args.to else (configured_persistent_profile(ab_args) or DEFAULT_PERSISTENT_PROFILE)
    res = sync_profile(args.source, target, dry_run=args.dry_run)
    print(json.dumps(res, indent=2), flush=True)
    sys.exit(0 if res.get("status") in ("synced", "dry_run") else 1)


def cmd_wait(args, browser):
    browser.preflight()
    if args.from_url:
        state, timed_out = browser.wait_post_submit(
            {"url": args.from_url}, timeout=args.timeout, require_url_change=True,
            wait_text=args.wait_text, wait_selector=args.wait_selector,
        )
    elif args.until_change:
        before = browser.page_state()
        state, timed_out = browser.wait_post_submit(
            before, timeout=args.timeout, require_url_change=False,
            wait_text=args.wait_text, wait_selector=args.wait_selector,
        )
    else:
        state, timed_out = browser.wait_interactive(
            timeout=args.timeout, wait_text=args.wait_text, wait_selector=args.wait_selector,
        )
    out = {"status": "ready"}
    attach_post_submit(out, state, timed_out=timed_out)
    attach_snapshot(out, browser, args)
    print(json.dumps(out), flush=True)


def cmd_click(args, browser):
    browser.preflight()
    before = browser.page_state()
    browser.smart_click(args.target, check=True)
    after, timed_out = browser.wait_post_submit(
        before, timeout=args.timeout, wait_text=args.wait_text, wait_selector=args.wait_selector
    )
    out = {"status": "clicked", "target": args.target}
    attach_post_submit(out, after, timed_out=timed_out)
    attach_snapshot(out, browser, args)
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
            tab_cmd = ["tab", "new"]
            if args.label:
                tab_cmd.extend(["--label", args.label])
            tab_cmd.append(args.url)
            browser.run(*tab_cmd, allow_launch=True)
        else:
            browser.run("open", args.url, allow_launch=True)
        browser.ensure_viewport(args.mobile, args.viewport)
        browser.wait_interactive(timeout=10)
    else:
        browser.preflight()
        if args.viewport or args.mobile:
            browser.ensure_viewport(args.mobile, args.viewport)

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
        if btn and browser.smart_click(btn):
            after, timed_out = browser.wait_post_submit(before_state)
            res = {"status": "autofilled", "fields": [f["label"] for f in fields], "submitted": True}
            attach_post_submit(res, after, timed_out=timed_out)
            attach_snapshot(res, browser, args)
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
                clicked = browser.smart_click(btn) if (args.submit and btn) else False
                if not args.submit:
                    res = {"status": "vault_login", "entry": vault_entry, "fields": fill_res.get("fields") or [], "submitted": False}
                    attach_snapshot(res, browser, args)
                    finish(res)
                if clicked:
                    after, timed_out = browser.wait_post_submit(before_state, timeout=9)
                    progressed = (
                        after.get("url") != before_state.get("url")
                        or not after.get("hasPasswordInput")
                        or after.get("hasOtpInput")
                    ) and not after.get("error")
                    if progressed:
                        res = {"status": "vault_login", "entry": vault_entry, "fields": fill_res.get("fields") or [], "submitted": True}
                        attach_post_submit(res, after, timed_out=timed_out)
                        attach_snapshot(res, browser, args)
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
            clicked = browser.smart_click(btn)
            result["submitted"] = clicked
            if clicked:
                after, timed_out = browser.wait_post_submit(before_state)
                attach_post_submit(result, after, timed_out=timed_out)
        else:
            result["submitted"] = False
    attach_snapshot(result, browser, args)
    finish(result)


def cmd_otp(args, browser):
    browser.preflight()
    browser.run("stream", "disable", check=False)
    if cdp_bridge is None:
        fail("cdp_bridge_unavailable")

    before_state = browser.page_state()
    current_url = before_state.get("url") or (browser.run("get", "url").get("url") or "")
    origin = origin_from_url(current_url)
    allow_loop = is_loopback_http(current_url)
    active_target_id = browser.active_target()
    cdp_ws = browser.cdp_url()

    # Select or open background mail tab(s) BEFORE resolving @refs, because stock
    # agent-browser activates newly created targets when pinTab is off.
    mail_target_ids = []
    if active_target_id and cdp_ws:
        tabs = browser.tabs()
        if args.from_tab is not None:
            mid = resolve_tab_spec(tabs, args.from_tab, exclude_target_id=active_target_id)
            if mid:
                mail_target_ids = [mid]
        else:
            emails, domains = infer_otp_hints(current_url, before_state, args.account)
            open_mail = []
            for t in tabs:
                tid = t.get("targetId")
                if not tid or tid == active_target_id or t.get("active"):
                    continue
                u = t.get("url") or ""
                if u.startswith("https://mail.google.com/") or (
                    allow_loop and (u.startswith("http://127.0.0.1:") or u.startswith("http://localhost:")) and "/mail" in u
                ):
                    open_mail.append(t)

            def mail_rank(tab):
                hay = ((tab.get("title") or "") + " " + (tab.get("url") or "")).lower()
                if any(em in hay for em in emails):
                    return 0
                if any(dom in hay for dom in domains):
                    return 1
                return 2

            open_mail.sort(key=mail_rank)
            mail_target_ids = [t["targetId"] for t in open_mail]
            has_hint_match = bool(open_mail and mail_rank(open_mail[0]) < 2)

            if args.open_gmail and not allow_loop:
                urls_to_open = []
                if args.mail_url:
                    if not any((t.get("url") or "").startswith(args.mail_url) for t in open_mail):
                        urls_to_open.append(args.mail_url)
                elif emails and not has_hint_match:
                    urls_to_open.append(gmail_url_for_account(emails[0]))
                elif not has_hint_match:
                    for cu in configured_mail_urls():
                        if not any((t.get("url") or "").startswith(cu) for t in open_mail):
                            urls_to_open.append(cu)
                opened_new = []
                for mu in urls_to_open:
                    try:
                        nid = asyncio.run(cdp_bridge.cdp_open_background_tab(cdp_ws, mu, wait_seconds=8))
                    except Exception:
                        nid = None
                    if nid and nid not in mail_target_ids:
                        opened_new.append(nid)
                # Put newly opened hinted/configured account tabs ahead of non-matching tabs.
                mail_target_ids = opened_new + mail_target_ids
                if opened_new:
                    ensure_active_target(browser, active_target_id)

    # Always make sure we are back on the login tab before resolving or validating @refs.
    ensure_active_target(browser, active_target_id)

    target = args.target
    label = args.label
    submit_target = args.submit_target
    if target:
        # If an explicit @ref was invalidated by a newly discovered tab, re-detect cleanly.
        box = browser.run("get", "box", target, check=False)
        if not isinstance(box, dict) or not box.get("width") or not box.get("height"):
            otp_field, det_submit = detect_otp_target(browser)
            if otp_field:
                target = otp_field["target"]
                label = label or otp_field["label"]
                if not submit_target:
                    submit_target = det_submit
    else:
        otp_field, det_submit = detect_otp_target(browser)
        if not otp_field:
            fail("no_otp_field_detected")
        target = otp_field["target"]
        label = label or otp_field["label"]
        if not submit_target:
            submit_target = det_submit
    label = label or "Verification Code"

    if not active_target_id or not cdp_ws:
        result = {"status": "failed", "detail": "cdp_unavailable"}
    elif not mail_target_ids:
        result = {"status": "no_mail_tab"}
    else:
        # Keep background Gmail tabs unthrottled while polling so XHR/thread renders aren't stalled.
        live_tabs = []
        for mid in mail_target_ids:
            if not allow_loop:
                if browser.run("tab", "keep", "live", mid, check=False) is not None:
                    live_tabs.append(mid)
        try:
            result = asyncio.run(cdp_bridge.cdp_email_otp(
                cdp_ws, active_target_id, mail_target_ids, browser.async_focus,
                origin, args.sender, target, label=label, wait_seconds=args.wait,
                allow_http_loopback=allow_loop,
            ))
        except cdp_bridge.CdpError as exc:
            result = {"status": "failed", "detail": exc.code}
        finally:
            for mid in live_tabs:
                browser.run("tab", "keep", "throttled", mid, check=False)
            ensure_active_target(browser, active_target_id)

    if result.get("status") != "filled" and args.fallback_handoff:
        ensure_active_target(browser, active_target_id)
        box = browser.run("get", "box", target, check=False)
        if not isinstance(box, dict) or not box.get("width") or not box.get("height"):
            otp_field, det_submit = detect_otp_target(browser)
            if otp_field:
                target = otp_field["target"]
                label = label or otp_field["label"]
                if not submit_target:
                    submit_target = det_submit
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
        ensure_active_target(browser, active_target_id)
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
            clicked = browser.smart_click(submit_target)
            result["submitted"] = clicked
            if clicked:
                after, timed_out = browser.wait_post_submit(before_state)
                attach_post_submit(result, after, timed_out=timed_out)
            else:
                after = browser.page_state()
                if before_state.get("hasOtpInput") and not after.get("hasOtpInput"):
                    result["submitted"] = True
                    attach_post_submit(result, after)
    attach_snapshot(result, browser, args)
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
        out["tab_count"] = len(tabs)
        if len(tabs) > 8:
            out["warning"] = "many_open_tabs"
        out["tabs"] = [
            {
                "index": idx,
                "tabId": t.get("tabId"),
                **({"label": t.get("label")} if t.get("label") else {}),
                "active": t.get("active"),
                "url": t.get("url"),
                "title": t.get("title"),
            }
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
    op.add_argument("--label", default="", help="Optional tab label when used with --new-tab (e.g. docs, billing)")
    op.add_argument("--mobile", action=argparse.BooleanOptionalAction, default=True,
                    help="Set 430x840 mobile viewport (default: on; pass --no-mobile for desktop)")
    op.add_argument("--viewport", type=parse_viewport, default=None,
                    help="Explicit viewport WxH (e.g. 1280x800; overrides --mobile)")
    op.add_argument("--wait", action="store_true", help="Wait until interactive content renders and stabilizes")
    op.add_argument("--wait-text", default="", help="Wait until this text appears on the page (implies --wait)")
    op.add_argument("--wait-selector", default="", help="Wait until this CSS selector is visible (implies --wait)")
    op.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    op.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
    op.add_argument("--ephemeral", action="store_true",
                    help="Clone the persistent agent profile into a temp dir for parallel isolated work (never syncs desktop Helium)")
    op.add_argument("--timeout", type=int, default=12)

    lg = sub.add_parser("login", help="Autofill -> encrypted vault -> tailnet handoff login workflow")
    lg.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    lg.add_argument("--url", default="", help="Optional URL to open before detecting fields")
    lg.add_argument("--new-tab", action="store_true", help="Open --url in a new tab")
    lg.add_argument("--label", default="", help="Optional tab label when opening --url --new-tab")
    lg.add_argument("--mobile", action=argparse.BooleanOptionalAction, default=True,
                    help="Use 430x840 mobile viewport when opening (default: on)")
    lg.add_argument("--viewport", type=parse_viewport, default=None,
                    help="Explicit viewport WxH (e.g. 1280x800; overrides --mobile)")
    lg.add_argument("--ephemeral", action="store_true",
                    help="Clone the persistent agent profile into a temp dir when opening --url")
    lg.add_argument("--field", action="append", type=parse_field, default=[],
                    metavar="REF:LABEL[:KIND]", help="Override auto-detected fields")
    lg.add_argument("--name", default="", help="Offer saving to the encrypted vault under this entry name")
    lg.add_argument("--submit", action="store_true", help="Click the observed sign-in button and return post-submit state")
    lg.add_argument("--submit-target", default="", help="Explicit ref/selector for submit button with --submit")
    lg.add_argument("--no-vault", action="store_true", help="Skip automatic encrypted vault lookup")
    lg.add_argument("--force-handoff", action="store_true", help="Skip autofill and vault; always send tailnet link")
    lg.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    lg.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
    lg.add_argument("--timeout", type=int, default=600)

    otp = sub.add_parser("otp", help="Extract a fresh email OTP from an open Gmail tab inside the daemon (zero code exposure)")
    otp.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    otp.add_argument("--sender", default="", help="Expected sender/service keyword (e.g. acme, github)")
    otp.add_argument("--from-tab", default=None,
                     help="Explicit mail tab (t<N>, label, CDP targetId, or 0-based index; auto-finds/opens Gmail if omitted)")
    otp.add_argument("--account", default="",
                     help="Gmail account email for multi-account authuser selection (auto-inferred from vault/page when possible)")
    otp.add_argument("--mail-url", default="",
                     help="Explicit Gmail inbox URL to open if not already open (e.g. https://mail.google.com/mail/u/1/)")
    otp.add_argument("--open-gmail", action=argparse.BooleanOptionalAction, default=True,
                     help="Auto-open Gmail in a background tab if no matching mail tab is open yet (default: on)")
    otp.add_argument("--target", default="", help="Explicit OTP input ref/selector (auto-detected if omitted)")
    otp.add_argument("--label", default="", help="Label for the OTP field")
    otp.add_argument("--wait", type=int, default=20, help="Seconds to poll mail tab for a fresh code")
    otp.add_argument("--submit", action="store_true", help="Click the observed verify button after filling")
    otp.add_argument("--submit-target", default="", help="Explicit ref/selector for verify button")
    otp.add_argument("--fallback-handoff", action=argparse.BooleanOptionalAction, default=True,
                     help="Fall back to a tailnet handoff link if no code is found (default: on)")
    otp.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    otp.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
    otp.add_argument("--timeout", type=int, default=600)

    ck = sub.add_parser("click", help="Click a target and wait for navigation, redirect, or SPA hydration")
    ck.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    ck.add_argument("target", help="Element ref or CSS selector (e.g. @e41)")
    ck.add_argument("--wait-text", default="", help="Wait until this text appears after clicking")
    ck.add_argument("--wait-selector", default="", help="Wait until this CSS selector is visible after clicking")
    ck.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    ck.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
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

    wt = sub.add_parser("wait", help="Wait for an SPA page, redirect, text, or out-of-band approval change")
    wt.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    wt.add_argument("--from-url", default="", help="Wait until the URL changes away from this URL and UI renders")
    wt.add_argument("--until-change", action="store_true",
                    help="Wait until URL, title, headings, or inputs change from current state (e.g. push 2FA approval)")
    wt.add_argument("--wait-text", "--text", dest="wait_text", default="",
                    help="Wait until this text appears on the page")
    wt.add_argument("--wait-selector", "--selector", dest="wait_selector", default="",
                    help="Wait until this CSS selector is visible")
    wt.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    wt.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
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
