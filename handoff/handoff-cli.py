#!/usr/bin/env python3
"""Cohesive tailnet human-handoff CLI for Agent Browser.

Automates repeatable browser workflows (mobile/custom viewports, SPA waits,
autofill -> encrypted vault -> tailnet handoff escalation, generic stdin CDP
fill for Shadow DOM / iframe / controlled inputs, and full-screen mobile
verification proxy):

  agent-browser-handoff open [--session main] https://example.com [--new-tab] [--wait] [--ephemeral]
  agent-browser-handoff login [--session main] [--url URL] [--name ENTRY] [--username USER] [--no-wait] [--submit]
  agent-browser-handoff fill [--session main] TARGET --stdin [--submit] [--submit-target @eN]
  agent-browser-handoff click [--session main] TARGET [--timeout 12]
  agent-browser-handoff verify [--session main] [--ref @e7 | --selector CSS | --full] [--no-wait]
  agent-browser-handoff credential [--session main] --field @e3:Email --field @e5:Password [--username USER] [--no-wait]
  agent-browser-handoff await REQUEST_ID [--session main] [--submit] [--submit-target @eN] [--snapshot-i]
  agent-browser-handoff sync-profile [--from helium:Default] [--to PATH] [--dry-run]
  agent-browser-handoff wait [--session main] [--from-url URL | --until-change] [--timeout 15]
  agent-browser-handoff state [--session main] [--scope CSS]
  agent-browser-handoff download [--session main] TARGET PATH
  agent-browser-handoff recover [--session main]
  agent-browser-handoff camera [--session main] [--grant ORIGIN [--seconds N] | --test ORIGIN [--device NAME] | --set-image PATH_OR_URL | --images [DIR] | --clear | --phone LOGIN_URL --qr PNG]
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

EXIT = {"filled": 0, "done": 0, "vault_login": 0, "autofilled": 0, "handoff_ready": 0, "cancelled": 2, "expired": 3}
ENV_SECRET_RE = re.compile(r"PASSWORD|SECRET|TOKEN|KEY|HEADERS|CREDENTIAL")
MOBILE_VIEWPORT = ("430", "840")
DEFAULT_SESSION = "main"
DEFAULT_PERSISTENT_PROFILE = Path.home() / ".agent-browser" / "profiles" / "helium-agent"
DEFAULT_VIRTUAL_CAMERA = os.environ.get("AGENT_BROWSER_DEFAULT_CAMERA", "Virtual Webcam")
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
    const pwIndex = inputs.findIndex(el => {
      const type = (el.type || 'text').toLowerCase();
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      return type === 'password' || ac.includes('password');
    });
    const pwForm = pwIndex >= 0 ? inputs[pwIndex].form : null;
    const fields = [];
    let hasPw = pwIndex >= 0;
    let hasIdentifier = false;
    for (let idx = 0; idx < inputs.length; idx++) {
      const el = inputs[idx];
      const type = (el.type || 'text').toLowerCase();
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      const lbl = labelFor(el).replace(/\u00a0/g, ' ').trim();
      let kind = '';
      if (type === 'password' || ac.includes('password')) {
        kind = 'password';
      } else if (ac === 'one-time-code') {
        kind = 'otp';
      } else if (type === 'email' || ac === 'email') {
        kind = 'email'; hasIdentifier = true;
      } else if (ac === 'username') {
        kind = 'username'; hasIdentifier = true;
      }
      if (!kind) continue;
      const inShadow = (typeof el.getRootNode === 'function' ? el.getRootNode() : doc) !== doc;
      const cleanLabel = (lbl || (kind === 'password' ? 'Password' : kind === 'email' ? 'Email' : kind === 'otp' ? 'Code' : 'Username')).slice(0, 60);
      fields.push({ idx, label: cleanLabel, kind, selector: inShadow ? '' : cssFor(el), inShadow, hasValue: el.value.length > 0 });
    }
    // Structural fallback (language-agnostic): if a password field exists with no explicit
    // type=email / autocomplete=username field, pair it with the immediately preceding text/tel input.
    if (hasPw && !hasIdentifier) {
      for (let i = pwIndex - 1; i >= 0; i--) {
        const el = inputs[i];
        const type = (el.type || 'text').toLowerCase();
        if (type !== 'text' && type !== 'tel' && type !== '') continue;
        if (pwForm && el.form && el.form !== pwForm) continue;
        const lbl = labelFor(el).replace(/\u00a0/g, ' ').trim();
        const inShadow = (typeof el.getRootNode === 'function' ? el.getRootNode() : doc) !== doc;
        fields.unshift({ idx: i, label: (lbl || 'Username').slice(0, 60), kind: 'username', selector: inShadow ? '' : cssFor(el), inShadow, hasValue: el.value.length > 0 });
        break;
      }
    }
    fields.sort((a, b) => a.idx - b.idx);
    const cleanFields = fields.map(({ idx, ...rest }) => rest);
    const buttons = [];
    for (const b of collectDeep(doc, 'button, input[type=submit]')) {
      if (!vis(b) || b.disabled) continue;
      const explicitType = (b.getAttribute('type') || '').toLowerCase();
      const isSubmit = b.tagName === 'INPUT'
        ? explicitType === 'submit'
        : (explicitType === 'submit' || (!explicitType && Boolean(b.form)));
      if (!isSubmit) continue;
      const text = (b.tagName === 'INPUT' ? b.value : b.textContent || '').replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim();
      const inShadow = (typeof b.getRootNode === 'function' ? b.getRootNode() : doc) !== doc;
      const sameForm = Boolean(pwForm && b.form === pwForm);
      buttons.push({ label: text.slice(0, 60) || 'Submit', selector: inShadow ? '' : cssFor(b), inShadow, priority: sameForm ? 2 : 1 });
    }
    buttons.sort((a, b) => b.priority - a.priority);
    const score = (hasPw ? 10 : 0) + cleanFields.length * 2 + (buttons.length ? 1 : 0);
    return { fields: cleanFields, submit: buttons[0] || null, score };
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
  const headings = [], buttons = [], errors = [];
  let hasPw = false, hasOtp = false, busy = false, elemCount = 0;
  // Accessible-name widgets often render the label twice ("CancelCancel"); collapse exact doubles.
  const clean = s => {
    s = (s || '').replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim();
    const h = s.length / 2;
    return (s.length > 2 && s.length % 2 === 0 && s.slice(0, h) === s.slice(h)) ? s.slice(0, h) : s;
  };
  for (const doc of docs) {
    for (const h of collectDeep(doc, 'h1,h2,h3')) {
      if (!vis(h)) continue;
      const t = clean(h.textContent);
      if (t && t.length <= 160 && !headings.includes(t) && headings.length < 4) headings.push(t.slice(0, 80));
    }
    for (const b of collectDeep(doc, 'button, input[type=submit]')) {
      if (!vis(b) || b.disabled) continue;
      const t = clean(b.tagName === 'INPUT' ? b.value : b.textContent);
      if (t && !buttons.includes(t) && buttons.length < 5) buttons.push(t.slice(0, 40));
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
      if (type === 'password') hasPw = true;
      if (ac === 'one-time-code') hasOtp = true;
    }
    for (const err of collectDeep(doc, '[role=alert], [aria-invalid=true]')) {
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
    elemCount,
    busy,
    ready: document.readyState,
    resources: (performance.getEntriesByType && performance.getEntriesByType('resource').length) || 0,
  };
})()"""

# Read-only structured page state: every visible form control with its label and current value
# (passwords are redacted to a length), selected files, open dialogs/forms with their visible text,
# selected/pressed tokens, alerts, and focus. Generic HTML/ARIA only; traverses open shadow DOMs and
# same-origin iframes. This is what `snapshot -i` omits (chips, attachments, field values).
STATE_JS = r"""((scope) => {
  const vis = el => {
    if (!el) return false;
    const r = el.getBoundingClientRect();
    if (r.width <= 2 || r.height <= 2) return false;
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
      for (const el of node.querySelectorAll('*')) if (el.shadowRoot) walk(el.shadowRoot);
    };
    walk(root);
    return out;
  };
  const norm = s => (s || '').replace(/\u00a0/g, ' ').replace(/\s+/g, ' ').trim();
  const roots = [document];
  for (const fr of collectDeep(document, 'iframe')) {
    try { if (fr.contentDocument && fr.contentDocument.defaultView.origin === window.origin) roots.push(fr.contentDocument); } catch (e) {}
  }
  let scoped = null;
  if (scope) {
    for (const r of roots) { try { scoped = collectDeep(r, scope)[0] || null; } catch (e) {} if (scoped) break; }
    if (!scoped) return { error: 'scope_not_found' };
  }
  const scan = scoped ? [scoped] : roots;
  const nameOf = el => {
    const doc = el.ownerDocument;
    const root = (typeof el.getRootNode === 'function' ? el.getRootNode() : doc) || doc;
    const a = el.getAttribute('aria-label');
    if (a && norm(a)) return norm(a);
    const lby = el.getAttribute('aria-labelledby');
    if (lby) {
      const t = lby.split(/\s+/).map(id => ((root.getElementById ? root.getElementById(id) : null) || doc.getElementById(id))?.textContent || '').join(' ');
      if (norm(t)) return norm(t);
    }
    if (el.id) {
      let l = null;
      try { l = (root.querySelector && root.querySelector('label[for="' + CSS.escape(el.id) + '"]')) || doc.querySelector('label[for="' + CSS.escape(el.id) + '"]'); } catch (e) {}
      if (l && norm(l.textContent)) return norm(l.textContent);
    }
    const pl = el.closest && el.closest('label');
    if (pl && norm(pl.textContent)) return norm(pl.textContent);
    return norm(el.placeholder || el.title || el.name || el.id || '');
  };
  const FIELD_SEL = 'input, textarea, select, [contenteditable=""], [contenteditable="true"], [role=textbox], [role=combobox], [role=searchbox], [role=switch], [role=checkbox], [role=radio], [role=slider], [role=spinbutton]';
  const fields = [], files = [], dialogs = [], selected = [], alerts = [], buttons = [];
  const seen = new Set();
  for (const root of scan) {
    for (const el of collectDeep(root, FIELD_SEL)) {
      if (seen.has(el)) continue; seen.add(el);
      const tag = el.tagName.toLowerCase();
      const type = tag === 'input' ? (el.type || 'text').toLowerCase() : '';
      if (type === 'file') {
        const names = el.files ? Array.from(el.files).map(f => f.name) : [];
        if (names.length) files.push({ label: nameOf(el), files: names.slice(0, 20) });
        continue;
      }
      if (type === 'hidden' || type === 'submit' || type === 'button' || type === 'reset' || type === 'image') continue;
      if (!vis(el)) continue;
      const role = el.getAttribute('role') || (tag === 'input' ? type : tag);
      const f = { label: nameOf(el).slice(0, 80), role };
      if (type === 'password') {
        f.value = el.value ? '<redacted ' + el.value.length + ' chars>' : '';
      } else if (type === 'checkbox' || type === 'radio' || role === 'checkbox' || role === 'radio' || role === 'switch') {
        f.checked = el.checked !== undefined ? !!el.checked : el.getAttribute('aria-checked') === 'true';
      } else if (tag === 'select') {
        f.value = norm(Array.from(el.selectedOptions || []).map(o => o.textContent).join(', ')).slice(0, 120);
      } else if (tag === 'input' || tag === 'textarea') {
        f.value = String(el.value || '').slice(0, 200);
      } else {
        f.value = norm(el.innerText || el.textContent).slice(0, 200);
      }
      if (el.required || el.getAttribute('aria-required') === 'true') f.required = true;
      if (el.disabled || el.getAttribute('aria-disabled') === 'true') f.disabled = true;
      if (el.getAttribute('aria-invalid') === 'true' || (el.validity && !el.validity.valid && el.value)) f.invalid = true;
      if (el.ownerDocument.activeElement === el) f.focused = true;
      fields.push(f);
      if (fields.length >= 60) break;
    }
    for (const el of collectDeep(root, '[aria-selected="true"], [aria-pressed="true"], [aria-checked="true"], [aria-current]:not([aria-current="false"])')) {
      if (!vis(el) || FIELD_SEL && el.matches && el.matches('input, textarea, select')) continue;
      const t = norm(el.getAttribute('aria-label') || el.innerText || el.textContent).slice(0, 80);
      if (t && !selected.includes(t) && selected.length < 12) selected.push(t);
    }
    for (const el of collectDeep(root, '[role=alert], [role=status], [aria-live="assertive"]')) {
      if (!vis(el)) continue;
      const t = norm(el.innerText || el.textContent);
      if (t && t.length < 240 && !alerts.includes(t) && alerts.length < 6) alerts.push(t);
    }
    for (const el of collectDeep(root, 'button, [role=button], input[type=submit], input[type=button]')) {
      if (!vis(el)) continue;
      const t = norm(el.getAttribute('aria-label') || (el.tagName === 'INPUT' ? el.value : el.innerText || el.textContent)).slice(0, 50);
      if (!t) continue;
      const dis = el.disabled || el.getAttribute('aria-disabled') === 'true';
      const key = t + (dis ? '!' : '');
      if (!buttons.some(b => b.key === key) && buttons.length < 24) buttons.push({ key, label: t, ...(dis ? { disabled: true } : {}) });
    }
    if (!scoped) {
      for (const el of collectDeep(root, '[role=dialog], [role=alertdialog], dialog[open], form')) {
        if (!vis(el)) continue;
        const text = norm(el.innerText || el.textContent);
        if (!text) continue;
        // Names that exist only as aria-labels on non-control descendants (chips, tokens, attachments).
        const hidden = [];
        for (const x of el.querySelectorAll('[aria-label]')) {
          if (x.matches('button, input, textarea, select, a, [role=button], [role=textbox], [role=combobox]')) continue;
          const a = norm(x.getAttribute('aria-label'));
          if (a && !text.includes(a) && !hidden.includes(a) && hidden.length < 12) hidden.push(a.slice(0, 120));
        }
        dialogs.push({ kind: el.getAttribute('role') || el.tagName.toLowerCase(), label: nameOf(el).slice(0, 60), text: text.slice(0, 700), ...(hidden.length ? { labelled: hidden } : {}) });
        if (dialogs.length >= 4) break;
      }
    } else {
      dialogs.push({ kind: 'scope', text: norm(scoped.innerText || scoped.textContent).slice(0, 1500) });
    }
  }
  const ae = document.activeElement;
  return {
    url: location.href,
    title: document.title,
    focused: ae && ae !== document.body ? { tag: ae.tagName.toLowerCase(), label: nameOf(ae).slice(0, 60) } : null,
    fields, files, dialogs, selected, alerts,
    buttons: buttons.map(({ key, ...rest }) => rest),
  };
})"""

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


TRANSIENT_RE = re.compile(
    r"Resource temporarily unavailable|no response came back|CDP command timed out|"
    r"tab is not responding|Failed to read|os error 11", re.I)
HUNG_TAB_RE = re.compile(r"tab is not responding|CDP command timed out", re.I)
# Commands that only read state (safe to retry once after a transient daemon/tab hiccup).
IDEMPOTENT = frozenset({"snapshot", "get", "tab", "wait", "screenshot", "frame", "session", "stream",
                        "scrollintoview", "focus", "highlight", "console", "errors"})


def is_transient_error(text):
    return bool(TRANSIENT_RE.search(text or ""))


class Browser:
    def __init__(self, session, ab_args):
        self.session = session
        self.ab_args = ab_args
        self.binary = os.environ.get("AGENT_BROWSER_HANDOFF_BIN", "agent-browser")
        self.last_error = ""
        self._fail_code = ""

    def run(self, *command, session=True, check=True, allow_launch=False, timeout=60, retry=None):
        """Run one agent-browser command; retries once on transient daemon/tab errors if it only reads."""
        if retry is None:
            retry = command[0] in IDEMPOTENT and not (command[0] == "tab" and len(command) > 1 and command[1] in ("new", "close"))
        result = self._run_once(*command, session=session, check=False, allow_launch=allow_launch, timeout=timeout)
        if result is None and retry and is_transient_error(self.last_error):
            time.sleep(0.7)
            result = self._run_once(*command, session=session, check=False, allow_launch=allow_launch, timeout=timeout)
        if result is None and check:
            err = self.last_error
            hint = " (run: agent-browser-handoff recover)" if HUNG_TAB_RE.search(err or "") else ""
            fail(self._fail_code or ("agent_browser_failed:" + command[0]), detail=((err or "") + hint) or None)
        return result

    def _run_once(self, *command, session=True, check=True, allow_launch=False, timeout=60):
        self.last_error = ""
        self._fail_code = ""
        argv = [self.binary, *self.ab_args] + (["--session", self.session] if session else []) + ["--json", *command]
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self.last_error = type(exc).__name__
            self._fail_code = "agent_browser_unavailable:" + command[0]
            if check:
                fail(self._fail_code, detail=self.last_error)
            return None
        try:
            result = json.loads(proc.stdout or "{}")
        except ValueError:
            self.last_error = (proc.stderr or proc.stdout or "").strip()[:240]
            self._fail_code = "agent_browser_bad_output:" + command[0]
            if check:
                fail(self._fail_code, detail=self.last_error or None)
            return None
        if not result.get("success", False):
            self.last_error = str(result.get("error") or proc.stderr or "").strip()[:240]
            self._fail_code = "agent_browser_failed:" + command[0]
            if check:
                fail(self._fail_code, detail=self.last_error or None)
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

    def reset_viewport(self):
        """Drop any forced viewport so a headed browser reports its real window geometry."""
        if cdp_bridge is None:
            return None
        target_id = self.active_target()
        cdp_ws = self.cdp_url()
        if not target_id or not cdp_ws:
            return None
        try:
            raw = asyncio.run(cdp_bridge.cdp_clear_emulation(cdp_ws, target_id))
            return json.loads(raw) if raw else None
        except Exception:
            return None

    def ensure_viewport(self, mobile, viewport=None):
        # Headed browsers always use the natural window geometry: no emulation, no per-page resizing.
        if configured_headed(self.ab_args) and not os.environ.get("AGENT_BROWSER_HANDOFF_FORCE_VIEWPORT"):
            self.reset_viewport()
            return "natural"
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
        return bool((self.run("eval", expr, check=False, retry=True) or {}).get("result"))

    def has_selector(self, selector):
        if not selector:
            return True
        expr = f"{PAGE_HAS_SELECTOR_JS}({json.dumps(selector)})"
        return bool((self.run("eval", expr, check=False) or {}).get("result"))

    def page_state(self):
        return (self.run("eval", PAGE_STATE_JS, check=False, retry=True) or {}).get("result") or {}

    def structured_state(self, scope=""):
        expr = f"{STATE_JS}({json.dumps(scope or '')})"
        return (self.run("eval", expr, check=False, retry=True) or {}).get("result") or {}

    def wait_interactive(self, timeout=12, wait_text="", wait_selector=""):
        deadline = time.monotonic() + max(1, timeout)
        state = {}
        first_ready_at = None
        prev_sig = None
        stable_since = None
        q_prev = None
        q_since = None
        while time.monotonic() < deadline:
            state = self.page_state()
            busy = bool(state.get("busy"))
            if not (wait_text or wait_selector):
                # Generic quiet detector: document complete, no busy markers, and URL / text size /
                # element count / loaded-resource count unchanged. Covers pages with no headings or buttons.
                q_sig = (state.get("url"), state.get("textLen", 0), state.get("elemCount", 0), state.get("resources", 0))
                if state and state.get("ready") == "complete" and not busy and q_sig == q_prev:
                    q_since = q_since or time.monotonic()
                    held = time.monotonic() - q_since
                    if (state.get("textLen", 0) > 40 and held >= 1.0) or held >= 3.0:
                        return state, False
                else:
                    q_since = None
                q_prev = q_sig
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


def wait_for(rid, max_wait=0):
    cancelled = {"flag": False}

    def on_signal(signum, frame):
        cancelled["flag"] = True
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, on_signal)
    deadline = (time.monotonic() + max_wait) if max_wait and max_wait > 0 else None
    try:
        while True:
            poll_secs = 25
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return {"status": "pending", "timed_out": True}
                poll_secs = max(1, min(25, int(rem) + 1))
            try:
                status, result = control("GET", f"/requests/{rid}/wait?timeout={poll_secs}", timeout=poll_secs + 15)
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


def create_request(payload):
    try:
        status, result = control("POST", "/requests", payload, timeout=120)
    except (OSError, http.client.HTTPException, ValueError):
        fail("service_unavailable")
    if status != 200 or "url" not in result:
        fail(result.get("error", "create_failed"))
    return result


def create(payload):
    result = create_request(payload)
    print(result["url"], flush=True)
    return result["id"]


def vault_save_payload(fields, name, username=""):
    """Return (vault_name, vault_username) when vault save is supported, else ('', '')."""
    if not name:
        return "", ""
    passwords = [
        f for f in fields
        if (f.get("kind") or "") == "password"
        or (not f.get("kind") and re.search(r"pass(word|code|phrase)?\b|pin\b", f.get("label", ""), re.I))
    ]
    if len(passwords) != 1:
        return "", ""
    users = [f for f in fields if f.get("kind") == "username"]
    if not users:
        users = [f for f in fields if (f.get("kind") or "") in ("text", "email", "") and f is not passwords[0]]
    if len(users) == 1:
        return name, ""
    if not users and username:
        return name, username
    return "", ""


BRIEF = os.environ.get("AGENT_BROWSER_HANDOFF_BRIEF", "") not in ("", "0", "false")


def brief_filter(out):
    """Compact view: drop page-summary arrays and false flags; keep status, location and anything actionable."""
    slim = {k: v for k, v in out.items() if k not in ("headings", "buttons", "viewport", "session", "profile")}
    for flag in ("hasPasswordInput", "hasOtpInput"):
        if not slim.get(flag):
            slim.pop(flag, None)
    if slim.get("error") is None:
        slim.pop("error", None)
    return slim


def emit(out):
    print(json.dumps(brief_filter(out) if BRIEF else out), flush=True)


def finish(result):
    emit(result)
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
    snap = browser.run("snapshot", "-i", check=False) or {}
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


def configured_headed(ab_args=None):
    """True when the browser runs headed (a real window), so natural window geometry should be used."""
    env = os.environ.get("AGENT_BROWSER_HEADED")
    if env is not None:
        return env.lower() not in ("", "0", "false")
    if "--headed" in (ab_args or []):
        return True
    cfg_override = _arg_flag_value(ab_args, "--config") or os.environ.get("AGENT_BROWSER_CONFIG")
    cfg_path = Path(cfg_override).expanduser() if cfg_override else (Path.home() / ".agent-browser" / "config.json")
    try:
        return bool(json.loads(cfg_path.read_text()).get("headed"))
    except Exception:
        return False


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


def ensure_default_camera_pref(profile_default_dir, preferred=DEFAULT_VIRTUAL_CAMERA):
    """Put the virtual webcam first in Chromium/Helium's video_input preference ranking.

    Only call on an unlocked or newly-cloned profile's Default directory.
    """
    if not preferred:
        return False
    prefs = Path(profile_default_dir) / "Preferences"
    data = {}
    if prefs.is_file():
        try:
            loaded = json.loads(prefs.read_text())
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            return False
    media = data.setdefault("media", {})
    if not isinstance(media, dict):
        media = {}
        data["media"] = media
    video_input = media.setdefault("video_input", {})
    if not isinstance(video_input, dict):
        video_input = {}
        media["video_input"] = video_input
    ranking = video_input.get("user_preference_ranking")
    if not isinstance(ranking, list):
        ranking = []
    if ranking and ranking[0] == preferred:
        return False
    new_ranking = [preferred] + [item for item in ranking if item != preferred]
    video_input["user_preference_ranking"] = new_ranking
    prefs.parent.mkdir(parents=True, exist_ok=True)
    prefs.write_text(json.dumps(data))
    return True


def ensure_vcam_running():
    """Best-effort ensure the vcam virtual webcam daemon is active before Helium probes cameras."""
    vcam_bin = shutil.which("vcam")
    if not vcam_bin:
        return None
    try:
        st = subprocess.run([vcam_bin, "status", "--json"], capture_output=True, text=True, timeout=3, check=False)
        if st.returncode == 0:
            info = json.loads(st.stdout)
            if info.get("running"):
                return info
        start = subprocess.run([vcam_bin, "start", "--restore", "--json"], capture_output=True, text=True, timeout=8, check=False)
        if start.returncode == 0:
            return json.loads(start.stdout)
    except Exception:
        return None
    return None


def vcam_status_info():
    """Best-effort fetch current vcam status JSON without launching anything."""
    vcam_bin = shutil.which("vcam")
    if not vcam_bin:
        return None
    try:
        st = subprocess.run([vcam_bin, "status", "--json"], capture_output=True, text=True, timeout=3, check=False)
        if st.returncode == 0:
            return json.loads(st.stdout)
    except Exception:
        return None
    return None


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
    try:
        ensure_default_camera_pref(dst_root)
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
        ensure_vcam_running()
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
        ensure_vcam_running()
        try:
            ensure_default_camera_pref(Path(persistent) / "Default")
        except Exception:
            pass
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
    should_wait = bool(args.wait or args.wait_text or args.wait_selector or not args.no_wait)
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
    emit(out)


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
    emit(out)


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
    emit(out)


def cmd_credential(args, browser):
    if args.name and not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", args.name):
        fail("invalid_name")
    browser.preflight()
    origin = origin_from_url(browser.run("get", "url").get("url") or "")
    vault_name, vault_username = vault_save_payload(args.field, args.name or "", args.username or "")
    payload = {
        "kind": "credential", "session": args.session, "fields": args.field, "origin": origin,
        "name": vault_name, "timeout": args.timeout, "ab_args": browser.ab_args, "ab_env": forwarded_env(),
    }
    if vault_username:
        payload["vault_username"] = vault_username
    if args.no_wait:
        req = create_request(payload)
        finish({
            "status": "handoff_ready", "id": req["id"], "url": req["url"],
            "session": args.session, "fields": [f["label"] for f in args.field],
            "vault": bool(vault_name),
        })
    rid = create(payload)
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

    submit_target = None
    has_pw_field = False
    all_prefilled = False
    if args.field:
        fields = args.field
        has_pw_field = any(f["kind"] == "password" for f in fields)
    else:
        detect_deadline = time.monotonic() + (8.0 if args.url else 1.5)
        resolved = []
        while True:
            browser.run("frame", "main", check=False)
            detected = (browser.run("eval", DETECT_LOGIN_JS, check=False) or {}).get("result") or {}
            if detected.get("frameSelector"):
                browser.run("frame", detected["frameSelector"], check=False)
            if detected.get("fields"):
                resolved, submit_target = resolve_refs_from_snapshot(
                    browser, detected.get("fields") or [], detected.get("submit")
                )
                if resolved:
                    break
            if time.monotonic() >= detect_deadline:
                break
            time.sleep(0.4)
        if not resolved:
            st = browser.page_state()
            fail("no_login_fields_detected", detail=f"{st.get('url') or ''} ({st.get('title') or ''})".strip())
        has_pw_field = any(f["kind"] == "password" for f in resolved)
        all_prefilled = all(f.get("hasValue") for f in resolved)
        fields = [{"target": f["target"], "label": f["label"], "kind": f["kind"]} for f in resolved]

    before_state = browser.page_state()
    current_url = before_state.get("url") or (browser.run("get", "url").get("url") or "")
    origin = origin_from_url(current_url)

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
    if has_pw_field and not args.no_vault and not args.force_handoff and cdp_bridge is not None:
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
    vault_name, vault_username = vault_save_payload(fields, args.name or vault_entry or "", args.username or "")
    payload = {
        "kind": "credential", "session": args.session, "fields": fields, "origin": origin,
        "name": vault_name, "timeout": args.timeout,
        "ab_args": browser.ab_args, "ab_env": forwarded_env(),
    }
    if vault_username:
        payload["vault_username"] = vault_username
    if args.no_wait:
        req = create_request(payload)
        out = {
            "status": "handoff_ready", "id": req["id"], "url": req["url"],
            "session": args.session, "fields": [f["label"] for f in fields],
            "vault": bool(vault_name),
        }
        btn = args.submit_target or submit_target
        if btn:
            out["submitTarget"] = btn
        finish(out)
    rid = create(payload)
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


def cmd_fill(args, browser):
    """Read a value from stdin and insert it into TARGET over direct local CDP."""
    browser.preflight()
    browser.run("stream", "disable", check=False)
    if cdp_bridge is None:
        fail("cdp_bridge_unavailable")
    if not args.stdin:
        fail("stdin_required")
    value = sys.stdin.read().rstrip("\r\n")
    if not value or len(value) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        fail("invalid_value")

    before_state = browser.page_state()
    current_url = before_state.get("url") or (browser.run("get", "url").get("url") or "")
    origin = origin_from_url(current_url)
    allow_loop = is_loopback_http(current_url)
    active_target_id = browser.active_target()
    cdp_ws = browser.cdp_url()
    if not active_target_id or not cdp_ws:
        fail("cdp_unavailable")

    label = args.label or args.target
    items = [({"target": args.target, "label": label}, value)]
    value = ""
    try:
        filled = asyncio.run(cdp_bridge.cdp_fill(
            cdp_ws, active_target_id, browser.async_focus, origin, items, allow_loop
        ))
    except cdp_bridge.FillAbort as exc:
        finish({"status": exc.status, "detail": exc.detail, "fields": exc.filled})
    except cdp_bridge.CdpError as exc:
        fail("cdp_failed", detail=exc.code)
    finally:
        items.clear()

    result = {"status": "filled", "target": args.target, "fields": filled}
    if args.submit:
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
        else:
            btn = args.submit_target
            if not btn:
                browser.run("frame", "main", check=False)
                det = (browser.run("eval", DETECT_LOGIN_JS) or {}).get("result") or {}
                if det.get("frameSelector"):
                    browser.run("frame", det["frameSelector"])
                _, btn = resolve_refs_from_snapshot(browser, [], det.get("submit"))
            if btn:
                clicked = browser.smart_click(btn)
                result["submitted"] = clicked
                if clicked:
                    after, timed_out = browser.wait_post_submit(
                        before_state, timeout=args.timeout,
                        wait_text=args.wait_text, wait_selector=args.wait_selector,
                    )
                    attach_post_submit(result, after, timed_out=timed_out)
            else:
                result["submitted"] = False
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
    if not status.get("enabled") or not status.get("port"):
        browser.run("stream", "enable")
        status = browser.run("stream", "status")
    port = status.get("port")
    if not isinstance(port, int):
        fail("stream_unavailable")
    payload = {
        "kind": "verify", "session": args.session, "region": region, "stream_port": port,
        "timeout": args.timeout, "disable_stream": True,
        "ab_args": browser.ab_args, "ab_env": forwarded_env(),
    }
    if args.no_wait:
        try:
            req = create_request(payload)
        except BaseException:
            browser.run("stream", "disable", check=False)
            raise
        finish({"status": "handoff_ready", "id": req["id"], "url": req["url"], "session": args.session})
    try:
        rid = create(payload)
        result = wait_for(rid)
    finally:
        browser.run("stream", "disable", check=False)
    finish(result)


def cmd_await(args, browser):
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,40}", args.request_id):
        fail("invalid_request_id")
    if not service_healthy():
        fail("service_unavailable")
    result = wait_for(args.request_id, max_wait=args.timeout)
    if result.get("status") == "filled" and args.submit:
        browser.preflight()
        before_state = browser.page_state()
        btn = args.submit_target
        if not btn:
            browser.run("frame", "main", check=False)
            det = (browser.run("eval", DETECT_LOGIN_JS) or {}).get("result") or {}
            if det.get("frameSelector"):
                browser.run("frame", det["frameSelector"])
            _, btn = resolve_refs_from_snapshot(browser, [], det.get("submit"))
        if btn:
            clicked = browser.smart_click(btn)
            result["submitted"] = clicked
            if clicked:
                after, timed_out = browser.wait_post_submit(
                    before_state, timeout=12, wait_text=args.wait_text, wait_selector=args.wait_selector,
                )
                attach_post_submit(result, after, timed_out=timed_out)
        else:
            result["submitted"] = False
    if result.get("status") in ("filled", "done") and (args.snapshot or args.snapshot_i):
        if "url" not in result:
            attach_post_submit(result, browser.page_state())
        attach_snapshot(result, browser, args)
    finish(result)


def cmd_state(args, browser):
    browser.preflight()
    browser.run("frame", "main", check=False)
    st = browser.structured_state(args.scope)
    if st.get("error"):
        fail(st["error"], detail=args.scope or None)
    if not st:
        fail("state_unavailable")
    st["status"] = "state"
    if args.brief_fields:
        st.pop("buttons", None)
        st.pop("selected", None)
    if args.snapshot_i:
        st["snapshot"] = browser.snapshot_text(interactive=True)
    print(json.dumps(st), flush=True)


def cmd_download(args, browser):
    browser.preflight()
    dest = Path(args.path).expanduser()
    if args.path.endswith("/") or dest.is_dir():
        fail("download_path_is_directory", detail="pass a file path, for example /tmp/out/file.pdf")
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    before = dest.stat().st_mtime if dest.exists() else None
    for attempt in (1, 2):
        res = browser.run("download", args.target, str(dest), check=False, timeout=args.timeout, retry=False)
        if res is not None and dest.exists() and dest.stat().st_size > 0 and (before is None or dest.stat().st_mtime != before):
            emit({"status": "downloaded", "path": str(dest), "bytes": dest.stat().st_size})
            return
        if attempt == 1 and (res is None and not is_transient_error(browser.last_error)):
            break
        time.sleep(0.7)
    if res is not None and dest.exists() and dest.stat().st_size == 0:
        fail("download_empty", detail=str(dest))
    fail("download_failed", detail=browser.last_error or "file not written")


def cmd_viewport(args, browser):
    browser.preflight()
    geometry = browser.reset_viewport()
    if geometry is None:
        fail("viewport_reset_failed")
    emit({"status": "viewport_reset", **geometry})


def cmd_recover(args, browser):
    """Detect a hung active tab and recover the session without closing the browser."""
    browser.preflight()

    def probe():
        return browser.run("get", "url", check=False, timeout=12, retry=False)

    if probe() is not None:
        emit({"status": "healthy", "tabs": len(browser.tabs())})
        return
    tabs = browser.tabs()
    hung = browser.active_tab() or {}
    others = [t for t in tabs if t.get("tabId") and t.get("tabId") != hung.get("tabId") and t.get("type", "page") == "page"]
    if hung.get("tabId"):
        browser.run("tab", "close", hung["tabId"], check=False, timeout=15, retry=False)
    if others:
        browser.run("tab", others[-1]["tabId"], check=False, timeout=15, retry=False)
    else:
        browser.run("tab", "new", "about:blank", check=False, timeout=15, retry=False)
    if probe() is not None:
        active = browser.active_tab() or {}
        emit({"status": "recovered", "closed": hung.get("tabId"), "closedUrl": hung.get("url"), "active": active.get("tabId"), "url": active.get("url")})
        return
    fail("unrecoverable", detail="session is not responding; ask the user before closing it (closing loses in-memory cookies)")


# Camera operations use a separate world in the active page. Do not collect
# images, persistent device identifiers, the document URL, or microphone data.
CAMERA_INFO_JS = r"""(async () => {
  const result = {origin: location.origin, secure: isSecureContext,
    policy: (document.permissionsPolicy || document.featurePolicy)?.allowsFeature('camera') ?? null,
    permission: 'unknown', videoInputs: null, cameras: [], delegatedFrames: []};
  try {
    result.permission = (await navigator.permissions.query({name:'camera'})).state;
  } catch {}
  for (const el of document.querySelectorAll('iframe[allow]')) {
    if (!/(^|;)\s*camera(\s|;|$)/.test(el.allow)) continue;
    try {
      result.delegatedFrames.push({origin:new URL(el.src).origin,
        policy:el.featurePolicy?.allowsFeature('camera') ?? null});
    } catch {}
  }
  if (navigator.mediaDevices && document.visibilityState === 'visible') {
    try {
      const inputs = (await navigator.mediaDevices.enumerateDevices()).filter(d => d.kind === 'videoinput');
      result.videoInputs = inputs.length;
      result.cameras = inputs.map(d => d.label || null);
    } catch (e) { result.deviceError = e.name; }
  } else if (document.visibilityState !== 'visible') {
    result.deviceError = 'hidden_tab';
  }
  return result;
})()"""

CAMERA_TEST_JS = r"""(async () => {
  let stream;
  try {
    if ((await navigator.permissions.query({name:'camera'})).state !== 'granted')
      return {ok:false, error:'permission_required'};
    const name = CAMERA_NAME;
    let video = true;
    if (name) {
      const inputs = (await navigator.mediaDevices.enumerateDevices())
        .filter(d => d.kind === 'videoinput' && d.label.toLowerCase().includes(name.toLowerCase()));
      if (inputs.length !== 1) return {ok:false, error:'expected_one_matching_camera'};
      video = {deviceId:{exact:inputs[0].deviceId}};
    }
    stream = await navigator.mediaDevices.getUserMedia({video, audio:false});
    const track = stream.getVideoTracks()[0];
    const {width,height,frameRate} = track.getSettings();
    return {ok:track.readyState === 'live', camera:track.label, width,height,frameRate};
  } catch (e) { return {ok:false,error:e.name}; }
  finally { stream?.getTracks().forEach(t => t.stop()); }
})()"""


def validate_camera_origin(requested, current):
    """Only operate on an explicitly named top-level, secure origin."""
    if not requested or requested not in (current, current + "/"):
        raise ValueError("camera_origin_mismatch")
    if current == "null" or not (current.startswith("https://") or is_loopback_http(current)):
        raise ValueError("camera_requires_secure_origin")
    if current != origin_from_url(current):
        raise ValueError("camera_origin_mismatch")


def camera_diagnosis(info):
    if not info["secure"]:
        return "insecure_context"
    if info["policy"] is False:
        return "blocked_by_page_policy"
    if info["permission"] == "denied":
        return "permission_denied"
    if info["videoInputs"] is None:
        return "devices_unavailable"
    if not info["videoInputs"]:
        return "no_video_input"
    if info["permission"] != "granted":
        return "permission_required"
    return "camera_available"


async def camera_status(cdp, args):
    tree = await cdp.call("Page.getFrameTree")
    frame = tree["frameTree"]["frame"]
    world = await cdp.call("Page.createIsolatedWorld", {
        "frameId": frame["id"], "worldName": "agent-browser-camera",
    })

    async def evaluate(expression):
        result = await cdp.call("Runtime.evaluate", {
            "expression": expression, "contextId": world["executionContextId"],
            "returnByValue": True, "awaitPromise": True,
        })
        if "exceptionDetails" in result or "value" not in result.get("result", {}):
            raise ValueError("camera_probe_failed")
        return result["result"]["value"]

    info = await evaluate(CAMERA_INFO_JS)
    requested = args.grant if args.grant is not None else args.test
    if requested is not None:
        validate_camera_origin(requested, info["origin"])
        if not info["secure"]:
            raise ValueError("camera_requires_secure_origin")
    if args.phone:
        info["phoneUrl"] = phone_camera_url(args.phone, info["origin"])
    if args.grant and info["permission"] != "granted":
        if info["policy"] is False or info["permission"] != "prompt":
            raise ValueError("camera_policy_or_site_blocked")
        params = {"permission": {"name": "camera"}, "setting": "granted", "origin": info["origin"]}
        context = (await cdp.call("Target.getTargetInfo"))["targetInfo"].get("browserContextId")
        if context:
            params["browserContextId"] = context
        await cdp.call("Browser.setPermission", params, root=True)
        info = await evaluate(CAMERA_INFO_JS)
        if info["permission"] != "granted":
            raise ValueError("camera_permission_not_applied")
        info["temporaryGrant"] = True
    info["diagnosis"] = camera_diagnosis(info)
    if args.test:
        if info["diagnosis"] != "camera_available":
            info["test"] = {"ok": False, "error": info["diagnosis"]}
        else:
            target_device = args.device
            if not target_device and DEFAULT_VIRTUAL_CAMERA in (info.get("cameras") or []):
                target_device = DEFAULT_VIRTUAL_CAMERA
            info["test"] = await evaluate(CAMERA_TEST_JS.replace("CAMERA_NAME", json.dumps(target_device)))
    return info


async def hold_camera_grant(cdp, info, seconds):
    """Chromium releases its override on CDP detach. Limit the grant to this visit."""
    emit({"status": "grant_active", "seconds": seconds, **info})
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        await asyncio.sleep(min(1, max(0, deadline - time.monotonic())))
        tree = await cdp.call("Page.getFrameTree", timeout=3)
        frame = tree["frameTree"]["frame"]
        if frame.get("securityOrigin") != info["origin"]:
            return "origin_changed"
    return "expired"


def phone_camera_url(url, origin):
    # Hand off only a public landing page, never a browser session or verification token.
    if not origin.startswith("https://") or origin != origin_from_url(origin):
        raise ValueError("camera_phone_requires_https")
    if url not in {origin + path for path in ("", "/", "/login", "/login/", "/signin", "/sign-in")}:
        raise ValueError("camera_phone_requires_same_origin_public_login")
    return url


def write_camera_qr(url, path):
    if not shutil.which("qrencode"):
        fail("qrencode_not_installed")
    try:
        image = subprocess.run(["qrencode", "-t", "PNG", "-o", "-", "-s", "7"],
                               input=url.encode(), capture_output=True, check=True, timeout=5)
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(image.stdout)
    except FileExistsError:
        fail("camera_qr_destination_exists")
    except (OSError, subprocess.SubprocessError):
        fail("camera_qr_failed")


def _run_vcam_cmd(vcam_args, timeout=30):
    vcam_bin = shutil.which("vcam")
    if not vcam_bin:
        fail("vcam_not_installed", detail="Install the vcam virtual webcam CLI and put it on PATH first")
    res = subprocess.run([vcam_bin, *vcam_args], capture_output=True, text=True, timeout=timeout, check=False)
    if res.returncode != 0:
        fail("vcam_failed", detail=(res.stderr or res.stdout or "").strip())
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError:
        return {"raw": res.stdout.strip()}


def cmd_camera(args, browser):
    if getattr(args, "set_image", None):
        cmd = ["set", args.set_image, "--fit", getattr(args, "fit", "contain"), "--rotate", str(getattr(args, "rotate", 0)), "--json"]
        if getattr(args, "flip_h", False):
            cmd.append("--flip-h")
        data = _run_vcam_cmd(cmd, timeout=30)
        emit({"status": "ok", "virtualCamera": data})
        return
    if getattr(args, "clear_camera", False):
        data = _run_vcam_cmd(["clear", "--json"], timeout=15)
        emit({"status": "ok", "virtualCamera": data})
        return
    if getattr(args, "list_images", None) is not None:
        cmd = ["images"]
        if args.list_images:
            cmd.append(args.list_images)
        if getattr(args, "query", ""):
            cmd.extend(["--query", args.query])
        cmd.append("--json")
        data = _run_vcam_cmd(cmd, timeout=15)
        emit({"status": "ok", "images": data})
        return

    if args.qr and not args.phone:
        fail("camera_qr_requires_phone")

    if args.seconds is not None and (not args.grant or not 1 <= args.seconds <= 1800):
        fail("camera_grant_seconds_require_1_to_1800")
    if args.device and not args.test:
        fail("camera_device_requires_test")
    if cdp_bridge is None:
        fail("cdp_bridge_unavailable")
    if args.grant or args.test:
        ensure_vcam_running()
    browser.preflight()
    target, ws = browser.active_target(), browser.cdp_url()
    if not target or not ws:
        fail("cdp_unavailable")

    async def run():
        async with cdp_bridge.Cdp(ws, target) as cdp:
            info = await camera_status(cdp, args)
            if info.get("temporaryGrant"):
                reason = await hold_camera_grant(cdp, info, args.seconds or 300)
                return {"status": "grant_released", "reason": reason, "origin": info["origin"]}
            return info

    try:
        info = asyncio.run(run())
    except KeyboardInterrupt:
        emit({"status": "interrupted"})
        sys.exit(130)
    except ValueError as exc:
        fail(str(exc) if str(exc).startswith("camera_") else "camera_probe_failed")
    except (cdp_bridge.CdpError, OSError, asyncio.TimeoutError, cdp_bridge.aiohttp.ClientError):
        fail("camera_cdp_failed")
    if info.get("status") == "grant_released":
        emit(info)
        return
    if sys.platform.startswith("linux"):
        info["linuxVideoNodes"] = [{"path": str(p), "accessible": os.access(p, os.R_OK | os.W_OK)}
                                   for p in sorted(Path("/dev").glob("video[0-9]*")) if p.is_char_device()]
    vcam_info = vcam_status_info()
    if vcam_info is not None:
        info["virtualCamera"] = vcam_info
        info["defaultVirtualCamera"] = DEFAULT_VIRTUAL_CAMERA
    if args.qr:
        write_camera_qr(info["phoneUrl"], args.qr)
        info["qr"] = str(args.qr)
    if args.test and not info["test"]["ok"]:
        emit({"status": "error", **info})
        sys.exit(1)
    emit({"status": "ok", **info})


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
    parser.add_argument("--brief", action="store_true",
                        help="Compact JSON (drops headings/buttons arrays and false flags); also AGENT_BROWSER_HANDOFF_BRIEF=1")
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
    op.add_argument("--wait", action="store_true", help="Wait until the page is interactive and quiet (this is the default)")
    op.add_argument("--no-wait", action="store_true", help="Return right after navigation without waiting for the page to settle")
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
    lg.add_argument("--username", default="", help="Username/email to pair with a password-only two-step login when offering vault save")
    lg.add_argument("--submit", action="store_true", help="Click the observed sign-in button and return post-submit state")
    lg.add_argument("--submit-target", default="", help="Explicit ref/selector for submit button with --submit")
    lg.add_argument("--no-vault", action="store_true", help="Skip automatic encrypted vault lookup")
    lg.add_argument("--force-handoff", action="store_true", help="Skip autofill and vault; always send tailnet link")
    lg.add_argument("--no-wait", action="store_true",
                    help="When falling back to phone handoff, print JSON {status, id, url} and exit immediately instead of blocking")
    lg.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    lg.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
    lg.add_argument("--timeout", type=int, default=600)

    fl = sub.add_parser("fill", help="Fill any target from stdin over direct local CDP (Shadow DOM / iframe / React / OTP safe)")
    fl.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    fl.add_argument("target", help="Element ref or CSS selector (e.g. @e12)")
    fl.add_argument("--stdin", action="store_true", required=True, help="Read the value from stdin (never passed on CLI argv)")
    fl.add_argument("--label", default="", help="Optional field label for status output")
    fl.add_argument("--submit", action="store_true", help="Detect auto-submit or click the submit button after filling")
    fl.add_argument("--submit-target", default="", help="Explicit ref/selector for submit button with --submit")
    fl.add_argument("--wait-text", default="", help="Wait until this text appears after --submit")
    fl.add_argument("--wait-selector", default="", help="Wait until this CSS selector is visible after --submit")
    fl.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    fl.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
    fl.add_argument("--timeout", type=int, default=12)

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
    cred.add_argument("--username", default="", help="Username/email to pair with a password-only two-step login when offering vault save")
    cred.add_argument("--no-wait", action="store_true",
                      help="Print JSON {status, id, url} and exit immediately instead of blocking")

    ver = sub.add_parser("verify", help="Full-screen (or cropped) interactive handoff for CAPTCHAs / 2FA")
    ver.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    group = ver.add_mutually_exclusive_group(required=False)
    group.add_argument("--ref")
    group.add_argument("--selector")
    group.add_argument("--full", action="store_true", help="Show the full viewport (default when no target given)")
    ver.add_argument("--mobile", action=argparse.BooleanOptionalAction, default=False,
                     help="Resize session viewport to 430x840 before streaming")
    ver.add_argument("--pad", type=int, default=24)
    ver.add_argument("--no-wait", action="store_true",
                     help="Print JSON {status, id, url} and exit immediately instead of blocking")
    ver.add_argument("--timeout", type=int, default=900)

    aw = sub.add_parser("await", help="Wait for a --no-wait handoff request to finish (and optionally submit)")
    aw.add_argument("request_id", help="Request id returned by --no-wait")
    aw.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    aw.add_argument("--submit", action="store_true", help="Click submit button after credential handoff fills")
    aw.add_argument("--submit-target", default="", help="Explicit ref/selector for submit button with --submit")
    aw.add_argument("--wait-text", default="", help="Wait until this text appears after --submit")
    aw.add_argument("--wait-selector", default="", help="Wait until this CSS selector is visible after --submit")
    aw.add_argument("--snapshot", action="store_true", help="Include full accessibility snapshot in JSON output")
    aw.add_argument("--snapshot-i", action="store_true", help="Include interactive (-i) snapshot with @refs in JSON output")
    aw.add_argument("--timeout", type=int, default=600)

    stt = sub.add_parser("state", help="Structured page state: form fields with values (passwords redacted), files, dialogs, selected tokens, alerts")
    stt.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    stt.add_argument("--scope", default="", help="CSS selector to limit the report to one region (adds its visible text)")
    stt.add_argument("--brief-fields", action="store_true", help="Omit buttons and selected tokens")
    stt.add_argument("--snapshot-i", action="store_true", help="Also include the interactive snapshot")

    dl = sub.add_parser("download", help="Click/open TARGET and save the download to PATH (creates the folder, verifies the file)")
    dl.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    dl.add_argument("target", help="Element ref or CSS selector that triggers the download")
    dl.add_argument("path", help="Destination file path")
    dl.add_argument("--timeout", type=int, default=60)

    vp = sub.add_parser("viewport", help="Reset to the browser's natural window geometry (clears any forced viewport)")
    vp.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    vp.add_argument("--reset", action="store_true", required=True)

    rc = sub.add_parser("recover", help="Recover a hung or unresponsive active tab without closing the browser session")
    rc.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")

    wt = sub.add_parser("wait", help="Wait for an SPA page, redirect, text, or out-of-band approval change")
    wt.add_argument("--stable", action="store_true", help="Wait until the page is complete and quiet (this is the default with no other flag)")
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

    cam = sub.add_parser("camera", help="Inspect camera access or control the default Virtual Webcam (vcam)")
    cam.add_argument("--session", default=DEFAULT_SESSION, help=f"Session name (default: {DEFAULT_SESSION})")
    action = cam.add_mutually_exclusive_group()
    action.add_argument("--grant", metavar="ORIGIN", help="Hold a temporary camera grant for this origin until timeout, navigation away, or Ctrl-C")
    cam.add_argument("--seconds", type=int, help="Hold --grant for 1–1800 seconds (default 300)")
    action.add_argument("--test", metavar="ORIGIN", help="Open an authorized live video track briefly (defaults to Virtual Webcam if available), then stop it")
    action.add_argument("--set-image", metavar="PATH_OR_URL", help="Point the default Virtual Webcam (vcam) to any local image file or URL")
    action.add_argument("--images", dest="list_images", nargs="?", const="", default=None, metavar="DIR", help="List recent local image files on the machine (optional DIR)")
    action.add_argument("--clear", dest="clear_camera", action="store_true", help="Clear the Virtual Webcam feed to solid black")
    action.add_argument("--phone", metavar="LOGIN_URL", help="Return a public HTTPS home or login link for the active site, without browser state")
    cam.add_argument("--qr", type=Path, metavar="PNG", help="With --phone, write a new QR image using local qrencode")
    cam.add_argument("--device", default="", metavar="NAME", help="With --test, require one matching camera label (defaults to Virtual Webcam when present)")
    cam.add_argument("--query", default="", help="With --images, filter image filenames/paths by substring")
    cam.add_argument("--fit", choices=("contain", "cover", "stretch"), default="contain", help="With --set-image, how to fit the image")
    cam.add_argument("--rotate", type=int, default=0, help="With --set-image, clockwise rotation degrees")
    cam.add_argument("--flip-h", action="store_true", help="With --set-image, mirror image horizontally")

    st = sub.add_parser("status", help="Show relay health, tailnet URL, persistent profile status, active sessions, and optional tab list")
    st.add_argument("--session", default="", help="Also list tabs for this session")

    if "--brief" in sys.argv[1:]:
        sys.argv.remove("--brief")
        os.environ["AGENT_BROWSER_HANDOFF_BRIEF"] = "1"
    args = parser.parse_args()
    global BRIEF
    BRIEF = BRIEF or args.brief
    if args.command == "status":
        cmd_status(args)
        return
    if args.command == "sync-profile":
        cmd_sync_profile(args, shlex.split(args.ab_args))
        return
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", args.session):
        fail("invalid_session")
    browser = Browser(args.session, shlex.split(args.ab_args))
    if args.command == "camera":
        cmd_camera(args, browser)
        return
    if args.command == "open":
        cmd_open(args, browser)
        return
    if args.command == "wait":
        cmd_wait(args, browser)
        return
    if args.command == "state":
        cmd_state(args, browser)
        return
    if args.command == "download":
        cmd_download(args, browser)
        return
    if args.command == "recover":
        cmd_recover(args, browser)
        return
    if args.command == "viewport":
        cmd_viewport(args, browser)
        return
    if args.command == "click":
        cmd_click(args, browser)
        return
    if args.command == "login":
        cmd_login(args, browser)
        return
    if args.command == "fill":
        cmd_fill(args, browser)
        return
    if args.command == "await":
        cmd_await(args, browser)
        return
    ensure_service()
    if args.command == "credential":
        cmd_credential(args, browser)
    else:
        cmd_verify(args, browser)


if __name__ == "__main__":
    main()
