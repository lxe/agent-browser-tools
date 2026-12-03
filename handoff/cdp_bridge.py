"""Direct local CDP bridge for protected credential, vault, and email-OTP fill.

Runs purely against stock upstream `agent-browser` (using `tab list`,
`get cdp-url`, and `focus @ref`) plus a local Chromium CDP WebSocket so
passwords and verification codes never pass through `agent-browser` CLI argv,
stdout, stderr, logs, activity streams, or flow recordings.
"""
import asyncio
import base64
import json
import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from aiohttp import WSMsgType
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "127.0.0.2", "localhost", "::1"})
MULTI_LABEL_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "com.br", "com.mx", "co.nz", "co.in",
    "com.sg", "com.hk", "co.kr", "com.cn", "com.tw",
})
ENTRY_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

FOCUS_PROBE = r"""(() => {
  const editable = el => {
    if (!el) return false;
    if (el.isContentEditable) return true;
    if (el.tagName === 'TEXTAREA') return !el.disabled && !el.readOnly;
    if (el.tagName !== 'INPUT') return false;
    const bad = ['hidden','checkbox','radio','file','submit','button','reset','image','range','color'];
    return !bad.includes((el.type || 'text').toLowerCase()) && !el.disabled && !el.readOnly;
  };
  let win = window, el = document.activeElement, depth = 0;
  for (let i = 0; i < 16 && el; i++) {
    if (el.shadowRoot && el.shadowRoot.activeElement) { el = el.shadowRoot.activeElement; continue; }
    if (el.tagName === 'IFRAME' || el.tagName === 'FRAME') {
      let doc = null;
      try { doc = el.contentDocument; } catch (e) { doc = null; }
      if (!doc) return {origin: window.origin, ok: false, reason: 'cross_origin_frame', depth};
      win = doc.defaultView; depth++;
      if (win.origin !== window.origin) return {origin: window.origin, ok: false, reason: 'frame_origin', depth};
      el = doc.activeElement; continue;
    }
    break;
  }
  if (!editable(el)) return {origin: window.origin, ok: false, reason: 'not_editable', depth};
  try {
    if (el.isContentEditable) {
      const range = el.ownerDocument.createRange(); range.selectNodeContents(el);
      const sel = win.getSelection(); sel.removeAllRanges(); sel.addRange(range);
    } else if (typeof el.select === 'function') { el.select(); }
  } catch (e) {}
  return {origin: window.origin, ok: true, reason: '', depth, maxLength: el.maxLength};
})()"""

MAIL_EXTRACT_JS = r"""((sender, allowClick, maxAgeMs, skipNav) => {
  const s = (sender || '').toLowerCase().trim();
  const cutoff = Date.now() - (maxAgeMs || 300000);
  const parseDateTitle = (el) => {
    if (!el) return null;
    const raw = (el.getAttribute('title') || el.getAttribute('aria-label') || '').trim();
    if (!raw) return null;
    const norm = raw.replace(/[\u00a0\u202f]/g, ' ').replace(/\s+at\s+/i, ', ');
    const ms = Date.parse(norm);
    return Number.isFinite(ms) ? ms : null;
  };
  const normHash = (h) => {
    try { return decodeURIComponent(String(h || '').replace(/\+/g, ' ')).toLowerCase().trim(); }
    catch (e) { return String(h || '').replace(/\+/g, ' ').toLowerCase().trim(); }
  };
  const extractCode = (text) => {
    if (!text) return null;
    const clean = text.replace(/[\u00a0\u202f]/g, ' ');
    const labeledNum = clean.match(/(?:verification\s*code|one[- ]time\s*(?:pass)?code|security\s*code|identification\s*code|temporary\s*(?:identification\s*)?code|sign[- ]?in\s*code|log[- ]?in\s*code|auth(?:entication)?\s*code|access\s*code|passcode|otp|confirmation\s*code|your\s+code\s+is|code\s+is|enter\s+(?:this\s+)?code)\s*[:#-]?\s*\n?\s*(\d{4,8})\b/i);
    if (labeledNum) return labeledNum[1];
    const lineCode = clean.match(/^\s*(\d{6,8})\s*$/m);
    if (lineCode) return lineCode[1];
    if (/(?:verif|code|otp|passcode|security|identification|sign\s*in|log\s*in|one[- ]time)/i.test(clean)) {
      const six = clean.match(/\b(\d{6})\b/);
      if (six) return six[1];
      const longNum = clean.match(/\b(\d{7,8})\b/);
      if (longNum) return longNum[1];
    }
    const labeledAlpha = clean.match(/(?:verification\s*code|one[- ]time\s*(?:pass)?code|security\s*code|identification\s*code|passcode|otp|confirmation\s*code|your\s+code\s+is|code\s+is)\s*[:#-]?\s*\n?\s*([A-Z0-9]{4,8})\b/i);
    if (labeledAlpha && /\d/.test(labeledAlpha[1])) return labeledAlpha[1];
    return null;
  };
  const isGmail = location.hostname === 'mail.google.com';
  if (!isGmail) {
    const body = document.querySelector('[data-otp-body]') || document.body;
    const text = (body && body.innerText) || '';
    if (s && !text.toLowerCase().includes(s)) return { state: 'none' };
    const code = extractCode(text);
    return code ? { state: 'found', code } : { state: 'none' };
  }
  const bodies = [...document.querySelectorAll('.a3s')].filter(el => el.offsetParent !== null);
  const mainText = (document.querySelector('[role=main]')?.innerText || '').toLowerCase();
  if (bodies.length > 0 && (!s || mainText.includes(s))) {
    const dates = [...document.querySelectorAll('span.g3[title]')];
    const latestDateMs = dates.length ? parseDateTitle(dates[dates.length - 1]) : null;
    if (latestDateMs === null || latestDateMs >= cutoff) {
      const latest = bodies[bodies.length - 1].innerText || '';
      const code = extractCode(latest);
      if (code) return { state: 'found', code };
    }
  }
  const hash = location.hash || '';
  const inThreadView = /^#search\/[^/]+\/[^/]+/.test(hash)
    || /^#(inbox|all|sent|starred|snoozed|imp|label\/[^/]+)\/[^/]+/.test(hash);
  if (skipNav && inThreadView) {
    return { state: 'loading_thread' };
  }
  const rows = [...document.querySelectorAll('tr.zA')];
  for (const row of rows.slice(0, 12)) {
    const txt = (row.innerText || '').toLowerCase();
    if (s && !txt.includes(s)) continue;
    if (!/(verif|code|otp|passcode|security|confirm|sign.?in|log.?in|one.?time|identif|2fa|mfa)/.test(txt)) continue;
    const dateEl = row.querySelector('td.xW span[title]')
      || row.querySelector('td.xW [aria-label]')
      || row.querySelector('span[title]');
    const rowMs = parseDateTitle(dateEl);
    let isFresh;
    if (rowMs !== null) {
      isFresh = rowMs >= cutoff;
    } else {
      isFresh = row.classList.contains('zE') || /\b(0|1|2|3|4|5)\s*min/i.test(txt);
    }
    if (!isFresh) continue;
    if (allowClick) { row.click(); return { state: 'opened' }; }
    const snippetCode = extractCode(row.innerText || '');
    if (snippetCode) return { state: 'found', code: snippetCode };
  }
  if (skipNav) {
    return { state: 'loading_thread' };
  }
  const wantHash = '#search/' + encodeURIComponent((sender || 'verification') + ' newer_than:1d');
  if (allowClick) {
    if (normHash(hash) !== normHash(wantHash)) {
      location.hash = wantHash;
      return { state: 'searching' };
    }
    const now = Date.now();
    if (!window.__abOtpRefreshAt || now - window.__abOtpRefreshAt >= 4000) {
      window.__abOtpRefreshAt = now;
      const refresh = document.querySelector('[aria-label="Refresh"], [data-tooltip="Refresh"]');
      if (refresh) refresh.click();
    }
  }
  return { state: 'none' };
})"""

ACTIVE_VALUE_LEN_JS = r"""(() => {
  let el = document.activeElement;
  for (let i = 0; i < 16 && el; i++) {
    if (el.shadowRoot && el.shadowRoot.activeElement) { el = el.shadowRoot.activeElement; continue; }
    if (el.tagName === 'IFRAME' || el.tagName === 'FRAME') {
      try { if (el.contentDocument && el.contentDocument.defaultView.origin === window.origin) { el = el.contentDocument.activeElement; continue; } } catch (e) {}
      return -1;
    }
    break;
  }
  if (!el) return -1;
  if (el.isContentEditable) return (el.textContent || '').length;
  if (typeof el.value === 'string') return el.value.length;
  return -1;
})()"""

REACT_SET_ACTIVE_FN = r"""function(val) {
  let el = document.activeElement;
  for (let i = 0; i < 16 && el; i++) {
    if (el.shadowRoot && el.shadowRoot.activeElement) { el = el.shadowRoot.activeElement; continue; }
    if (el.tagName === 'IFRAME' || el.tagName === 'FRAME') {
      try { if (el.contentDocument && el.contentDocument.defaultView.origin === window.origin) { el = el.contentDocument.activeElement; continue; } } catch (e) {}
      return -1;
    }
    break;
  }
  if (!el) return -1;
  const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const desc = Object.getOwnPropertyDescriptor(proto, 'value');
  if (desc && typeof desc.set === 'function') {
    desc.set.call(el, val);
  } else {
    el.value = val;
  }
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  return typeof el.value === 'string' ? el.value.length : -1;
}"""


class CdpError(Exception):
    def __init__(self, code, status=502):
        super().__init__(code)
        self.code = code
        self.status = status


class FillAbort(Exception):
    def __init__(self, status, detail, filled):
        super().__init__(status)
        self.status = status
        self.detail = detail
        self.filled = filled


def origin_of(url, allow_http_loopback=False):
    parts = urlsplit(url or "")
    if parts.username or parts.password or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if parts.scheme == "https":
        default_port = 443
    elif allow_http_loopback and parts.scheme == "http" and host in LOOPBACK_HOSTS:
        default_port = 80
    else:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    netloc = ("[" + host + "]" if ":" in host else host) + ("" if port in (None, default_port) else ":" + str(port))
    return parts.scheme + "://" + netloc


def registrable_domain(hostname):
    host = (hostname or "").lower().rstrip(".")
    if not host or ":" in host or all(part.isdigit() for part in host.split(".")):
        return None
    parts = host.split(".")
    if len(parts) < 2:
        return None
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_LABEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def vault_origin_matches(entry_url, pinned_origin, allow_http_loopback=False):
    entry_origin = origin_of(entry_url, allow_http_loopback)
    target_origin = origin_of(pinned_origin, allow_http_loopback)
    if not entry_origin or not target_origin:
        return False
    if entry_origin == target_origin:
        return True
    pa, pb = urlsplit(entry_origin), urlsplit(target_origin)
    if pa.scheme != "https" or pb.scheme != "https":
        return False
    da = registrable_domain(pa.hostname)
    db = registrable_domain(pb.hostname)
    return bool(da and da == db)


def validate_local_cdp_url(cdp_url):
    parts = urlsplit(cdp_url or "")
    if parts.scheme != "ws" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise CdpError("cdp_not_local", 409)
    return cdp_url


class Cdp:
    """Minimal flat-session CDP client bound to one page target."""

    def __init__(self, ws_url, target_id):
        self.ws_url = validate_local_cdp_url(ws_url)
        self.target_id = target_id
        self.next_id = 0
        self.pending = {}
        self.session_id = None
        self.main_frame = None
        self.main_navigations = 0
        self.sub_navigations = 0
        self.paused = []
        self.http = None
        self.ws = None
        self.reader = None

    async def __aenter__(self):
        self.http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None, sock_connect=10))
        self.ws = await self.http.ws_connect(self.ws_url, max_msg_size=64 * 1024 * 1024, autoping=True)
        self.reader = asyncio.create_task(self._read())
        result = await self.call("Target.attachToTarget", {"targetId": self.target_id, "flatten": True}, root=True)
        self.session_id = result["sessionId"]
        return self

    async def __aexit__(self, *exc):
        try:
            if self.session_id:
                await asyncio.wait_for(self.call(
                    "Target.detachFromTarget", {"sessionId": self.session_id}, root=True), 5)
        except Exception:
            pass
        if self.reader:
            self.reader.cancel()
        if self.ws:
            await self.ws.close()
        if self.http:
            await self.http.close()

    async def _read(self):
        async for msg in self.ws:
            if msg.type != WSMsgType.TEXT:
                continue
            data = json.loads(msg.data)
            if "id" in data:
                future = self.pending.pop(data["id"], None)
                if future and not future.done():
                    if "error" in data:
                        future.set_exception(CdpError("cdp_error"))
                    else:
                        future.set_result(data.get("result", {}))
                continue
            if data.get("sessionId") != self.session_id:
                continue
            method, params = data.get("method"), data.get("params", {})
            if method == "Fetch.requestPaused":
                if params.get("frameId") == self.main_frame:
                    self.main_navigations += 1
                else:
                    self.sub_navigations += 1
                self.paused.append(params["requestId"])
            elif method in ("Page.frameRequestedNavigation", "Page.frameNavigated"):
                frame = params.get("frame", {}).get("id") or params.get("frameId")
                if frame == self.main_frame:
                    self.main_navigations += 1
                else:
                    self.sub_navigations += 1
        for future in self.pending.values():
            if not future.done():
                future.set_exception(CdpError("cdp_closed"))

    async def call(self, method, params=None, root=False, timeout=15):
        self.next_id += 1
        message = {"id": self.next_id, "method": method, "params": params or {}}
        if not root:
            message["sessionId"] = self.session_id
        future = asyncio.get_running_loop().create_future()
        self.pending[self.next_id] = future
        await self.ws.send_str(json.dumps(message))
        return await asyncio.wait_for(future, timeout)

    async def evaluate(self, expression):
        result = await self.call("Runtime.evaluate", {"expression": expression, "returnByValue": True})
        if "exceptionDetails" in result:
            raise CdpError("probe_failed")
        return result.get("result", {}).get("value")

    async def release_paused(self):
        while self.paused:
            request_id = self.paused.pop()
            try:
                await self.call("Fetch.continueRequest", {"requestId": request_id}, timeout=5)
            except Exception:
                pass


async def cdp_fill(cdp_url, target_id, focus_fn, pinned_origin, items, allow_http_loopback=False):
    """Focus each target via stock `agent-browser focus`, then insert text over CDP.

    Document navigations are held with Fetch while filling so a page cannot swap
    origin between the origin check and Input.insertText.
    """
    filled = []
    async with Cdp(cdp_url, target_id) as cdp:
        tree = await cdp.call("Page.getFrameTree")
        cdp.main_frame = tree["frameTree"]["frame"]["id"]
        await cdp.call("Page.enable")
        await cdp.call("Fetch.enable", {"patterns": [{"resourceType": "Document", "requestStage": "Request"}]})
        try:
            if origin_of(tree["frameTree"]["frame"].get("url", ""), allow_http_loopback) != pinned_origin:
                raise FillAbort("origin_changed", "target", filled)
            for field, value in items:
                try:
                    await focus_fn(field["target"])
                except Exception as exc:
                    code = getattr(exc, "code", "")
                    if code == "session_relaunched":
                        raise FillAbort("session_relaunched", "", filled)
                    raise FillAbort("field_error", "focus_failed:" + field["label"], filled)
                await asyncio.sleep(0.15)
                if cdp.main_navigations:
                    raise FillAbort("navigated", "before:" + field["label"], filled)
                probe = await cdp.evaluate(FOCUS_PROBE) or {}
                if probe.get("origin") != pinned_origin:
                    raise FillAbort("origin_changed", "probe", filled)
                if not probe.get("ok"):
                    raise FillAbort("field_error", str(probe.get("reason"))[:40] + ":" + field["label"], filled)
                if probe.get("depth") and cdp.sub_navigations:
                    raise FillAbort("navigated", "frame:" + field["label"], filled)
                await cdp.call("Input.insertText", {"text": value})
                if value and not cdp.main_navigations:
                    # Verify the input actually accepted text (only checks length, never reads value).
                    # Some custom React / Clerk input-otp widgets ignore insertText and need the
                    # native prototype value setter + input event.
                    try:
                        vlen = await cdp.evaluate(ACTIVE_VALUE_LEN_JS)
                    except CdpError:
                        vlen = -1
                    if vlen == 0:
                        try:
                            win_obj = await cdp.call("Runtime.evaluate", {"expression": "window", "returnByValue": False})
                            obj_id = (win_obj.get("result") or {}).get("objectId")
                            if obj_id:
                                set_res = await cdp.call("Runtime.callFunctionOn", {
                                    "objectId": obj_id,
                                    "functionDeclaration": REACT_SET_ACTIVE_FN,
                                    "arguments": [{"value": value}],
                                    "returnByValue": True,
                                })
                                vlen = (set_res.get("result") or {}).get("value", -1)
                        except CdpError:
                            pass
                        if vlen == 0:
                            raise FillAbort("field_error", "value_rejected:" + field["label"], filled)
                if cdp.main_navigations:
                    raise FillAbort("navigated", "during:" + field["label"], filled + [field["label"]])
                filled.append(field["label"])
        finally:
            await cdp.release_paused()
            for method in ("Fetch.disable", "Page.disable"):
                try:
                    await cdp.call(method, timeout=5)
                except Exception:
                    pass
            await cdp.release_paused()
    return filled


def read_vault_entry(vault_root, entry):
    """Decrypt a single AES-256-GCM agent-browser vault profile strictly in memory."""
    if not isinstance(entry, str) or not ENTRY_NAME_RE.fullmatch(entry):
        raise ValueError("invalid_entry")
    root = Path(vault_root)
    path = root / "auth" / (entry + ".json")
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError("vault_entry_unavailable")
    envelope = json.loads(path.read_bytes())
    if envelope.get("encrypted") is not True or envelope.get("version") != 1:
        raise ValueError("vault_entry_unencrypted")
    key = bytes.fromhex((root / ".encryption-key").read_text().strip())
    ciphertext = (
        base64.b64decode(envelope["data"], validate=True)
        + base64.b64decode(envelope["authTag"], validate=True)
    )
    return json.loads(AESGCM(key).decrypt(base64.b64decode(envelope["iv"], validate=True), ciphertext, None))


async def cdp_vault_fill(
    cdp_url, target_id, focus_fn, vault_root, entry, pinned_origin,
    username_target="", username_label="Username",
    password_target="", password_label="Password",
    allow_http_loopback=False,
):
    """Decrypt a local vault entry in memory, check origin, and insert over CDP."""
    if not username_target and not password_target:
        return {"status": "failed", "detail": "missing_targets", "fields": []}
    try:
        profile = read_vault_entry(vault_root, entry)
    except Exception:
        return {"status": "failed", "detail": "vault_entry_unavailable", "fields": []}
    try:
        if not vault_origin_matches(profile.get("url", ""), pinned_origin, allow_http_loopback):
            return {"status": "origin_mismatch", "fields": []}
        items = []
        if username_target:
            items.append(({"target": username_target, "label": username_label}, str(profile.get("username") or "")))
        if password_target:
            items.append(({"target": password_target, "label": password_label}, str(profile.get("password") or "")))
        try:
            filled = await cdp_fill(cdp_url, target_id, focus_fn, pinned_origin, items, allow_http_loopback)
        except FillAbort as exc:
            return {"status": exc.status, "detail": exc.detail, "fields": exc.filled}
        finally:
            items.clear()
        return {"status": "filled", "source": "vault", "entry": entry, "fields": filled}
    finally:
        profile.clear()


async def cdp_open_background_tab(cdp_url, url, wait_seconds=8):
    """Open a URL in a background tab via raw CDP without switching agent-browser's active tab or refs."""
    ws_url = validate_local_cdp_url(cdp_url)
    http = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=None, sock_connect=10))
    ws = None
    try:
        ws = await http.ws_connect(ws_url, max_msg_size=16 * 1024 * 1024, autoping=True)
        await ws.send_str(json.dumps({
            "id": 1, "method": "Target.createTarget",
            "params": {"url": url, "background": True},
        }))
        target_id = None
        async for msg in ws:
            if msg.type != WSMsgType.TEXT:
                continue
            data = json.loads(msg.data)
            if data.get("id") == 1:
                if "error" in data:
                    return None
                target_id = (data.get("result") or {}).get("targetId")
                break
    finally:
        if ws is not None:
            await ws.close()
        await http.close()
    if not target_id:
        return None
    deadline = time.monotonic() + max(1, wait_seconds)
    async with Cdp(ws_url, target_id) as bg:
        while time.monotonic() < deadline:
            try:
                ready = await bg.evaluate("document.readyState === 'complete' && (document.body?.innerText || '').trim().length > 40")
                if ready:
                    break
            except CdpError:
                pass
            await asyncio.sleep(0.5)
    return target_id


async def cdp_email_otp(
    cdp_url, active_target_id, mail_target_id, focus_fn, pinned_origin,
    sender, target, label="Verification Code", wait_seconds=20, allow_http_loopback=False,
    max_age_ms=300000,
):
    """Read a fresh verification code from one or more background mail tabs and fill the login tab over CDP."""
    async with Cdp(cdp_url, active_target_id) as active_cdp:
        tree = await active_cdp.call("Page.getFrameTree")
        live_url = tree.get("frameTree", {}).get("frame", {}).get("url", "")
        if origin_of(live_url, allow_http_loopback) != pinned_origin:
            return {"status": "origin_changed", "detail": "target", "fields": []}

    mail_ids = [mail_target_id] if isinstance(mail_target_id, str) else [m for m in (mail_target_id or []) if m]
    if not mail_ids:
        return {"status": "no_mail_tab", "fields": []}

    deadline = time.monotonic() + max(1, min(90, int(wait_seconds)))
    code = None
    opened_at = {}
    while True:
        now = time.monotonic()
        for mid in mail_ids:
            skip_nav = (mid in opened_at) and ((now - opened_at[mid]) < 6.0)
            expr = f"{MAIL_EXTRACT_JS}({json.dumps(sender or '')}, true, {int(max_age_ms)}, {'true' if skip_nav else 'false'})"
            val = None
            try:
                async with Cdp(cdp_url, mid) as mail_cdp:
                    val = await mail_cdp.evaluate(expr)
            except (CdpError, OSError, aiohttp.ClientError, asyncio.TimeoutError):
                val = None
            if isinstance(val, dict):
                st = val.get("state")
                if st == "opened":
                    opened_at[mid] = time.monotonic()
                elif st == "found":
                    cand = str(val.get("code") or "").strip()
                    if 4 <= len(cand) <= 12 and not any(ord(c) < 32 or ord(c) == 127 for c in cand):
                        code = cand
                        break
        if code or time.monotonic() >= deadline:
            break
        await asyncio.sleep(1.0)

    if not code:
        return {"status": "not_found", "fields": []}

    items = [({"target": target, "label": label}, code)]
    code = ""
    try:
        filled = await cdp_fill(cdp_url, active_target_id, focus_fn, pinned_origin, items, allow_http_loopback)
    except FillAbort as exc:
        return {"status": exc.status, "detail": exc.detail, "fields": exc.filled}
    finally:
        items.clear()
    return {"status": "filled", "source": "mail_tab", "fields": filled}
