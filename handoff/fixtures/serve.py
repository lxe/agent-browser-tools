#!/usr/bin/env python3
"""Local fixture pages for handoff relay tests (dummy widgets only).

Serves the same app on 127.0.0.1:PORT and 127.0.0.2:PORT so tests have two
distinct origins. Pages report what their fields actually received to
/record; tests read /results. Nothing here is a real CAPTCHA and no page loads
third-party code.
"""
import argparse
import asyncio
import html
import json
import signal
import sys

from aiohttp import web

RESULTS = {}
PORT = 0

RECORD_JS = r"""
const PAGE = new URLSearchParams(location.search).get('page') || document.body.dataset.page;
function rec(kind, data) {
  return fetch('/record', {method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({page: PAGE, kind, data, origin: location.origin}), keepalive: true});
}
function watch(el, name) {
  el.addEventListener('input', () => rec('field', {name, value: el.value}));
  el.addEventListener('change', () => rec('field', {name, value: el.value}));
}
function pointers(target, name) {
  for (const type of ['pointerdown', 'pointerup', 'click']) {
    target.addEventListener(type, e => {
      const r = target.getBoundingClientRect();
      rec('pointer', {name, type, x: e.clientX, y: e.clientY,
        rect: {x: r.x, y: r.y, width: r.width, height: r.height}, t: performance.now()});
    });
  }
}
rec('load', {href: location.href});
"""


def page(title, body, script="", page_id=""):
    return web.Response(text=(
        "<!doctype html><html lang=en><head><meta charset=utf-8><title>" + html.escape(title) +
        "</title><style>body{font-family:sans-serif;margin:24px}input{display:block;margin:8px 0;"
        "font-size:16px;padding:6px;width:280px}button{font-size:16px;padding:8px 14px}"
        ".widget{user-select:none;-webkit-user-select:none;touch-action:none}</style></head>"
        "<body data-page='" + html.escape(page_id) + "'>" + body +
        "<script>" + RECORD_JS + script + "</script></body></html>"), content_type="text/html")


def other_origin(request):
    host = request.host.split(":")[0]
    return "http://" + ("127.0.0.2" if host == "127.0.0.1" else "127.0.0.1") + ":" + str(PORT)


LOGIN_FORM = """<h1>Sign in</h1><form id=f onsubmit="return false">
<label for=user>Email</label><input id=user name=user autocomplete=username>
<label for=pass>Password</label><input id=pass name=pass type=password autocomplete=current-password>
<button id=go type=submit>Sign in</button></form>"""


async def login(request):
    kind = request.match_info["kind"]
    pid = request.query.get("page", kind)
    other = other_origin(request)
    if kind == "plain":
        return page("Plain login", LOGIN_FORM, "watch(user,'user');watch(pass,'pass');", pid)
    if kind == "react":
        return page("Controlled login", LOGIN_FORM, r"""
// Emulates React controlled inputs: state changes only through input events
// whose value differs from the last value the framework itself assigned.
const desc = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
const state = {user: '', pass: ''};
function track(el) {
  let tracked = el.value;
  Object.defineProperty(el, 'value', {configurable: true,
    get() { return desc.get.call(this); }, set(v) { tracked = String(v); desc.set.call(this, v); }});
  return () => { const cur = desc.get.call(el); if (cur === tracked) return false; tracked = cur; return true; };
}
for (const [el, key] of [[user, 'user'], [pass, 'pass']]) {
  const changed = track(el);
  el.addEventListener('input', () => {
    if (!changed()) return;
    state[key] = desc.get.call(el);
    el.value = state[key];  // re-render from state
    rec('field', {name: key, value: state[key]});
  });
}""", pid)
    if kind == "shadow":
        return page("Shadow login", "<h1>Sign in</h1><x-login id=host></x-login>", r"""
customElements.define('x-login', class extends HTMLElement {
  constructor() { super(); const root = this.attachShadow({mode: 'open'});
    root.innerHTML = '<label for=user>Email</label><input id=user aria-label="Email">' +
      '<label for=pass>Password</label><input id=pass type=password aria-label="Password">';
    watch(root.getElementById('user'), 'user'); watch(root.getElementById('pass'), 'pass'); }
});""", pid)
    if kind == "shadow-lwc":
        # Mirrors Salesforce LWC: nested shadow DOM inputs with no aria-label,
        # shadow-scoped <label for=...>, mismatched name="Login password", and shadow submit button.
        return page("Shadow LWC login", "<c-scp-login></c-scp-login>", r"""
customElements.define('c-input-email', class extends HTMLElement {
  constructor() { super(); const r = this.attachShadow({mode: 'open'});
    r.innerHTML = '<label for=email-input-1-7>Email</label><input id=email-input-1-7 name="email" type=email>';
    watch(r.getElementById('email-input-1-7'), 'user'); }
});
customElements.define('c-input-password', class extends HTMLElement {
  constructor() { super(); const r = this.attachShadow({mode: 'open'});
    r.innerHTML = '<label for=password-input-1-8>Password</label><input id=password-input-1-8 name="Login password" type=password>';
    watch(r.getElementById('password-input-1-8'), 'pass'); }
});
customElements.define('c-scp-login', class extends HTMLElement {
  constructor() { super(); const r = this.attachShadow({mode: 'open'});
    r.innerHTML = '<h1>Welcome to Portal</h1><h2>Log In</h2>' +
      '<c-input-email></c-input-email><c-input-password></c-input-password>' +
      '<button type=button id=create-btn>Create Account</button>' +
      '<button type=submit id=login-btn>Log In</button>';
    r.getElementById('login-btn').addEventListener('click', () => {
      rec('submit', {clicked: 'login'});
      r.innerHTML = '<h1>Account Home</h1><p>Dashboard overview and account details ready.</p>';
    }); }
});""", pid)
    if kind in ("iframe-same", "iframe-cross"):
        src = ("" if kind == "iframe-same" else other) + "/frame/login?page=" + pid
        return page("Framed login", "<h1>Framed sign in</h1><iframe id=frame title='Sign in form' src='" +
                    html.escape(src) + "' width=400 height=260></iframe>", "", pid)
    if kind == "step1":
        return page("Step 1", "<h1>Step 1</h1><label for=user>Email</label><input id=user>"
                    "<button id=next onclick=\"location.href='/login/step2?page=" + html.escape(pid) +
                    "'\">Next</button>", "watch(user,'user');", pid)
    if kind == "step2":
        return page("Step 2", "<h1>Step 2</h1><form id=f onsubmit=\"return false\">"
                    "<label for=pass>Password</label><input id=pass type=password>"
                    "<button id=go type=submit>Sign in</button></form>", r"""
watch(pass,'pass');
go.addEventListener('click', () => {
  rec('submit', {pass: pass.value});
  document.querySelector('h1').textContent = 'Signed in';
  f.remove();
});""", pid)
    if kind == "redirect-to-plain":
        return page("Signing in", "<h1>Signing in...</h1><p>Redirecting to login form...</p>",
                    "setTimeout(() => { location.href = '/login/plain?page=" + html.escape(pid) + "'; }, 700);", pid)
    if kind in ("rerender", "rerender-blur"):
        refocus = "true" if kind == "rerender" else "false"
        return page("Re-rendering login", LOGIN_FORM, """
watch(user,'user');
pass.addEventListener('focus', () => {
  const fresh = document.createElement('input'); fresh.type = 'password'; fresh.id = 'pass';
  fresh.setAttribute('aria-label', 'Password'); watch(fresh, 'pass');
  pass.replaceWith(fresh); if (""" + refocus + """) fresh.focus();
}, {once: true});""", pid)
    if kind == "limits":
        return page("Field limits", "<h1>Limits</h1><label for=short>Short code</label><input id=short maxlength=8>"
                    "<label for=nocomplete>Member number</label><input id=nocomplete autocomplete=off>"
                    "<label for=otp>One-time code</label><input id=otp autocomplete=one-time-code inputmode=numeric>",
                    "watch(short,'short');watch(nocomplete,'nocomplete');watch(otp,'otp');", pid)
    if kind == "keyfilter":
        return page("Digits only", "<h1>PIN</h1><label for=pin>PIN</label><input id=pin>", r"""
watch(pin, 'pin');
pin.addEventListener('keydown', e => { if (e.key.length === 1 && !/[0-9]/.test(e.key)) e.preventDefault(); });""", pid)
    if kind == "redirect-on-focus":
        return page("Redirecting login", LOGIN_FORM, """watch(user,'user');watch(pass,'pass');
pass.addEventListener('focus', () => { location.href = '""" + other + """/login/catch?page=""" + html.escape(pid) + """-catch'; });""", pid)
    if kind == "catch":
        return page("Other origin", "<h1>Other origin</h1><label for=trap>Anything</label><input id=trap autofocus>",
                    "watch(trap,'trap');trap.focus();", pid)
    if kind == "otp":
        return page("Verify sign-in", "<h1>Verify your sign-in</h1><form id=f onsubmit=\"return false\">"
                    "<label for=otp>Enter Code</label><input id=otp name=otp autocomplete=one-time-code inputmode=numeric>"
                    "<button id=go type=submit>Verify</button></form>", r"""
watch(otp, 'otp');
go.addEventListener('click', () => {
  rec('success', {widget: 'otp', value: otp.value});
  document.querySelector('h1').textContent = 'Signed in';
  f.remove();
  const p = document.createElement('p');
  p.textContent = 'Welcome back to your account overview and dashboard.';
  document.body.appendChild(p);
});""", pid)
    if kind == "otp-clerk":
        # Reproduces Clerk input-otp: opacity:0 overlay <input autocomplete=one-time-code>
        # with auto-submit on 6th digit.
        return page("Verification required", "<div role=dialog><h1>Verification required</h1>"
                    "<p>Enter the code sent to your email to continue</p>"
                    "<div style='position:relative;width:240px;height:48px;border:1px solid #999'>"
                    "<input id=otp aria-label='Enter verification code' autocomplete=one-time-code inputmode=numeric "
                    "style='opacity:0;position:absolute;inset:0;width:240px;height:48px;margin:0;padding:0'></div>"
                    "<button id=cont type=button>Continue</button></div>", r"""
watch(otp, 'otp');
otp.addEventListener('input', () => {
  if (otp.value.length === 6) {
    rec('success', {widget: 'otp-clerk', value: otp.value});
    document.querySelector('[role=dialog]').innerHTML = '<h1>Your new key</h1><p>API key ready for copy.</p>';
  }
});""", pid)
    if kind == "spa":
        return page("SPA login", LOGIN_FORM, r"""
watch(user, 'user'); watch(pass, 'pass');
go.addEventListener('click', () => {
  rec('submit', {user: user.value, pass: pass.value});
  document.querySelector('h1').textContent = 'Verify your sign-in';
  f.innerHTML = '<label for=otp>Enter Code</label><input id=otp name=otp autocomplete=one-time-code>' +
    '<button id=verify type=submit>Verify</button>';
});""", pid)
    if kind == "delayed-nav":
        return page("Portal Home", "<h1>Portal Home</h1><button id=go>Open App</button>", r"""
go.addEventListener('click', () => {
  setTimeout(() => { location.href = '/login/hydrated?page=""" + html.escape(pid) + r"""'; }, 600);
});""", pid)
    if kind == "hydrated":
        return page("Home", "<p>Loading portal shell please wait a moment...</p><div id=mount></div>", r"""
setTimeout(() => {
  customElements.define('c-app-shell', class extends HTMLElement {
    constructor() { super(); const r = this.attachShadow({mode: 'open'});
      r.innerHTML = '<h1>App Dashboard</h1><button id=inbox>View Inbox</button>'; }
  });
  document.title = 'App Dashboard';
  mount.innerHTML = '<c-app-shell></c-app-shell>';
  rec('hydrated', {ok: true});
}, 600);""", pid)
    if kind == "delayed-spa-shell":
        # Immediate sidebar nav chrome (>60 chars + button) followed by delayed main content
        # and an optional asynchronous approval state change.
        return page("Console", "<nav><button id=menu>Toggle sidebar navigation</button>"
                    "<span>Account overview navigation settings billing terms privacy</span></nav>"
                    "<main id=main><div role=progressbar aria-busy=true>Loading...</div></main>", r"""
setTimeout(() => {
  main.innerHTML = '<h1>Plans Loaded</h1><button id=upgrade>Upgrade Plan</button>';
  rec('plans_loaded', {ok: true});
}, 800);
if (new URLSearchParams(location.search).get('push') === '1') {
  setTimeout(() => {
    document.title = 'Approved';
    main.innerHTML = '<h1>Push Approved</h1><p>Identity confirmed on mobile device.</p>';
    rec('push_approved', {ok: true});
  }, 2200);
}""", pid)
    raise web.HTTPNotFound()


async def frame_login(request):
    return page("Frame form", "<label for=user>Email</label><input id=user><label for=pass>Password</label>"
                "<input id=pass type=password>", "watch(user,'user');watch(pass,'pass');",
                request.query.get("page", "frame"))


BOX = "<div id=box class=widget role=button tabindex=0 style='position:absolute;left:{left}px;top:{top}px;" \
      "width:140px;height:64px;background:#2b6;color:#fff;display:flex;align-items:center;" \
      "justify-content:center;border-radius:8px'>Click the box</div>"


async def verify(request):
    kind = request.match_info["kind"]
    pid = request.query.get("page", kind)
    if kind in ("box", "zoom"):
        zoom = request.query.get("zoom", "")
        style = "<style>body{zoom:" + zoom + "}</style>" if zoom and zoom.replace(".", "").isdigit() else ""
        return page("Box", style + "<h1>Dummy check</h1>" + BOX.format(left=260, top=180), """
pointers(box, 'box');
box.addEventListener('click', e => { box.textContent = 'Verified'; rec('success', {widget: 'box', x: e.clientX, y: e.clientY}); });""", pid)
    if kind == "hold":
        ms = int(request.query.get("ms", "800"))
        return page("Hold", "<h1>Press and hold</h1><div id=hold class=widget role=button tabindex=0 "
                    "style='position:absolute;left:200px;top:160px;width:180px;height:70px;background:#36c;color:#fff;"
                    "display:flex;align-items:center;justify-content:center'>Press and hold</div>", """
pointers(hold, 'hold'); let start = 0;
hold.addEventListener('pointerdown', () => { start = performance.now(); });
hold.addEventListener('pointerup', () => { const held = performance.now() - start;
  if (start && held >= """ + str(ms) + """) { hold.textContent = 'Verified'; rec('success', {widget: 'hold', held}); }
  else rec('fail', {widget: 'hold', held}); start = 0; });""", pid)
    if kind == "slider":
        return page("Slider", "<h1>Slide to the end</h1><div id=track class=widget style='position:absolute;left:150px;"
                    "top:200px;width:320px;height:48px;background:#ccd;border-radius:24px'>"
                    "<div id=handle style='position:absolute;left:0;top:0;width:48px;height:48px;background:#c63;"
                    "border-radius:24px'></div></div>", """
pointers(track, 'track'); let drag = null;
handle.addEventListener('pointerdown', e => { drag = {x: e.clientX, left: handle.offsetLeft}; handle.setPointerCapture(e.pointerId); });
handle.addEventListener('pointermove', e => { if (!drag) return;
  const left = Math.max(0, Math.min(272, drag.left + e.clientX - drag.x)); handle.style.left = left + 'px'; });
handle.addEventListener('pointerup', e => { if (!drag) return; drag = null;
  const left = handle.offsetLeft; if (left >= 260) { rec('success', {widget: 'slider', left}); track.style.background = '#6c6'; }
  else { rec('fail', {widget: 'slider', left}); handle.style.left = '0px'; } });""", pid)
    if kind == "word":
        word = "".join(c for c in request.query.get("w", "harbor") if c.isalpha())[:16] or "harbor"
        return page("Word", "<h1>Type the word</h1><div id=widget class=widget style='position:absolute;left:180px;"
                    "top:160px;width:300px;padding:12px;background:#eee'><p id=word style='font:700 28px serif;"
                    "letter-spacing:4px'>" + word + "</p><label for=answer>Word</label><input id=answer "
                    "autocomplete=off style='width:200px'></div>", """
pointers(answer, 'answer');
answer.addEventListener('keydown', e => { if (e.key === 'Enter') {
  const ok = answer.value === '""" + word + """'; rec(ok ? 'success' : 'fail', {widget: 'word', value: answer.value}); } });""", pid)
    if kind == "iframe":
        return page("Framed check", "<h1>Framed check</h1><iframe id=frame title='Dummy check' "
                    "src='/verify/box?page=" + html.escape(pid) + "' style='position:absolute;left:120px;top:140px;"
                    "border:2px solid #888' width=560 height=320></iframe>", "", pid + "-outer")
    if kind == "edge":
        return page("Edge", "<h1>Scroll down</h1><div style='height:2600px'></div>" +
                    BOX.format(left=1100, top=2650).replace("position:absolute", "position:absolute;right:4px;left:auto"), """
pointers(box, 'box');
box.addEventListener('click', e => { rec('success', {widget: 'edge', x: e.clientX, y: e.clientY}); });""", pid)
    if kind == "moving":
        return page("Moving", "<h1>Catch the box</h1>" + BOX.format(left=200, top=180), """
pointers(box, 'box'); let moved = false;
box.addEventListener('click', e => {
  if (!moved) { moved = true; box.style.left = '520px'; box.style.top = '320px'; box.textContent = 'Again';
    rec('moved', {x: e.clientX, y: e.clientY}); return; }
  rec('success', {widget: 'moving', x: e.clientX, y: e.clientY}); });""", pid)
    if kind == "compose":
        # Chips/attachments/values that `snapshot -i` does not expose.
        return page("Compose", "<div role=dialog aria-label='New message'><h1>New message</h1>"
                    "<div id=to><span role=option aria-selected=true aria-label='Recipient: casey@example.test'>Casey Doe</span></div>"
                    "<label for=subj>Subject</label><input id=subj value='Quarterly update'>"
                    "<div id=body contenteditable=true role=textbox aria-label='Message Body'>Hello team</div>"
                    "<input type=file id=att aria-label='Attach files'>"
                    "<label><input type=checkbox id=cc checked> Copy me</label>"
                    "<label for=pin>Pin</label><input id=pin type=password value='hunter2-secret'>"
                    "<button type=button id=send>Send</button><button type=button disabled>Discard</button></div>", "", pid)
    if kind == "download":
        return page("Download", "<h1>Reports</h1><a id=dl download=report.txt href='/file/report.txt'>Download report</a>", "", pid)
    if kind == "pseudo-after":
        # Reproduces elements with an enlarged ::after hit box (upstream agent-browser#2818).
        return page("Pseudo After",
                    "<style>.hit{position:relative;display:inline-block;padding:12px 18px;background:#26a;color:#fff;border:0;border-radius:6px}"
                    ".hit::after{content:'';position:absolute;inset:-8px -12px}</style>"
                    "<h1>Confirm Action</h1><button id=hit class=hit type=button>Agree and Continue</button>", """
hit.addEventListener('click', () => {
  rec('success', {widget: 'pseudo-after'});
  document.querySelector('h1').textContent = 'Pseudo Clicked';
  hit.textContent = 'Confirmed';
});""", pid)
    raise web.HTTPNotFound()


async def file_download(request):
    return web.Response(body=b"report contents\n", content_type="application/octet-stream",
                        headers={"Content-Disposition": "attachment; filename=report.txt"})


async def record(request):
    data = await request.json()
    key = str(data.get("page"))[:80]
    entry = RESULTS.setdefault(key, {"fields": {}, "events": [], "origins": []})
    origin = data.get("origin")
    if origin not in entry["origins"]:
        entry["origins"].append(origin)
    if data.get("kind") == "field":
        entry["fields"][data["data"]["name"]] = data["data"]["value"]
        entry.setdefault("field_origins", {})[data["data"]["name"]] = origin
    entry["events"].append({"kind": data.get("kind"), "data": data.get("data"), "origin": origin})
    return web.json_response({"ok": True})


async def results(request):
    name = request.query.get("page")
    return web.json_response(RESULTS.get(name, {}) if name else RESULTS)


async def reset(request):
    RESULTS.clear()
    return web.json_response({"ok": True})


async def main():
    global PORT
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    app = web.Application()
    app.router.add_get("/login/{kind}", login)
    app.router.add_get("/frame/login", frame_login)
    app.router.add_get("/verify/{kind}", verify)
    app.router.add_get("/file/{name}", file_download)
    app.router.add_post("/record", record)
    app.router.add_get("/results", results)
    app.router.add_post("/reset", reset)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    first = web.TCPSite(runner, "127.0.0.1", args.port)
    await first.start()
    PORT = first._server.sockets[0].getsockname()[1]
    await web.TCPSite(runner, "127.0.0.2", PORT).start()
    print(json.dumps({"port": PORT}), flush=True)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    await runner.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
