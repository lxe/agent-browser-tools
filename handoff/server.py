#!/usr/bin/env python3
"""Tailnet human-handoff relay for Agent Browser.

Two kinds of moments are handed to the account owner on their phone:

* credential entry: the owner types values on the phone; the relay inserts them
  into the pinned-origin page with CDP ``Input.insertText``. Values never reach
  the agent: they are not returned by any endpoint, never passed through argv,
  env, files or logs, and never sent through agent-browser commands.
* human verification: the owner gets a live view of a page region from the
  session's stream and controls it directly. The relay only forwards the
  owner's own pointer and keyboard input; it never interprets, solves or
  bypasses a challenge.

The public app listens on 127.0.0.1 only and is meant to be exposed tailnet-only
with ``tailscale serve``. The control API used by ``agent-browser-handoff`` is a
separate app on an owner-only unix socket and has no route on the public app.
"""

import argparse
import asyncio
import hashlib
import hmac
import importlib.util
import json
import logging
import math
import os
import re
import secrets
import socket
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from aiohttp import WSMsgType, web

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cdp_bridge  # noqa: E402

DEFAULT_PORT = 4850
RID_RE = re.compile(r"[A-Za-z0-9_-]{16}\Z")
SESSION_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
TARGET_RE = re.compile(r"[^\s:\x00-\x1f\x7f]{1,256}\Z")
LABEL_RE = re.compile(r"[^\x00-\x1f\x7f]{1,64}\Z")
NAME_RE = re.compile(r"[a-zA-Z0-9_-]{1,64}\Z")
ENV_RE = re.compile(r"AGENT_BROWSER_[A-Z0-9_]{1,64}\Z")
ENV_SECRET_RE = re.compile(r"PASSWORD|SECRET|TOKEN|KEY|HEADERS|CREDENTIAL")
HOST_RE = re.compile(r"[A-Za-z0-9.-]{1,253}\Z")
LOGIN_RE = re.compile(r"[^\s\x00-\x1f\x7f]{1,256}\Z")
FIELD_KINDS = ("text", "username", "email", "password", "secret", "otp")
TERMINAL = {
    "filled", "done", "cancelled", "expired", "locked", "origin_changed",
    "navigated", "field_error", "failed", "session_relaunched",
}
EXIT_STATUS = {"pending", "filling"} | TERMINAL
# Characters refused in values: C0/C1 controls, DEL and line/paragraph separators.
# Login fields are single line; newline handling is explicit rejection.
BAD_VALUE_RE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_VALUE_CHARS = 4096
MAX_VALUE_BYTES = 16384
MAX_FIELDS = 8
# agent-browser global flags the CLI may forward so commands match how the
# session was launched (a mismatch would make agent-browser relaunch it).
AB_VALUE_FLAGS = {
    "--config", "--profile", "--executable-path", "--args", "--engine",
    "--namespace", "--state", "--extension", "--init-script", "--proxy",
    "--proxy-bypass", "--restore", "--restore-save", "--idle-timeout",
}
AB_BOOL_FLAGS = {
    "--headed", "--no-auto-connect", "--auto-connect", "--ignore-https-errors",
    "--hide-scrollbars",
}

log = logging.getLogger("agent-browser-handoff")


class HandoffError(Exception):
    """Error carrying a short machine-readable code; never a secret value."""

    def __init__(self, code, status=400):
        super().__init__(code)
        self.code = code
        self.status = status


class FillAbort(Exception):
    def __init__(self, status, detail="", filled=()):
        super().__init__(status)
        self.status = status
        self.detail = detail
        self.filled = list(filled)


# ---------------------------------------------------------------- config

def default_config_path():
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "agent-browser-handoff" / "config.json"


def default_runtime_dir():
    base = os.environ.get("XDG_RUNTIME_DIR") or "/run/user/" + str(os.getuid())
    return Path(base) / "agent-browser-handoff"


def check_owner_only(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise HandoffError("insecure_permissions:" + str(path), 500)


def load_config(path):
    path = Path(path)
    check_owner_only(path.parent, directory=True)
    check_owner_only(path)
    data = json.loads(path.read_text())
    logins = data.get("allowed_logins")
    if not isinstance(logins, list) or not logins or not all(
        isinstance(item, str) and LOGIN_RE.fullmatch(item) for item in logins
    ):
        raise HandoffError("config_allowed_logins", 500)
    host = data.get("public_host")
    if not isinstance(host, str) or not HOST_RE.fullmatch(host):
        raise HandoffError("config_public_host", 500)
    port = data.get("public_port", 8452)
    scheme = data.get("public_scheme", "https")
    if not isinstance(port, int) or not 0 < port < 65536 or scheme not in ("https", "http"):
        raise HandoffError("config_public_port", 500)
    extra = data.get("extra_hosts", [])
    if not isinstance(extra, list) or not all(isinstance(h, str) and len(h) < 300 for h in extra):
        raise HandoffError("config_extra_hosts", 500)
    return {
        "allowed_logins": logins,
        "public_host": host,
        "public_port": port,
        "public_scheme": scheme,
        "extra_hosts": extra,
        "agent_browser_bin": str(data.get("agent_browser_bin") or "agent-browser"),
        "credential_manager_dir": str(
            data.get("credential_manager_dir")
            or Path.home() / ".local/share/agent-browser-credentials"
        ),
        "vault_root": str(data.get("vault_root") or Path.home() / ".agent-browser"),
        "stream_max_fps": int(data.get("stream_max_fps", 8)),
    }


def init_config(path, agent_browser_bin=None, force=False):
    """Write a default owner-only config from `tailscale status --json`."""
    path = Path(path)
    if path.exists() and not force:
        return False
    status = json.loads(subprocess.run(
        ["tailscale", "status", "--json"], capture_output=True, text=True,
        check=True, timeout=15,
    ).stdout)
    me = status["Self"]
    login = status["User"][str(me["UserID"])]["LoginName"]
    host = me["DNSName"].rstrip(".")
    config = {
        "allowed_logins": [login],
        "public_host": host,
        "public_port": 8452,
        "agent_browser_bin": agent_browser_bin or "agent-browser",
    }
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    temp = path.with_suffix(".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(config, stream, indent=2)
        stream.write("\n")
    os.replace(temp, path)
    return True


# ---------------------------------------------------------------- helpers

class Bucket:
    """Token bucket rate limiter."""

    def __init__(self, burst, per_second):
        self.burst = float(burst)
        self.rate = float(per_second)
        self.tokens = float(burst)
        self.stamp = time.monotonic()

    def _refill(self):
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.stamp) * self.rate)
        self.stamp = now

    def take(self, amount=1.0):
        self._refill()
        if self.tokens >= amount:
            self.tokens -= amount
            return True
        return False

    def empty(self):
        self._refill()
        return self.tokens < 1.0


def digest(token):
    return hashlib.sha256(token.encode()).digest()


def origin_of(url, allow_http_loopback=False):
    """Return scheme://host[:port] for an acceptable login URL, else None."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except (ValueError, TypeError):
        return None
    host = (parts.hostname or "").lower()
    if not host or parts.username or parts.password:
        return None
    scheme = parts.scheme.lower()
    if scheme == "https":
        default = 443
    elif scheme == "http" and allow_http_loopback and host in ("127.0.0.1", "127.0.0.2", "localhost", "::1"):
        default = 80
    else:
        return None
    shown = "[" + host + "]" if ":" in host else host
    return scheme + "://" + shown + ("" if port in (None, default) else ":" + str(port))


def validate_ab(ab_args, ab_env):
    if not isinstance(ab_args, list) or len(ab_args) > 32:
        raise HandoffError("invalid_ab_args")
    expect_value = False
    for item in ab_args:
        if not isinstance(item, str) or len(item) > 4096 or "\x00" in item:
            raise HandoffError("invalid_ab_args")
        if expect_value:
            expect_value = False
            continue
        flag = item.split("=", 1)[0]
        if flag in AB_VALUE_FLAGS:
            expect_value = "=" not in item
        elif item not in AB_BOOL_FLAGS:
            raise HandoffError("invalid_ab_args")
    if expect_value:
        raise HandoffError("invalid_ab_args")
    if not isinstance(ab_env, dict) or len(ab_env) > 64:
        raise HandoffError("invalid_ab_env")
    clean = {}
    for key, value in ab_env.items():
        if (not isinstance(key, str) or not ENV_RE.fullmatch(key) or ENV_SECRET_RE.search(key)
                or key in ("AGENT_BROWSER_SESSION", "AGENT_BROWSER_JSON")):
            raise HandoffError("invalid_ab_env")
        if not isinstance(value, str) or len(value) > 4096 or "\x00" in value:
            raise HandoffError("invalid_ab_env")
        clean[key] = value
    return list(ab_args), clean


def parse_fields(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_FIELDS:
        raise HandoffError("invalid_fields")
    fields = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise HandoffError("invalid_fields")
        target, label, kind = item.get("target"), item.get("label"), item.get("kind") or ""
        if not isinstance(target, str) or not TARGET_RE.fullmatch(target):
            raise HandoffError("invalid_field_target")
        if not isinstance(label, str) or not LABEL_RE.fullmatch(label):
            raise HandoffError("invalid_field_label")
        if not kind:
            kind = "password" if re.search(r"pass(word|code|phrase)?\b|pin\b", label, re.I) else "text"
        if kind not in FIELD_KINDS:
            raise HandoffError("invalid_field_kind")
        fields.append({"id": "f" + str(index), "target": target, "label": label, "kind": kind})
    labels = [f["label"] for f in fields]
    if len(set(labels)) != len(labels):
        raise HandoffError("duplicate_field_label")
    return fields


def vault_roles(fields, vault_username=""):
    """Return (username_field_or_None, password_field) when unambiguous, else None."""
    passwords = [f for f in fields if f["kind"] == "password"]
    if len(passwords) != 1:
        return None
    users = [f for f in fields if f["kind"] == "username"]
    if not users:
        users = [f for f in fields if f["kind"] in ("text", "email")]
    if len(users) == 1:
        return users[0], passwords[0]
    if not users and isinstance(vault_username, str) and vault_username:
        return None, passwords[0]
    return None


def validate_value(value):
    if not isinstance(value, str) or not value:
        raise HandoffError("empty_value")
    if len(value) > MAX_VALUE_CHARS or len(value.encode("utf-8", "surrogatepass")) > MAX_VALUE_BYTES:
        raise HandoffError("value_too_long")
    if BAD_VALUE_RE.search(value):
        raise HandoffError("value_has_control_characters")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise HandoffError("invalid_unicode") from None
    return value


def number(value, low, high):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return max(low, min(high, float(value)))


# ---------------------------------------------------------------- driver

FOCUS_PROBE = cdp_bridge.FOCUS_PROBE
Cdp = cdp_bridge.Cdp


class AgentBrowser:
    """Runs agent-browser commands and inserts values over CDP."""

    def __init__(self, binary="agent-browser", allow_http_loopback=False):
        self.binary = binary
        self.allow_http_loopback = allow_http_loopback

    async def run(self, ctx, *command, session=True, timeout=45):
        argv = [self.binary, *ctx["ab_args"]]
        if session:
            argv += ["--session", ctx["session"]]
        argv += ["--json", *command]
        env = os.environ.copy()
        env.update(ctx["ab_env"])
        env.pop("AGENT_BROWSER_SESSION", None)
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL, env=env)
            out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            raise HandoffError("agent_browser_timeout:" + command[0], 502)
        except OSError:
            raise HandoffError("agent_browser_unavailable", 502)
        try:
            result = json.loads(out.decode() or "{}")
        except ValueError:
            raise HandoffError("agent_browser_bad_output:" + command[0], 502)
        if not result.get("success", False):
            raise HandoffError("agent_browser_failed:" + command[0], 502)
        data = result.get("data") or {}
        lifecycle = data.get("lifecycle") or {}
        if lifecycle.get("relaunchedBrowser") or lifecycle.get("launched"):
            raise HandoffError("session_relaunched", 409)
        return data

    async def preflight(self, ctx):
        """Confirm the session exists and that our flags match its launch.

        `stream status` reports launch-option differences without applying them,
        so this never relaunches or creates a browser.
        """
        listing = await self.run(ctx, "session", "list", session=False)
        if ctx["session"] not in (listing.get("sessions") or []):
            raise HandoffError("unknown_session", 404)
        status = await self.run(ctx, "stream", "status")
        changes = [
            c for c in (((status.get("lifecycle") or {}).get("settings") or {}).get("changes") or [])
            if c.get("effect") != "ignored"
        ]
        if changes:
            raise HandoffError("launch_options_differ", 409)
        if not status.get("connected"):
            raise HandoffError("browser_not_connected", 409)
        return status

    async def current_url(self, ctx):
        url = (await self.run(ctx, "get", "url")).get("url")
        if not isinstance(url, str):
            raise HandoffError("no_url", 502)
        return url

    async def active_target(self, ctx):
        tabs = (await self.run(ctx, "tab", "list")).get("tabs") or []
        active = [t for t in tabs if t.get("active") and t.get("type", "page") == "page"]
        if len(active) != 1 or not isinstance(active[0].get("targetId"), str):
            raise HandoffError("no_active_tab", 409)
        return active[0]["targetId"]

    async def cdp_url(self, ctx):
        url = (await self.run(ctx, "get", "cdp-url")).get("cdpUrl")
        parts = urlsplit(url or "")
        if parts.scheme != "ws" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise HandoffError("cdp_not_local", 409)
        return url

    async def disable_stream(self, ctx):
        try:
            await self.run(ctx, "stream", "disable")
        except Exception:
            pass

    async def fill(self, ctx, pinned_origin, items):
        """Focus each target with stock agent-browser, then insert text directly over local CDP.

        Document navigations are held with Fetch while filling so a page cannot
        swap origin between the origin check and Input.insertText. Values never
        enter argv, env, files, logs, or agent-browser activity streams.
        """
        target_id = await self.active_target(ctx)
        cdp_url = await self.cdp_url(ctx)

        async def focus_fn(target):
            await self.run(ctx, "focus", target)

        try:
            return await cdp_bridge.cdp_fill(
                cdp_url, target_id, focus_fn, pinned_origin, items,
                allow_http_loopback=self.allow_http_loopback,
            )
        except cdp_bridge.FillAbort as exc:
            raise FillAbort(exc.status, exc.detail, exc.filled)
        except cdp_bridge.CdpError as exc:
            raise HandoffError(exc.code, exc.status)


# ---------------------------------------------------------------- state

class Request:
    def __init__(self, kind, ctx, timeout):
        self.id = secrets.token_urlsafe(12)
        token = secrets.token_urlsafe(32)
        self.token_hash = digest(token)
        self.kind = kind
        self.ctx = ctx
        self.created = time.time()
        self.expires = self.created + timeout
        self.status = "pending"
        self.result = {}
        self.finished_at = None
        self.collected = False
        self.event = asyncio.Event()
        self.failures = 0
        self.calls = Bucket(60, 2)
        self.origin = ""
        self.url_path = ""
        self.fields = []
        self.vault_name = ""
        self.vault_username = ""
        self.region = None
        self.stream_port = None
        self.disable_stream = False
        self.stream_cleaned = False
        self.phone_ws = None
        self._token = token  # handed to the CLI once, then dropped

    def take_token(self):
        token, self._token = self._token, None
        return token

    def finish(self, status, **meta):
        if self.status in TERMINAL:
            return False
        self.status = status
        self.result = {"status": status, **meta}
        self.finished_at = time.monotonic()
        self.event.set()
        return True

    def expired(self):
        if self.status == "pending" and time.time() > self.expires:
            self.finish("expired")
        return self.status == "expired"


class Relay:
    def __init__(self, config, driver, allow_http_loopback=False, auth_burst=30, auth_refill=0.5):
        self.config = config
        self.driver = driver
        self.allow_http_loopback = allow_http_loopback
        self.requests = {}
        self.last_activity = time.monotonic()
        self.public_bucket = Bucket(240, 40)
        self.auth_failures = Bucket(auth_burst, auth_refill)
        host, port, scheme = config["public_host"], config["public_port"], config["public_scheme"]
        default_port = 443 if scheme == "https" else 80
        authority = host if port == default_port else host + ":" + str(port)
        self.base_url = scheme + "://" + authority
        self.allowed_hosts = {authority, host + ":" + str(port), *config["extra_hosts"]}
        self.allowed_origins = {self.base_url}
        self.ws_origin = ("wss://" if scheme == "https" else "ws://") + authority
        self.page_html = (Path(__file__).with_name("page.html")).read_text()
        self.vault_module = None

    # ---- lifecycle
    def sweep(self):
        now = time.time()
        for rid, req in list(self.requests.items()):
            req.expired()
            if req.status in TERMINAL and now - req.created > 3600 + 600:
                del self.requests[rid]

    def any_active(self):
        return any(r.status in ("pending", "filling") and not r.expired() for r in self.requests.values())

    def has_uncollected(self, grace=300):
        now = time.monotonic()
        return any(
            r.status in TERMINAL and not r.collected and r.finished_at is not None and (now - r.finished_at) < grace
            for r in self.requests.values()
        )

    def touch(self):
        self.last_activity = time.monotonic()

    async def cleanup_stream(self, req):
        if req.kind == "verify" and req.disable_stream and not req.stream_cleaned:
            req.stream_cleaned = True
            if hasattr(self.driver, "disable_stream"):
                await self.driver.disable_stream(req.ctx)

    async def sweeper(self, stop_event=None, idle_timeout=0):
        while True:
            await asyncio.sleep(1)
            self.sweep()
            for req in list(self.requests.values()):
                if req.status in TERMINAL and req.disable_stream and not req.stream_cleaned:
                    await self.cleanup_stream(req)
            if self.any_active() or self.has_uncollected():
                self.touch()
            elif idle_timeout > 0 and stop_event is not None and (time.monotonic() - self.last_activity) >= idle_timeout:
                stop_event.set()
                return

    def busy(self, session):
        return any(r.ctx["session"] == session and r.status in ("pending", "filling")
                   and not r.expired() for r in self.requests.values())

    # ---- auth
    def auth_fail(self):
        self.auth_failures.take()

    def lookup(self, rid, token):
        """Validate a rid/token pair. Never distinguishes unknown ids from bad tokens."""
        if self.auth_failures.empty():
            raise HandoffError("rate_limited", 429)
        req = self.requests.get(rid) if RID_RE.fullmatch(rid or "") else None
        if req is None or not token or not hmac.compare_digest(digest(token), req.token_hash):
            self.auth_fail()
            if req is not None:
                req.failures += 1
                if req.failures >= 5:
                    req.finish("locked")
            raise HandoffError("invalid_link", 403)
        if not req.calls.take():
            raise HandoffError("rate_limited", 429)
        req.expired()
        return req

    # ---- vault
    def save_to_vault(self, name, url, username, password, replace):
        if self.vault_module is None:
            source = Path(self.config["credential_manager_dir"]) / "server.py"
            spec = importlib.util.spec_from_file_location("agent_browser_credential_server", source)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            self.vault_module = module
        vault = self.vault_module.Vault(self.config["vault_root"])
        vault.save({"name": name, "url": url, "username": username, "password": password, "replace": replace})

    # ---- control operations
    async def create(self, payload):
        kind = payload.get("kind")
        if kind not in ("credential", "verify"):
            raise HandoffError("invalid_kind")
        session = payload.get("session")
        if not isinstance(session, str) or not SESSION_RE.fullmatch(session):
            raise HandoffError("invalid_session")
        ab_args, ab_env = validate_ab(payload.get("ab_args", []), payload.get("ab_env", {}))
        timeout = payload.get("timeout", 600 if kind == "credential" else 900)
        if not isinstance(timeout, int) or not 30 <= timeout <= 3600:
            raise HandoffError("invalid_timeout")
        ctx = {"session": session, "ab_args": ab_args, "ab_env": ab_env}
        fields, vault_name, vault_username, region, port, disable_stream = [], "", "", None, None, False
        if kind == "credential":
            fields = parse_fields(payload.get("fields"))
            vault_name = payload.get("name") or ""
            vault_username = payload.get("vault_username") or ""
            if vault_username:
                if not isinstance(vault_username, str) or len(vault_username) > 512 or BAD_VALUE_RE.search(vault_username):
                    raise HandoffError("invalid_vault_username")
            if vault_name and (not NAME_RE.fullmatch(vault_name) or not vault_roles(fields, vault_username)):
                raise HandoffError("vault_needs_username_and_password_fields")
        else:
            raw = payload.get("region") or {}
            region = {k: number(raw.get(k), 0, 100000) for k in ("x", "y", "width", "height")}
            if None in region.values() or region["width"] < 1 or region["height"] < 1:
                raise HandoffError("invalid_region")
            port = payload.get("stream_port")
            if not isinstance(port, int) or not 0 < port < 65536:
                raise HandoffError("invalid_stream_port")
            disable_stream = bool(payload.get("disable_stream"))
        if self.busy(session):
            raise HandoffError("session_busy", 409)
        await self.driver.preflight(ctx)
        url = await self.driver.current_url(ctx)
        origin = origin_of(url, self.allow_http_loopback)
        if kind == "credential":
            if origin is None:
                raise HandoffError("origin_not_https", 409)
            claimed = payload.get("origin")
            if claimed is not None and claimed != origin:
                raise HandoffError("origin_changed", 409)
        if self.busy(session):
            raise HandoffError("session_busy", 409)
        req = Request(kind, ctx, timeout)
        req.origin = origin or ""
        parts = urlsplit(url)
        req.url_path = (origin or "") + (parts.path or "/")
        req.fields, req.vault_name, req.vault_username = fields, vault_name, vault_username
        req.region, req.stream_port, req.disable_stream = region, port, disable_stream
        self.requests[req.id] = req
        self.touch()
        link = self.base_url + "/h/" + req.id + "#" + req.take_token()
        return {"id": req.id, "url": link, "expiresAt": int(req.expires)}

    async def wait(self, rid, timeout):
        req = self.requests.get(rid) if RID_RE.fullmatch(rid or "") else None
        if req is None:
            raise HandoffError("unknown_request", 404)
        req.expired()
        if req.status not in TERMINAL:
            try:
                await asyncio.wait_for(req.event.wait(), min(max(timeout, 1), 60))
            except asyncio.TimeoutError:
                req.expired()
        if req.status in TERMINAL:
            req.collected = True
            return req.result
        return {"status": req.status}

    def cancel(self, rid):
        req = self.requests.get(rid) if RID_RE.fullmatch(rid or "") else None
        if req is None:
            raise HandoffError("unknown_request", 404)
        if req.status == "filling":
            return {"status": "filling"}
        req.finish("cancelled", by="agent")
        if req.status in TERMINAL:
            req.collected = True
            return req.result
        return {"status": req.status}

    # ---- phone operations
    def info(self, req):
        base = {"kind": req.kind, "status": req.status, "origin": req.origin,
                "expiresIn": max(0, int(req.expires - time.time()))}
        if req.kind == "credential":
            base["fields"] = [{"id": f["id"], "label": f["label"], "kind": f["kind"]} for f in req.fields]
            base["vault"] = bool(req.vault_name)
            base["vaultName"] = req.vault_name
        else:
            base["region"] = req.region
        return base

    async def submit(self, req, payload):
        if req.kind != "credential":
            raise HandoffError("wrong_kind")
        if req.status != "pending":
            raise HandoffError("request_closed", 410)
        values = payload.get("values")
        if not isinstance(values, dict) or set(values) != {f["id"] for f in req.fields}:
            raise HandoffError("missing_values")
        items = [(f, validate_value(values[f["id"]])) for f in req.fields]
        save = payload.get("save") is True and bool(req.vault_name)
        replace = payload.get("replace") is True
        req.status = "filling"  # single use from here on
        try:
            return await self._fill(req, items, save, replace)
        finally:
            values.clear()
            items.clear()

    async def _fill(self, req, items, save, replace):
        labels = [f["label"] for f, _ in items]
        try:
            await self.driver.preflight(req.ctx)
            url = await self.driver.current_url(req.ctx)
            if origin_of(url, self.allow_http_loopback) != req.origin:
                req.finish("origin_changed", fields=[])
                return req.result
            filled = await self.driver.fill(req.ctx, req.origin, items)
        except FillAbort as abort:
            req.finish(abort.status, fields=abort.filled, detail=abort.detail)
            return req.result
        except HandoffError as error:
            status = "session_relaunched" if error.code == "session_relaunched" else "failed"
            req.finish(status, fields=[], detail=error.code)
            return req.result
        except Exception:
            req.finish("failed", fields=[], detail="internal")
            return req.result
        meta = {"fields": filled}
        if save:
            roles = vault_roles(req.fields, req.vault_username)
            by_id = {f["id"]: v for f, v in items}
            try:
                username_val = by_id[roles[0]["id"]] if roles[0] is not None else req.vault_username
                password_val = by_id[roles[1]["id"]]
                await asyncio.get_running_loop().run_in_executor(
                    None, self.save_to_vault, req.vault_name, req.url_path,
                    username_val, password_val, replace)
                meta["vault"] = "saved"
                meta["name"] = req.vault_name
            except ValueError:
                meta["vault"] = "exists_or_invalid"
            except Exception:
                meta["vault"] = "failed"
            by_id.clear()
        req.finish("filled", **meta)
        return req.result


# ---------------------------------------------------------------- HTTP apps

RELAY = web.AppKey("relay", Relay)
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), clipboard-read=()",
}


def error_response(status, code):
    return web.json_response({"error": code}, status=status)


async def add_headers(request, response):
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    response.headers.setdefault("Content-Security-Policy",
                                "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
    response.headers["Server"] = "handoff"


@web.middleware
async def public_guard(request, handler):
    relay = request.app[RELAY]
    if not relay.public_bucket.take():
        return error_response(429, "rate_limited")
    if request.headers.get("Host", "") not in relay.allowed_hosts:
        return error_response(403, "invalid_host")
    login = request.headers.get("Tailscale-User-Login", "")
    if not any(hmac.compare_digest(login.encode(), allowed.encode())
               for allowed in relay.config["allowed_logins"]):
        relay.auth_fail()
        return error_response(403, "not_authorized")
    if request.method not in ("GET", "POST"):
        return error_response(405, "method_not_allowed")
    if request.method == "POST":
        if request.headers.get("Origin") not in relay.allowed_origins:
            return error_response(403, "invalid_origin")
        if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return error_response(403, "invalid_origin")
        if request.content_type != "application/json":
            return error_response(415, "json_required")
    try:
        return await handler(request)
    except HandoffError as error:
        return error_response(error.status, error.code)
    except web.HTTPException as error:
        return error_response(error.status, "not_found" if error.status == 404 else "bad_request")
    except Exception:
        return error_response(500, "internal_error")


def bearer(request):
    value = request.headers.get("Authorization", "")
    return value[7:] if value.startswith("Bearer ") else ""


async def read_json(request):
    try:
        payload = await request.json()
    except web.HTTPRequestEntityTooLarge:
        raise HandoffError("too_large", 413)
    except (ValueError, UnicodeDecodeError):
        raise HandoffError("invalid_json")
    if not isinstance(payload, dict):
        raise HandoffError("invalid_json")
    return payload


async def page_handler(request):
    relay = request.app[RELAY]
    if not RID_RE.fullmatch(request.match_info["rid"]):
        raise HandoffError("not_found", 404)
    nonce = secrets.token_urlsafe(18)
    policy = ("default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; "
              "img-src blob:; connect-src 'self' " + relay.ws_origin + "; frame-ancestors 'none'; "
              "base-uri 'none'; form-action 'none'")
    return web.Response(text=relay.page_html.replace("NONCE", nonce), content_type="text/html",
                        headers={"Content-Security-Policy": policy})


async def api_handler(request):
    relay = request.app[RELAY]
    action = request.match_info["action"]
    if action not in ("info", "submit", "done", "cancel"):
        raise HandoffError("not_found", 404)
    req = relay.lookup(request.match_info["rid"], bearer(request))
    payload = await read_json(request)
    if action == "info":
        return web.json_response(relay.info(req), status=200 if req.status == "pending" else 410)
    if req.status != "pending":
        raise HandoffError("request_closed", 410)
    if action == "submit":
        result = await relay.submit(req, payload)
        return web.json_response(result, status=200 if result["status"] == "filled" else 409)
    if action == "done":
        if req.kind != "verify":
            raise HandoffError("wrong_kind")
        req.finish("done")
    else:
        req.finish("cancelled", by="owner")
    await close_phone(req)
    await relay.cleanup_stream(req)
    return web.json_response(req.result)


async def close_phone(req):
    ws = req.phone_ws
    if ws is not None and not ws.closed:
        try:
            await ws.send_str(json.dumps({"type": "ended", "status": req.status}))
            await ws.close(code=1000)
        except Exception:
            pass


MOUSE_EVENTS = {"mousePressed", "mouseReleased", "mouseMoved", "mouseWheel"}
KEY_EVENTS = {"keyDown", "keyUp", "rawKeyDown", "char"}
TOUCH_EVENTS = {"touchStart", "touchMove", "touchEnd", "touchCancel"}


def short_str(value, limit):
    return value if isinstance(value, str) and len(value) <= limit and "\x00" not in value else None


def sanitize_input(message):
    """Return a re-built, bounded input event for the stream, or None."""
    kind = message.get("type")
    if kind == "ack":
        seq = message.get("seq")
        return {"type": "ack", "seq": seq} if isinstance(seq, int) and seq >= 0 else None
    if kind == "input_mouse":
        if message.get("eventType") not in MOUSE_EVENTS:
            return None
        x, y = number(message.get("x"), 0, 100000), number(message.get("y"), 0, 100000)
        if x is None or y is None:
            return None
        out = {"type": kind, "eventType": message["eventType"], "x": x, "y": y}
        button = message.get("button")
        if button in ("none", "left", "middle", "right"):
            out["button"] = button
        for key, low, high in (("clickCount", 0, 3), ("buttons", 0, 7), ("modifiers", 0, 15)):
            if isinstance(message.get(key), int) and not isinstance(message.get(key), bool):
                out[key] = int(max(low, min(high, message[key])))
        for key in ("deltaX", "deltaY"):
            value = number(message.get(key), -5000, 5000)
            if value is not None:
                out[key] = value
        return out
    if kind == "input_keyboard":
        if message.get("eventType") not in KEY_EVENTS:
            return None
        out = {"type": kind, "eventType": message["eventType"]}
        for key, limit in (("key", 32), ("code", 32), ("text", 8)):
            value = short_str(message.get(key), limit)
            if value is not None:
                out[key] = value
        if isinstance(message.get("modifiers"), int) and not isinstance(message.get("modifiers"), bool):
            out["modifiers"] = max(0, min(15, message["modifiers"]))
        return out
    if kind == "input_insert_text":
        text = short_str(message.get("text"), 256)
        return {"type": kind, "text": text} if text else None
    if kind == "input_touch":
        if message.get("eventType") not in TOUCH_EVENTS:
            return None
        points = message.get("touchPoints")
        if not isinstance(points, list) or len(points) > 5:
            return None
        clean = []
        for point in points:
            if not isinstance(point, dict):
                return None
            x, y = number(point.get("x"), 0, 100000), number(point.get("y"), 0, 100000)
            if x is None or y is None:
                return None
            item = {"x": x, "y": y}
            if isinstance(point.get("id"), int) and 0 <= point["id"] < 16:
                item["id"] = point["id"]
            clean.append(item)
        return {"type": kind, "eventType": message["eventType"], "touchPoints": clean}
    return None


async def ws_handler(request):
    relay = request.app[RELAY]
    if request.headers.get("Origin") not in relay.allowed_origins:
        raise HandoffError("invalid_origin", 403)
    offered = [p.strip() for p in request.headers.get("Sec-WebSocket-Protocol", "").split(",")]
    token = next((p[4:] for p in offered if p.startswith("tok.")), "")
    req = relay.lookup(request.match_info["rid"], token)
    if req.kind != "verify" or req.status != "pending":
        raise HandoffError("request_closed", 410)
    phone = web.WebSocketResponse(protocols=("handoff.v1",), heartbeat=20, max_msg_size=16384)
    await phone.prepare(request)
    if req.phone_ws is not None and not req.phone_ws.closed:
        await req.phone_ws.close(code=4000, message=b"replaced")
    req.phone_ws = phone
    fps = max(1, min(30, relay.config["stream_max_fps"]))
    upstream_url = "ws://127.0.0.1:" + str(req.stream_port) + "/?pacing=ack&maxFps=" + str(fps)
    input_bucket = Bucket(120, 60)
    async with aiohttp.ClientSession() as http:
        try:
            upstream = await http.ws_connect(upstream_url, max_msg_size=64 * 1024 * 1024, autoping=True)
        except Exception:
            await phone.send_str(json.dumps({"type": "error", "error": "stream_unavailable"}))
            await phone.close()
            return phone

        async def downstream():
            async for msg in upstream:
                if req.status != "pending":
                    break
                if msg.type != WSMsgType.TEXT:
                    continue
                head = msg.data[:40]
                if '"type":"frame"' in head or '"type":"status"' in head:
                    await phone.send_str(msg.data)
                else:
                    try:
                        kind = json.loads(msg.data).get("type")
                    except ValueError:
                        continue
                    if kind in ("frame", "status"):
                        await phone.send_str(msg.data)

        async def upstream_input():
            async for msg in phone:
                if msg.type != WSMsgType.TEXT:
                    continue
                if req.status != "pending" or req.expired():
                    break
                try:
                    event = sanitize_input(json.loads(msg.data))
                except (ValueError, AttributeError):
                    event = None
                if event is None:
                    continue
                if event["type"] != "ack" and not input_bucket.take():
                    continue
                await upstream.send_str(json.dumps(event))

        async def watch():
            while req.status == "pending" and not req.expired():
                try:
                    await asyncio.wait_for(req.event.wait(), 2)
                except asyncio.TimeoutError:
                    pass

        tasks = [asyncio.create_task(c()) for c in (downstream, upstream_input, watch)]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await upstream.close()
            if req.status in TERMINAL:
                await close_phone(req)
            elif not phone.closed:
                await phone.close()
    return phone


def build_public_app(relay):
    app = web.Application(middlewares=[public_guard], client_max_size=64 * 1024)
    app[RELAY] = relay
    app.on_response_prepare.append(add_headers)
    app.router.add_get("/h/{rid}", page_handler)
    app.router.add_post("/api/h/{rid}/{action}", api_handler)
    app.router.add_get("/api/h/{rid}/ws", ws_handler)
    return app


@web.middleware
async def control_guard(request, handler):
    sock = request.transport.get_extra_info("socket") if request.transport else None
    if sock is not None and sock.family == socket.AF_UNIX:
        creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", creds)[1] != os.getuid():
            return error_response(403, "wrong_user")
    elif not request.app.get(ALLOW_TEST_TRANSPORT):
        return error_response(403, "unix_socket_required")
    try:
        return await handler(request)
    except HandoffError as error:
        return error_response(error.status, error.code)
    except web.HTTPException as error:
        return error_response(error.status, "not_found" if error.status == 404 else "bad_request")
    except Exception:
        return error_response(500, "internal_error")


ALLOW_TEST_TRANSPORT = web.AppKey("allow_test_transport", bool)


async def control_create(request):
    payload = await read_json(request)
    return web.json_response(await request.app[RELAY].create(payload))


async def control_wait(request):
    try:
        timeout = float(request.query.get("timeout", "25"))
    except ValueError:
        timeout = 25
    return web.json_response(await request.app[RELAY].wait(request.match_info["rid"], timeout))


async def control_cancel(request):
    relay = request.app[RELAY]
    rid = request.match_info["rid"]
    result = relay.cancel(rid)
    req = relay.requests.get(rid)
    if req is not None and req.status in TERMINAL:
        await relay.cleanup_stream(req)
    return web.json_response(result)


async def control_health(request):
    return web.json_response({"ok": True})


def build_control_app(relay, allow_test_transport=False):
    app = web.Application(middlewares=[control_guard], client_max_size=256 * 1024)
    app[RELAY] = relay
    app[ALLOW_TEST_TRANSPORT] = allow_test_transport
    app.router.add_post("/requests", control_create)
    app.router.add_get("/requests/{rid}/wait", control_wait)
    app.router.add_post("/requests/{rid}/cancel", control_cancel)
    app.router.add_get("/health", control_health)
    return app


def quiet_logging():
    for name in ("aiohttp", "aiohttp.access", "aiohttp.server", "aiohttp.web", "aiohttp.client",
                 "aiohttp.websocket", "asyncio"):
        logger = logging.getLogger(name)
        logger.setLevel(logging.CRITICAL + 10)
        logger.propagate = False


async def serve(args):
    config = load_config(args.config)
    if args.agent_browser_bin:
        config["agent_browser_bin"] = args.agent_browser_bin
    relay = Relay(config, AgentBrowser(config["agent_browser_bin"], args.allow_loopback_http),
                  allow_http_loopback=args.allow_loopback_http)
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda loop, context: None)
    runtime = Path(args.runtime_dir)
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    runtime.chmod(0o700)
    check_owner_only(runtime, directory=True)
    sock_path = runtime / "control.sock"
    if sock_path.exists() or sock_path.is_symlink():
        sock_path.unlink()
    public = web.AppRunner(build_public_app(relay), access_log=None, handle_signals=False)
    control = web.AppRunner(build_control_app(relay), access_log=None, handle_signals=False)
    await public.setup()
    await control.setup()
    await web.TCPSite(public, "127.0.0.1", args.port, reuse_address=True).start()
    old = os.umask(0o177)
    try:
        await web.UnixSite(control, str(sock_path)).start()
    finally:
        os.umask(old)
    sock_path.chmod(0o600)
    stop = asyncio.Event()
    sweeper = asyncio.create_task(relay.sweeper(stop_event=stop, idle_timeout=args.idle_timeout))
    print("agent-browser-handoff listening on 127.0.0.1:" + str(args.port), file=sys.stderr, flush=True)
    for sig in ("SIGINT", "SIGTERM"):
        import signal
        loop.add_signal_handler(getattr(signal, sig), stop.set)
    await stop.wait()
    sweeper.cancel()
    await public.cleanup()
    await control.cleanup()
    try:
        sock_path.unlink()
    except FileNotFoundError:
        pass


def main():
    parser = argparse.ArgumentParser(description="Tailnet human-handoff relay for Agent Browser")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--config", default=str(default_config_path()))
    parser.add_argument("--runtime-dir", default=str(default_runtime_dir()))
    parser.add_argument("--agent-browser-bin", default="")
    parser.add_argument("--idle-timeout", type=int, default=0,
                        help="Shut down cleanly after N seconds with no active requests (0 = stay running)")
    parser.add_argument("--allow-loopback-http", action="store_true",
                        help="Test only: accept http://127.0.0.1/localhost page origins")
    parser.add_argument("--init-config", action="store_true",
                        help="Write a default config from `tailscale status --json` and exit")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    quiet_logging()
    if args.init_config:
        written = init_config(args.config, args.agent_browser_bin or None, args.force)
        print(("wrote " if written else "kept existing ") + args.config)
        return
    asyncio.run(serve(args))


if __name__ == "__main__":
    main()
