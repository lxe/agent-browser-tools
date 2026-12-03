#!/usr/bin/env python3
"""Request-boundary tests for the tailnet handoff relay (no browser needed)."""
import asyncio
import contextlib
import io
import json
import logging
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import server  # noqa: E402

LOGIN = "owner@example.com"
HOST = "handoff.test:8444"
ORIGIN = "https://handoff.test:8444"
SECRET = "S3cr3t-sentinel-\u00e9\U0001F511-value"


class FakeDriver:
    def __init__(self, url="https://login.example.com/signin?next=1"):
        self.url = url
        self.urls = []
        self.fill_calls = []
        self.preflights = 0
        self.disable_stream_calls = []

    async def preflight(self, ctx):
        self.preflights += 1
        return {"connected": True, "enabled": True, "port": 1}

    async def current_url(self, ctx):
        return self.urls.pop(0) if self.urls else self.url

    async def fill(self, ctx, origin, items):
        self.fill_calls.append((origin, [(f["label"], v) for f, v in items]))
        return [f["label"] for f, _ in items]

    async def disable_stream(self, ctx):
        self.disable_stream_calls.append(ctx["session"])


def config(**extra):
    base = {
        "allowed_logins": [LOGIN], "public_host": "handoff.test", "public_port": 8444,
        "public_scheme": "https", "extra_hosts": [], "agent_browser_bin": "agent-browser",
        "credential_manager_dir": str(HERE.parent / "credential-manager"),
        "vault_root": tempfile.mkdtemp(prefix="handoff-vault-"), "stream_max_fps": 8,
    }
    base.update(extra)
    return base


def headers(token=None, **extra):
    result = {"Host": HOST, "Tailscale-User-Login": LOGIN, "Origin": ORIGIN}
    if token is not None:
        result["Authorization"] = "Bearer " + token
    result.update(extra)
    return result


class RelayCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.driver = FakeDriver()
        self.relay = server.Relay(config(), self.driver)
        self.client = TestClient(TestServer(server.build_public_app(self.relay)))
        await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close()

    async def credential(self, **extra):
        payload = {"kind": "credential", "session": "s1", "origin": "https://login.example.com",
                   "fields": [{"target": "@e3", "label": "Email"}, {"target": "@e5", "label": "Password"}]}
        payload.update(extra)
        created = await self.relay.create(payload)
        rid, token = created["url"].split("/h/")[1].split("#")
        return rid, token, created

    async def post(self, rid, action, token, body=None, **hdr):
        return await self.client.post("/api/h/" + rid + "/" + action, json=body or {}, headers=headers(token, **hdr))


class AuthTests(RelayCase):
    async def test_link_shape(self):
        rid, token, created = await self.credential()
        self.assertTrue(created["url"].startswith("https://handoff.test:8444/h/"))
        self.assertEqual(len(rid), 16)
        self.assertGreaterEqual(len(token), 43)

    async def test_missing_or_wrong_tailscale_login(self):
        rid, token, _ = await self.credential()
        for login in (None, "intruder@example.com", "", LOGIN + " "):
            hdr = headers(token)
            if login is None:
                del hdr["Tailscale-User-Login"]
            else:
                hdr["Tailscale-User-Login"] = login
            response = await self.client.post("/api/h/" + rid + "/info", json={}, headers=hdr)
            self.assertEqual(response.status, 403)
            self.assertEqual((await response.json())["error"], "not_authorized")
            page = await self.client.get("/h/" + rid, headers=hdr)
            self.assertEqual(page.status, 403)

    async def test_wrong_host_and_origin(self):
        rid, token, _ = await self.credential()
        response = await self.post(rid, "info", token, Host="127.0.0.1:4850")
        self.assertEqual(response.status, 403)
        response = await self.post(rid, "info", token, Origin="https://evil.example")
        self.assertEqual(response.status, 403)
        hdr = headers(token)
        del hdr["Origin"]
        response = await self.client.post("/api/h/" + rid + "/info", json={}, headers=hdr)
        self.assertEqual(response.status, 403)
        response = await self.post(rid, "info", token, **{"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(response.status, 403)

    async def test_wrong_token_locks_after_five(self):
        rid, token, _ = await self.credential()
        for _ in range(5):
            response = await self.post(rid, "info", "x" + token[1:])
            self.assertEqual(response.status, 403)
            self.assertEqual((await response.json())["error"], "invalid_link")
        response = await self.post(rid, "info", token)
        self.assertEqual(response.status, 410)
        self.assertEqual((await response.json())["status"], "locked")

    async def test_unknown_request_is_indistinguishable(self):
        _, token, _ = await self.credential()
        response = await self.post("A" * 16, "info", token)
        self.assertEqual(response.status, 403)
        self.assertEqual((await response.json())["error"], "invalid_link")

    async def test_expired_token(self):
        rid, token, _ = await self.credential()
        self.relay.requests[rid].expires = time.time() - 1
        response = await self.post(rid, "info", token)
        self.assertEqual(response.status, 410)
        self.assertEqual((await response.json())["status"], "expired")
        response = await self.post(rid, "submit", token, {"values": {"f0": "a", "f1": "b"}})
        self.assertEqual(response.status, 410)
        self.assertEqual(self.driver.fill_calls, [])
        result = await self.relay.wait(rid, 1)
        self.assertEqual(result["status"], "expired")

    async def test_token_is_single_use(self):
        rid, token, _ = await self.credential()
        response = await self.post(rid, "submit", token, {"values": {"f0": "me@example.com", "f1": SECRET}})
        self.assertEqual(response.status, 200)
        self.assertEqual(await response.json(), {"status": "filled", "fields": ["Email", "Password"]})
        again = await self.post(rid, "submit", token, {"values": {"f0": "x", "f1": "y"}})
        self.assertEqual(again.status, 410)
        self.assertEqual(len(self.driver.fill_calls), 1)
        info = await self.post(rid, "info", token)
        self.assertEqual(info.status, 410)

    async def test_auth_failure_rate_limit(self):
        relay = server.Relay(config(), self.driver, auth_burst=3, auth_refill=0.001)
        async with TestClient(TestServer(server.build_public_app(relay))) as client:
            created = await relay.create({"kind": "verify", "session": "s9", "stream_port": 1,
                                          "region": {"x": 0, "y": 0, "width": 10, "height": 10}})
            rid, token = created["url"].split("/h/")[1].split("#")
            for _ in range(3):
                await client.post("/api/h/" + rid + "/info", json={}, headers=headers("bad"))
            response = await client.post("/api/h/" + rid + "/info", json={}, headers=headers(token))
            self.assertEqual(response.status, 429)

    async def test_page_has_strict_csp_and_no_token(self):
        rid, token, _ = await self.credential()
        page = await self.client.get("/h/" + rid, headers=headers())
        self.assertEqual(page.status, 200)
        policy = page.headers["Content-Security-Policy"]
        self.assertIn("default-src 'none'", policy)
        self.assertIn("frame-ancestors 'none'", policy)
        self.assertIn("connect-src 'self' wss://handoff.test:8444", policy)
        body = await page.text()
        self.assertNotIn(token, body)
        self.assertNotIn("http://", body.replace("http://www.w3.org", ""))
        self.assertNotRegex(body, r"<(script|link|img)[^>]+(src|href)=")
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        self.assertEqual(page.headers["Referrer-Policy"], "no-referrer")

    async def test_oversized_and_non_json(self):
        rid, token, _ = await self.credential()
        response = await self.client.post("/api/h/" + rid + "/submit", data="x" * 200000,
                                          headers={**headers(token), "Content-Type": "application/json"})
        self.assertEqual(response.status, 413)
        response = await self.client.post("/api/h/" + rid + "/submit", data="a=b",
                                          headers={**headers(token), "Content-Type": "application/x-www-form-urlencoded"})
        self.assertEqual(response.status, 415)

    async def test_path_traversal_and_unknown_routes(self):
        for path in ("/h/../../etc/passwd", "/h/%2e%2e%2fserver.py", "/page.html", "/server.py",
                     "/h/" + "A" * 16 + "/../../page.html", "/api/h/" + "A" * 16 + "/../../requests"):
            response = await self.client.get(path, headers=headers())
            self.assertIn(response.status, (403, 404), path)
            self.assertNotIn("import ", await response.text())


class ControlBoundaryTests(RelayCase):
    async def test_control_routes_not_on_public_app(self):
        rid, token, _ = await self.credential()
        for method, path in (("POST", "/requests"), ("GET", "/requests/" + rid + "/wait"),
                             ("POST", "/requests/" + rid + "/cancel"), ("GET", "/health")):
            response = await self.client.request(method, path, json={}, headers=headers(token))
            self.assertEqual(response.status, 404, path)
        self.assertEqual(self.relay.requests[rid].status, "pending")

    async def test_control_app_refuses_tcp_transport(self):
        async with TestClient(TestServer(server.build_control_app(self.relay))) as client:
            response = await client.get("/health")
            self.assertEqual(response.status, 403)
            self.assertEqual((await response.json())["error"], "unix_socket_required")

    async def test_control_app_over_unix_socket(self):
        runtime = Path(tempfile.mkdtemp(prefix="handoff-ctl-"))
        runtime.chmod(0o700)
        runner = web.AppRunner(server.build_control_app(self.relay), access_log=None)
        await runner.setup()
        sock = str(runtime / "control.sock")
        await web.UnixSite(runner, sock).start()
        try:
            async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=sock)) as http:
                payload = {"kind": "credential", "session": "unix1", "origin": "https://login.example.com",
                           "fields": [{"target": "@e1", "label": "Code", "kind": "otp"}]}
                async with http.post("http://localhost/requests", json=payload) as response:
                    self.assertEqual(response.status, 200)
                    created = await response.json()
                async with http.post("http://localhost/requests/" + created["id"] + "/cancel") as response:
                    self.assertEqual((await response.json())["status"], "cancelled")
                async with http.get("http://localhost/requests/" + created["id"] + "/wait?timeout=1") as response:
                    self.assertEqual((await response.json()), {"status": "cancelled", "by": "agent"})
        finally:
            await runner.cleanup()

    async def test_session_busy(self):
        await self.credential()
        with self.assertRaises(server.HandoffError) as ctx:
            await self.credential()
        self.assertEqual(ctx.exception.code, "session_busy")

    async def test_create_validation(self):
        bad = [
            {"kind": "other"},
            {"kind": "credential", "session": "bad session", "fields": []},
            {"kind": "credential", "session": "s", "fields": [{"target": "@e1", "label": "A\nB"}]},
            {"kind": "credential", "session": "s", "fields": [{"target": "@e1", "label": "A"}], "ab_args": ["eval", "x"]},
            {"kind": "credential", "session": "s", "fields": [{"target": "@e1", "label": "A"}],
             "ab_env": {"AGENT_BROWSER_PROXY_PASSWORD": "x"}},
            {"kind": "credential", "session": "s", "fields": [{"target": "@e1", "label": "A"}], "name": "vault1"},
            {"kind": "verify", "session": "s", "region": {"x": 0, "y": 0, "width": 0, "height": 1}, "stream_port": 1},
        ]
        for payload in bad:
            with self.assertRaises(server.HandoffError, msg=json.dumps(payload)):
                await self.relay.create(payload)

    async def test_http_origin_refused_without_test_flag(self):
        self.driver.url = "http://127.0.0.1:9999/login"
        with self.assertRaises(server.HandoffError) as ctx:
            await self.credential(origin="http://127.0.0.1:9999")
        self.assertEqual(ctx.exception.code, "origin_not_https")


class FillTests(RelayCase):
    async def test_origin_pinning_abort(self):
        rid, token, _ = await self.credential()
        self.driver.urls = ["https://evil.example.net/login"]
        response = await self.post(rid, "submit", token, {"values": {"f0": "me@example.com", "f1": SECRET}})
        self.assertEqual(response.status, 409)
        self.assertEqual((await response.json())["status"], "origin_changed")
        self.assertEqual(self.driver.fill_calls, [])
        self.assertEqual((await self.relay.wait(rid, 1))["status"], "origin_changed")

    async def test_origin_change_at_create(self):
        with self.assertRaises(server.HandoffError) as ctx:
            await self.credential(origin="https://other.example.com")
        self.assertEqual(ctx.exception.code, "origin_changed")

    async def test_value_validation(self):
        for value in ("line1\nline2", "a\rb", "nul\x00", "x" * 4097, "", "tab\tchar", "sep\u2028"):
            rid, token, _ = await self.credential(session="v" + str(abs(hash(value)) % 10**8))
            response = await self.post(rid, "submit", token, {"values": {"f0": "ok", "f1": value}})
            self.assertEqual(response.status, 400, repr(value[:20]))
            self.assertEqual(self.relay.requests[rid].status, "pending")
        rid, token, _ = await self.credential(session="vlong")
        long_value = " \u00e9\U0001F600\"'\\ " + "z" * 4080
        response = await self.post(rid, "submit", token, {"values": {"f0": "ok", "f1": long_value}})
        self.assertEqual(response.status, 200)
        self.assertEqual(self.driver.fill_calls[-1][1][1][1], long_value)

    async def test_no_secret_in_logs_or_outputs(self):
        records = io.StringIO()
        handler = logging.StreamHandler(records)
        root = logging.getLogger()
        root.addHandler(handler)
        old_level = root.level
        root.setLevel(logging.DEBUG)
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rid, token, created = await self.credential()
                response = await self.post(rid, "submit", token, {"values": {"f0": "me@example.com", "f1": SECRET}})
                body = await response.text()
                waited = json.dumps(await self.relay.wait(rid, 1))
                info = await (await self.post(rid, "info", token)).text()
        finally:
            root.removeHandler(handler)
            root.setLevel(old_level)
        for text in (records.getvalue(), out.getvalue(), err.getvalue(), body, waited, info, json.dumps(created)):
            self.assertNotIn(SECRET, text)
            self.assertNotIn("me@example.com", text)
        self.assertEqual(self.driver.fill_calls[0][1][1][1], SECRET)

    async def test_failure_does_not_leak(self):
        class Boom(FakeDriver):
            async def fill(self, ctx, origin, items):
                raise RuntimeError("boom " + items[1][1])
        relay = server.Relay(config(), Boom())
        async with TestClient(TestServer(server.build_public_app(relay))) as client:
            created = await relay.create({"kind": "credential", "session": "b1", "origin": "https://login.example.com",
                                          "fields": [{"target": "@e3", "label": "User"}, {"target": "@e5", "label": "Password"}]})
            rid, token = created["url"].split("/h/")[1].split("#")
            response = await client.post("/api/h/" + rid + "/submit", json={"values": {"f0": "u", "f1": SECRET}},
                                         headers=headers(token))
            text = await response.text()
            self.assertNotIn(SECRET, text)
            self.assertEqual((await relay.wait(rid, 1))["status"], "failed")

    async def test_vault_save_uses_credential_manager(self):
        vault_root = Path(self.relay.config["vault_root"])
        rid, token, _ = await self.credential(name="example-login", session="vault")
        info = await (await self.post(rid, "info", token)).json()
        self.assertTrue(info["vault"])
        response = await self.post(rid, "submit", token,
                                   {"values": {"f0": "me@example.com", "f1": SECRET}, "save": True})
        result = await response.json()
        self.assertEqual(result["vault"], "saved")
        entry = vault_root / "auth" / "example-login.json"
        self.assertTrue(entry.exists())
        self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600)
        self.assertNotIn(SECRET.encode(), entry.read_bytes())
        sys.path.insert(0, str(HERE.parent / "credential-manager"))
        import manager
        listing = manager.entries(self.relay.vault_module.Vault(vault_root))
        self.assertEqual(listing, [{"name": "example-login", "url": "https://login.example.com/signin",
                                    "username": "me@example.com"}])
        profile = manager.read_profile(self.relay.vault_module.Vault(vault_root), entry)
        self.assertEqual(profile["password"], SECRET)

    async def test_vault_save_two_step_password_only(self):
        vault_root = Path(self.relay.config["vault_root"])
        pw_only = [{"target": "@e5", "label": "Password", "kind": "password"}]
        with self.assertRaises(server.HandoffError) as ctx:
            await self.credential(fields=pw_only, name="twostep-login", session="twostep-err")
        self.assertEqual(ctx.exception.code, "vault_needs_username_and_password_fields")

        rid, token, _ = await self.credential(
            fields=pw_only, name="twostep-login", vault_username="step2@example.com", session="twostep-ok"
        )
        info = await (await self.post(rid, "info", token)).json()
        self.assertTrue(info["vault"])
        response = await self.post(rid, "submit", token, {"values": {"f0": SECRET}, "save": True})
        result = await response.json()
        self.assertEqual(result["vault"], "saved")
        entry = vault_root / "auth" / "twostep-login.json"
        self.assertTrue(entry.exists())
        sys.path.insert(0, str(HERE.parent / "credential-manager"))
        import manager
        listing = manager.entries(self.relay.vault_module.Vault(vault_root))
        self.assertEqual(listing, [{"name": "twostep-login", "url": "https://login.example.com/signin",
                                    "username": "step2@example.com"}])
        profile = manager.read_profile(self.relay.vault_module.Vault(vault_root), entry)
        self.assertEqual(profile["password"], SECRET)

    async def test_verify_disable_stream_cleanup_and_uncollected_grace(self):
        # 1. Phone posts done -> disable_stream called, uncollected holds until wait()
        created = await self.relay.create({
            "kind": "verify", "session": "v-done", "stream_port": 9, "disable_stream": True,
            "region": {"x": 1, "y": 2, "width": 30, "height": 40},
        })
        rid, token = created["url"].split("/h/")[1].split("#")
        response = await self.post(rid, "done", token)
        self.assertEqual((await response.json())["status"], "done")
        self.assertEqual(self.driver.disable_stream_calls, ["v-done"])
        self.assertTrue(self.relay.has_uncollected())
        waited = await self.relay.wait(rid, 1)
        self.assertEqual(waited["status"], "done")
        self.assertFalse(self.relay.has_uncollected())

        # 2. Agent cancels via Unix control socket -> disable_stream called
        runtime = Path(tempfile.mkdtemp(prefix="handoff-vctl-"))
        runtime.chmod(0o700)
        runner = web.AppRunner(server.build_control_app(self.relay), access_log=None)
        await runner.setup()
        sock = str(runtime / "control.sock")
        await web.UnixSite(runner, sock).start()
        try:
            c2 = await self.relay.create({
                "kind": "verify", "session": "v-cancel", "stream_port": 9, "disable_stream": True,
                "region": {"x": 1, "y": 2, "width": 30, "height": 40},
            })
            async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=sock)) as http:
                async with http.post("http://localhost/requests/" + c2["id"] + "/cancel") as r2:
                    self.assertEqual((await r2.json())["status"], "cancelled")
            self.assertEqual(self.driver.disable_stream_calls, ["v-done", "v-cancel"])
        finally:
            await runner.cleanup()

        # 3. Expired verify request -> sweeper calls disable_stream
        c3 = await self.relay.create({
            "kind": "verify", "session": "v-exp", "stream_port": 9, "disable_stream": True,
            "region": {"x": 1, "y": 2, "width": 30, "height": 40},
        })
        req3 = self.relay.requests[c3["id"]]
        req3.expires = time.time() - 1
        req3.collected = True
        self.relay.last_activity -= 5
        stop = asyncio.Event()
        await asyncio.wait_for(self.relay.sweeper(stop_event=stop, idle_timeout=2), timeout=3)
        self.assertEqual(self.driver.disable_stream_calls, ["v-done", "v-cancel", "v-exp"])


class WebSocketTests(RelayCase):
    async def test_ws_auth(self):
        created = await self.relay.create({"kind": "verify", "session": "w1", "stream_port": 9,
                                           "region": {"x": 1, "y": 2, "width": 30, "height": 40}})
        rid, token = created["url"].split("/h/")[1].split("#")
        for protocols, hdr in ((("handoff.v1", "tok.bad"), headers()),
                               (("handoff.v1",), headers()),
                               (("handoff.v1", "tok." + token), {**headers(), "Origin": "https://evil.example"}),
                               (("handoff.v1", "tok." + token), {**headers(), "Tailscale-User-Login": "x@y"})):
            with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx:
                await self.client.ws_connect("/api/h/" + rid + "/ws", protocols=protocols, headers=hdr)
            self.assertEqual(ctx.exception.status, 403)

    async def test_ws_closed_after_done(self):
        created = await self.relay.create({"kind": "verify", "session": "w2", "stream_port": 9,
                                           "region": {"x": 1, "y": 2, "width": 30, "height": 40}})
        rid, token = created["url"].split("/h/")[1].split("#")
        response = await self.post(rid, "done", token)
        self.assertEqual((await response.json())["status"], "done")
        with self.assertRaises(aiohttp.WSServerHandshakeError) as ctx:
            await self.client.ws_connect("/api/h/" + rid + "/ws", protocols=("handoff.v1", "tok." + token),
                                         headers=headers())
        self.assertEqual(ctx.exception.status, 410)

    def test_sanitize_input(self):
        s = server.sanitize_input
        self.assertIsNone(s({"type": "input_read_clipboard"}))
        self.assertIsNone(s({"type": "config", "maxFps": 120}))
        self.assertIsNone(s({"type": "input_mouse", "eventType": "evil", "x": 1, "y": 1}))
        self.assertIsNone(s({"type": "input_mouse", "eventType": "mouseMoved", "x": float("nan"), "y": 1}))
        self.assertEqual(s({"type": "input_mouse", "eventType": "mousePressed", "x": 10, "y": 1e9, "button": "left",
                            "clickCount": 99, "extra": "drop"}),
                         {"type": "input_mouse", "eventType": "mousePressed", "x": 10.0, "y": 100000.0,
                          "button": "left", "clickCount": 3})
        self.assertEqual(s({"type": "input_keyboard", "eventType": "keyDown", "key": "Enter", "commands": ["paste"]}),
                         {"type": "input_keyboard", "eventType": "keyDown", "key": "Enter"})
        self.assertIsNone(s({"type": "input_insert_text", "text": "x" * 300}))
        self.assertEqual(s({"type": "ack", "seq": 5}), {"type": "ack", "seq": 5})


class ConfigTests(unittest.TestCase):
    def test_config_must_be_owner_only(self):
        root = Path(tempfile.mkdtemp(prefix="handoff-cfg-"))
        root.chmod(0o700)
        path = root / "config.json"
        path.write_text(json.dumps({"allowed_logins": [LOGIN], "public_host": "host.ts.net"}))
        path.chmod(0o644)
        with self.assertRaises(server.HandoffError):
            server.load_config(path)
        path.chmod(0o600)
        loaded = server.load_config(path)
        self.assertEqual(loaded["public_port"], 8452)
        self.assertEqual(loaded["allowed_logins"], [LOGIN])

    def test_idle_timeout_stops_when_no_active_requests(self):
        async def run():
            with tempfile.TemporaryDirectory(prefix="handoff-idle-") as tmp:
                cfg = {
                    "allowed_logins": [LOGIN], "public_host": "handoff.test", "public_port": 8452,
                    "public_scheme": "https", "extra_hosts": [], "agent_browser_bin": "agent-browser",
                    "credential_manager_dir": str(HERE.parent / "credential-manager"),
                    "vault_root": tmp, "stream_max_fps": 8,
                }
                relay = server.Relay(cfg, FakeDriver())
                relay.last_activity -= 5
                stop = asyncio.Event()
                await asyncio.wait_for(relay.sweeper(stop_event=stop, idle_timeout=2), timeout=3)
                self.assertTrue(stop.is_set())
        asyncio.run(run())

    def test_origin_of(self):
        self.assertEqual(server.origin_of("https://Example.com:443/a?b#c"), "https://example.com")
        self.assertEqual(server.origin_of("https://example.com:8443/"), "https://example.com:8443")
        self.assertIsNone(server.origin_of("http://example.com/"))
        self.assertIsNone(server.origin_of("https://user:pw@example.com/"))
        self.assertIsNone(server.origin_of("http://127.0.0.1:80/"))
        self.assertEqual(server.origin_of("http://127.0.0.1:8080/", True), "http://127.0.0.1:8080")
        self.assertIsNone(server.origin_of("http://10.0.0.1/", True))

    def test_public_listener_is_loopback_only(self):
        source = (HERE / "server.py").read_text()
        self.assertIn('web.TCPSite(public, "127.0.0.1"', source)
        self.assertNotIn("0.0.0.0", source)
        self.assertNotIn("funnel", source.lower())


if __name__ == "__main__":
    unittest.main()
