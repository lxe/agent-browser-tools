import importlib.util
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

spec = importlib.util.spec_from_file_location("cli", Path(__file__).with_name("handoff-cli.py"))
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

SITE = "https://example.com"


class CameraTests(unittest.IsolatedAsyncioTestCase):
    def test_exact_origin(self):
        for origin in [SITE, "https://example.com:9443", "http://127.0.0.1:8010"]:
            cli.validate_camera_origin(origin + "/", origin)
        for requested in ["", "https://other.example.com", SITE + "/auth", SITE + ":9443", SITE + "?test"]:
            with self.assertRaises(ValueError):
                cli.validate_camera_origin(requested, SITE)
        with self.assertRaises(ValueError):
            cli.validate_camera_origin("http://example.com", "http://example.com")

    def test_diagnose(self):
        data = dict(secure=True, permission="prompt", policy=True, videoInputs=1)
        self.assertEqual(cli.camera_diagnosis(data), "permission_required")
        for key, value, diagnosis in [
            ("secure", False, "insecure_context"), ("videoInputs", 0, "no_video_input"),
            ("videoInputs", None, "devices_unavailable"), ("policy", False, "blocked_by_page_policy"),
            ("permission", "denied", "permission_denied"), ("permission", "granted", "camera_available")
        ]:
            self.assertEqual(cli.camera_diagnosis({**data, key: value}), diagnosis)

    def test_phone(self):
        self.assertEqual(cli.phone_camera_url(SITE + "/login", SITE), SITE + "/login")
        for url in [SITE + "/login?token=1", SITE + "/login#secret", SITE + "/private",
                    SITE + ".evil.org/login", "https://user@example.com/login", "https://other.org/"]:
            with self.assertRaises(ValueError):
                cli.phone_camera_url(url, SITE)

    @unittest.skipUnless(shutil.which("qrencode") and shutil.which("zbarimg"), "QR tools unavailable")
    def test_local_qr(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "phone.png"
            cli.write_camera_qr(SITE + "/login", path)
            decoded = subprocess.check_output(["zbarimg", "--quiet", "--raw", str(path)], text=True)
            self.assertEqual(decoded.strip(), SITE + "/login")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    async def probe(self, grant=None, test=None, permission="prompt"):
        self.calls = []
        async def call(method, params=None, **kwargs):
            nonlocal permission
            self.calls.append((method, params))
            if method == "Page.getFrameTree":
                return {"frameTree": {"frame": {"id": "main", "securityOrigin": SITE}}}
            if method == "Page.createIsolatedWorld":
                return {"executionContextId": 12}
            if method == "Runtime.evaluate":
                value = dict(origin=SITE, secure=True, permission=permission, policy=True, videoInputs=1)
                return {"result": {"value": value}}
            if method == "Target.getTargetInfo":
                return {"targetInfo": {"browserContextId": "context"}}
            if method == "Browser.setPermission":
                permission = params["setting"]
                return {}
            self.fail(method)
        return await cli.camera_status(SimpleNamespace(call=call),
            SimpleNamespace(test=test, device="", grant=grant, phone=None))

    async def test_no_implicit_grant_or_capture(self):
        await self.probe()
        self.assertEqual([c[0] for c in self.calls], [
            "Page.getFrameTree", "Page.createIsolatedWorld", "Runtime.evaluate"])
        result = await self.probe(test=SITE)
        self.assertFalse(result["test"]["ok"])
        self.assertEqual(len(self.calls), 3)

    async def test_scoped_grant(self):
        result = await self.probe(grant=SITE)
        self.assertTrue(result["temporaryGrant"])
        self.assertEqual([p for m, p in self.calls if m == "Browser.setPermission"], [
            {"origin": SITE, "permission": {"name": "camera"},
             "setting": "granted", "browserContextId": "context"}])

    async def test_reject_wrong_tab_and_denied(self):
        for grant, state in [(SITE, "denied"), (SITE + ".evil.org", "prompt")]:
            with self.assertRaises(ValueError):
                await self.probe(grant=grant, permission=state)
            self.assertNotIn("Browser.setPermission", [m for m, p in self.calls])

    async def test_release_when_origin_changes(self):
        cdp = SimpleNamespace(call=AsyncMock(return_value={
            "frameTree": {"frame": {"securityOrigin": "https://other.org"}}}))
        with patch.object(cli, "emit"), patch.object(cli.asyncio, "sleep", new_callable=AsyncMock):
            self.assertEqual(await cli.hold_camera_grant(cdp, {"origin": SITE}, 1), "origin_changed")

    def test_ensure_default_camera_pref(self):
        with tempfile.TemporaryDirectory() as folder:
            default_dir = Path(folder) / "Default"
            default_dir.mkdir()
            prefs = default_dir / "Preferences"
            prefs.write_text('{"media":{"video_input":{"user_preference_ranking":["Lumina Camera - Raw"]}}}')
            changed = cli.ensure_default_camera_pref(default_dir, "Virtual Webcam")
            self.assertTrue(changed)
            data = cli.json.loads(prefs.read_text())
            self.assertEqual(
                data["media"]["video_input"]["user_preference_ranking"],
                ["Virtual Webcam", "Lumina Camera - Raw"],
            )
            self.assertFalse(cli.ensure_default_camera_pref(default_dir, "Virtual Webcam"))
