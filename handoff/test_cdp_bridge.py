import importlib.util
import unittest
from pathlib import Path

import cdp_bridge

_HCLI_SPEC = importlib.util.spec_from_file_location(
    "handoff_cli_mod", str(Path(__file__).resolve().parent / "handoff-cli.py")
)
handoff_cli = importlib.util.module_from_spec(_HCLI_SPEC)
_HCLI_SPEC.loader.exec_module(handoff_cli)


class CdpBridgeTests(unittest.TestCase):
    def test_vault_origin_matches(self):
        self.assertTrue(cdp_bridge.vault_origin_matches(
            "https://portal.example.org/s/login/", "https://portal.example.org", False
        ))
        self.assertTrue(cdp_bridge.vault_origin_matches(
            "https://www.acme.example/signin", "https://auth.acme.example", False
        ))
        self.assertTrue(cdp_bridge.vault_origin_matches(
            "https://accounts.example.co.uk/signin", "https://portal.example.co.uk", False
        ))
        self.assertFalse(cdp_bridge.vault_origin_matches(
            "https://www.acme.example/signin", "https://evil-acme.example", False
        ))
        self.assertFalse(cdp_bridge.vault_origin_matches(
            "https://accounts.example.co.uk/signin", "https://other.co.uk", False
        ))
        self.assertFalse(cdp_bridge.vault_origin_matches(
            "http://example.com/login", "https://example.com", False
        ))
        self.assertFalse(cdp_bridge.vault_origin_matches(
            "https://127.0.0.1:8443/login", "https://127.0.0.1:9443", False
        ))
        self.assertTrue(cdp_bridge.vault_origin_matches(
            "http://127.0.0.1:9999/login", "http://127.0.0.1:9999", True
        ))
        self.assertFalse(cdp_bridge.vault_origin_matches(
            "http://127.0.0.1:9999/login", "http://127.0.0.2:9999", True
        ))

    def test_validate_local_cdp_url(self):
        self.assertEqual(
            cdp_bridge.validate_local_cdp_url("ws://127.0.0.1:9222/devtools/browser/abc"),
            "ws://127.0.0.1:9222/devtools/browser/abc",
        )
        for bad in (
            "ws://10.0.0.5:9222/devtools/browser/abc",
            "wss://127.0.0.1:9222/devtools/browser/abc",
            "http://127.0.0.1:9222/",
            "",
        ):
            with self.assertRaises(cdp_bridge.CdpError):
                cdp_bridge.validate_local_cdp_url(bad)

    def test_parse_viewport(self):
        self.assertEqual(handoff_cli.parse_viewport("1280x800"), ("1280", "800"))
        self.assertEqual(handoff_cli.parse_viewport("430X840"), ("430", "840"))
        for bad in ("bad", "100x100", "9999x800", "1280"):
            with self.assertRaises(Exception):
                handoff_cli.parse_viewport(bad)

    def test_transient_error_detection_and_brief(self):
        for msg in ("Failed to read: Resource temporarily unavailable (os error 11)",
                    "CDP command timed out: Runtime.evaluate", "Cannot switch to tab t17: tab is not responding"):
            self.assertTrue(handoff_cli.is_transient_error(msg), msg)
        self.assertFalse(handoff_cli.is_transient_error("Element not found: @e1"))
        slim = handoff_cli.brief_filter({"status": "clicked", "url": "u", "headings": ["x"], "buttons": ["y"],
                                         "hasPasswordInput": False, "hasOtpInput": True, "error": None})
        self.assertEqual(slim, {"status": "clicked", "url": "u", "hasOtpInput": True})

    def test_headed_detection_and_natural_viewport(self):
        import json, os, tempfile
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "c.json"
            cfg.write_text(json.dumps({"headed": True}))
            old = os.environ.pop("AGENT_BROWSER_HEADED", None)
            try:
                self.assertTrue(handoff_cli.configured_headed(["--config", str(cfg)]))
                cfg.write_text(json.dumps({"headed": False}))
                self.assertFalse(handoff_cli.configured_headed(["--config", str(cfg)]))
                self.assertTrue(handoff_cli.configured_headed(["--config", str(cfg), "--headed"]))
                os.environ["AGENT_BROWSER_HEADED"] = "1"
                self.assertTrue(handoff_cli.configured_headed(["--config", str(cfg)]))
                # headed browsers never emulate a viewport, even when one is requested
                calls = []
                b = handoff_cli.Browser("s", ["--config", str(cfg)])
                b.run = lambda *a, **k: calls.append(a) or {}
                b.reset_viewport = lambda: None
                self.assertEqual(b.ensure_viewport(True, ("1280", "800")), "natural")
                self.assertFalse([c for c in calls if c[:2] == ("set", "viewport")])
            finally:
                os.environ.pop("AGENT_BROWSER_HEADED", None)
                if old is not None:
                    os.environ["AGENT_BROWSER_HEADED"] = old

    def test_vault_save_payload(self):
        two_fields = [
            {"target": "@e1", "label": "Email", "kind": "email"},
            {"target": "@e2", "label": "Password", "kind": "password"},
        ]
        pw_only = [{"target": "@e2", "label": "Password", "kind": "password"}]
        otp_only = [{"target": "@e3", "label": "Code", "kind": "otp"}]
        self.assertEqual(handoff_cli.vault_save_payload(two_fields, "acct"), ("acct", ""))
        self.assertEqual(
            handoff_cli.vault_save_payload(pw_only, "acct", "user@example.com"),
            ("acct", "user@example.com"),
        )
        # Password-only without --username gracefully drops name instead of failing
        self.assertEqual(handoff_cli.vault_save_payload(pw_only, "acct"), ("", ""))
        self.assertEqual(handoff_cli.vault_save_payload(otp_only, "acct", "user@example.com"), ("", ""))
        self.assertEqual(handoff_cli.vault_save_payload(two_fields, ""), ("", ""))


if __name__ == "__main__":
    unittest.main()
