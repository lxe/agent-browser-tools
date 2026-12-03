import importlib.util
import json
import shutil
import subprocess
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

    def test_mail_extract_js_gmail_regressions(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        js = f"""
const fn = {cdp_bridge.MAIL_EXTRACT_JS};
const now = new Date();
const pad = n => String(n).padStart(2, '0');
const month = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][now.getMonth()];
const wd = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][now.getDay()];
const hr12 = (now.getHours() % 12) || 12;
const ampm = now.getHours() >= 12 ? 'PM' : 'AM';
const freshAtTitle = `${{wd}}, ${{month}} ${{now.getDate()}}, ${{now.getFullYear()}} at ${{hr12}}:${{pad(now.getMinutes())}} ${{ampm}}`;

global.window = {{}};
const out = {{}};

// 1. %20 vs + hash normalization must NOT rewrite location.hash; instead clicks Refresh.
let refreshed = 0;
global.location = {{ hostname: 'mail.google.com', hash: '#search/acme+newer_than%3A1d' }};
global.document = {{
  querySelectorAll: () => [],
  querySelector: (sel) => sel.includes('Refresh') ? {{ click: () => refreshed++ }} : null,
}};
out.hashMatch = fn('acme', true, 300000, false);
out.hashAfter = global.location.hash;
out.refreshed = refreshed;

// 2. skipNav=true while viewing opened thread must NOT reset location.hash to search.
global.location = {{ hostname: 'mail.google.com', hash: '#search/acme+newer_than%3A1d/FMfcgz123' }};
global.document = {{ querySelectorAll: () => [], querySelector: () => null }};
out.loadingThread = fn('acme', true, 300000, true);
out.threadHashAfter = global.location.hash;

// 3. td.xW span[title] precedence over earlier span[title="Not starred"] + "at" date format.
let clicked = false;
const fakeRow = {{
  innerText: 'Acme Online Your Extra Security at Sign In code',
  classList: {{ contains: () => false }},
  click: () => {{ clicked = true; }},
  querySelector: (sel) => {{
    if (sel === 'td.xW span[title]') return {{ getAttribute: (k) => k === 'title' ? freshAtTitle : null }};
    if (sel === 'span[title]') return {{ getAttribute: (k) => k === 'title' ? 'Not starred' : null }};
    return null;
  }},
}};
global.location = {{ hostname: 'mail.google.com', hash: '#search/acme+newer_than%3A1d' }};
global.document = {{
  querySelectorAll: (sel) => sel === 'tr.zA' ? [fakeRow] : [],
  querySelector: () => null,
}};
out.rowMatch = fn('acme', true, 300000, false);
out.rowClicked = clicked;

// 4. 8-digit temporary identification code extraction inside open Gmail body.
global.location = {{ hostname: 'mail.google.com', hash: '#search/acme+newer_than%3A1d/FMfcgz123' }};
global.document = {{
  querySelectorAll: (sel) => {{
    if (sel === '.a3s') return [{{ offsetParent: {{}}, innerText: 'Use this temporary identification code: 48291037 to confirm.' }}];
    if (sel === 'span.g3[title]') return [{{ getAttribute: (k) => k === 'title' ? freshAtTitle : null }}];
    return [];
  }},
  querySelector: (sel) => sel === '[role=main]' ? {{ innerText: 'Acme Security' }} : null,
}};
out.bankCode = fn('acme', true, 300000, true);

console.log(JSON.stringify(out));
"""
        proc = subprocess.run([node, "-e", js], capture_output=True, text=True, check=True)
        res = json.loads(proc.stdout)
        self.assertEqual(res["hashMatch"], {"state": "none"})
        self.assertEqual(res["hashAfter"], "#search/acme+newer_than%3A1d")
        self.assertEqual(res["refreshed"], 1)
        self.assertEqual(res["loadingThread"], {"state": "loading_thread"})
        self.assertEqual(res["threadHashAfter"], "#search/acme+newer_than%3A1d/FMfcgz123")
        self.assertEqual(res["rowMatch"], {"state": "opened"})
        self.assertTrue(res["rowClicked"])
        self.assertEqual(res["bankCode"], {"state": "found", "code": "48291037"})

    def test_handoff_cli_helpers(self):
        tabs = [
            {"tabId": "t1", "targetId": "TGT1", "url": "about:blank"},
            {"tabId": "t7", "label": "gmail", "targetId": "TGT7", "url": "https://mail.google.com/mail/u/1/"},
            {"tabId": "t9", "targetId": "TGT9", "url": "https://portal.example.org/mfa"},
        ]
        self.assertEqual(handoff_cli.resolve_tab_spec(tabs, "t7", exclude_target_id="TGT9"), "TGT7")
        self.assertEqual(handoff_cli.resolve_tab_spec(tabs, "gmail", exclude_target_id="TGT9"), "TGT7")
        self.assertEqual(handoff_cli.resolve_tab_spec(tabs, "TGT7", exclude_target_id="TGT9"), "TGT7")
        self.assertEqual(handoff_cli.resolve_tab_spec(tabs, "1", exclude_target_id="TGT9"), "TGT7")
        self.assertIsNone(handoff_cli.resolve_tab_spec(tabs, "t9", exclude_target_id="TGT9"))
        self.assertIsNone(handoff_cli.resolve_tab_spec(tabs, "99", exclude_target_id="TGT9"))

        emails, domains = handoff_cli.infer_otp_hints(
            "http://127.0.0.1:9999/mfa",
            {"accountHints": ["***@example.org", "alice@demo.test"]},
            explicit_account="",
        )
        self.assertEqual(emails, ["alice@demo.test"])
        self.assertEqual(domains, ["example.org", "demo.test"])

        self.assertEqual(handoff_cli.parse_viewport("1280x800"), ("1280", "800"))
        with self.assertRaises(Exception):
            handoff_cli.parse_viewport("bad")


if __name__ == "__main__":
    unittest.main()
