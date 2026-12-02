import unittest

import cdp_bridge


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


if __name__ == "__main__":
    unittest.main()
