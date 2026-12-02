import base64
import http.client
import json
import stat
import tempfile
import threading
import unittest
import uuid
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from server import CredentialServer, Vault, validate


class CredentialEntryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.vault = Vault(Path(self.temp.name) / "vault")
        self.server = CredentialServer(("127.0.0.1", 0), self.vault, "test-token")
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.payload = {
            "name": "test-" + uuid.uuid4().hex,
            "url": "https://example.com/login",
            "username": "dummy-account@example.com",
            "password": "dummy-password-never-used-for-login",
        }

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def request(self, method="POST", path="/api/save", **overrides):
        headers = {
            "Origin": self.server.origin,
            "Authorization": "Bearer test-token",
            "Content-Type": "application/json",
        }
        headers.update(overrides)
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_port)
        client.request(method, path, json.dumps(self.payload) if method == "POST" else None, headers)
        response = client.getresponse()
        result = response.status, dict(response.getheaders()), response.read()
        client.close()
        return result

    def test_encrypted_compatible_envelope_and_private_permissions(self):
        status, headers, body = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"saved": True})
        path = self.vault.auth / (self.payload["name"] + ".json")
        raw = path.read_bytes()
        self.assertNotIn(self.payload["password"].encode(), raw)
        self.assertNotIn(self.payload["username"].encode(), raw)
        envelope = json.loads(raw)
        self.assertTrue(envelope["encrypted"])
        key_path = self.vault.root / ".encryption-key"
        key = bytes.fromhex(key_path.read_text().strip())
        plaintext = AESGCM(key).decrypt(
            base64.b64decode(envelope["iv"]),
            base64.b64decode(envelope["data"]) + base64.b64decode(envelope["authTag"]),
            None,
        )
        self.assertEqual(json.loads(plaintext), self.payload)
        for target in (path, key_path):
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.vault.auth.stat().st_mode), 0o700)
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_missing_or_wrong_token_is_rejected(self):
        for token in ("", "Bearer wrong-token"):
            self.assertEqual(self.request(Authorization=token)[0], 403)
        self.assertEqual(list(self.vault.auth.iterdir()), [])

    def test_cross_origin_and_rebinding_are_rejected(self):
        for origin in ("", "null", "https://example.com", "http://localhost:4849"):
            self.assertEqual(self.request(Origin=origin)[0], 403)
        self.assertEqual(self.request(Host="attacker.example")[0], 403)
        self.assertEqual(list(self.vault.auth.iterdir()), [])

    def test_existing_entry_requires_explicit_replacement(self):
        self.assertEqual(self.request()[0], 200)
        path = self.vault.auth / (self.payload["name"] + ".json")
        before = path.read_bytes()
        self.payload["password"] = "another-dummy-password"
        self.assertEqual(self.request()[0], 400)
        self.assertEqual(path.read_bytes(), before)
        self.payload["replace"] = True
        self.assertEqual(self.request()[0], 200)
        self.assertNotEqual(path.read_bytes(), before)

    def test_invalid_names_and_login_urls_are_rejected(self):
        for name in ("../escape", "", "two words"):
            with self.assertRaises(ValueError):
                validate({**self.payload, "name": name})
        for url in ("http://example.com", "javascript:alert(1)", "https://u:p@example.com", "https://example.com/#x"):
            with self.assertRaises(ValueError):
                validate({**self.payload, "url": url})
        with self.assertRaises(ValueError):
            validate({**self.payload, "password": "dummy\npassword"})

    def test_page_has_no_embedded_token_or_third_party_resources(self):
        status, headers, body = self.request(method="GET", path="/")
        self.assertEqual(status, 200)
        self.assertNotIn(b"test-token", body)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertIn("script-src 'nonce-", headers["Content-Security-Policy"])
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertNotIn(b"<script src=", body)

    def test_metadata_and_import_are_authenticated_and_never_return_passwords(self):
        self.assertEqual(self.request()[0], 200)
        status, _, body = self.request(path="/api/list")
        self.assertEqual(status, 200)
        self.assertNotIn(self.payload["password"].encode(), body)
        self.assertNotIn(b'"password"', body)
        self.assertEqual(self.request(path="/api/list", Authorization="")[0], 403)
        self.assertEqual(self.request(path="/api/import", Origin="https://example.com")[0], 403)
        self.assertEqual(self.request(method="GET", path="/manage")[0], 200)

    def test_delete_requires_confirmation_and_authenticated_origin(self):
        self.assertEqual(self.request()[0], 200)
        self.payload = {"name": self.payload["name"]}
        self.assertEqual(self.request(path="/api/delete")[0], 400)
        self.assertTrue(list(self.vault.auth.iterdir()))
        self.payload["confirm"] = True
        self.assertEqual(self.request(path="/api/delete")[0], 200)
        self.assertEqual(list(self.vault.auth.iterdir()), [])

    def test_vault_has_no_credential_read_endpoint(self):
        for path in ("/api/read", "/api/save", "/auth/example.json", "/.encryption-key"):
            self.assertEqual(self.request(method="GET", path=path)[0], 404)


if __name__ == "__main__":
    unittest.main()
