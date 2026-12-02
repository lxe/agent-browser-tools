import importlib.util
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_handoff_cli():
    spec = importlib.util.spec_from_file_location("handoff_cli", HERE / "handoff-cli.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = load_handoff_cli()


class ProfileSyncTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="abh-sync-test-")
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _make_source(self, name="src-helium"):
        base = self.root / name
        prof = base / "Default"
        prof.mkdir(parents=True)
        (base / "Local State").write_text('{"os_crypt":{"portal":true}}')
        (prof / "Cookies").write_bytes(b"sqlite-cookies")
        (prof / "Preferences").write_text(json.dumps({"profile": {"exit_type": "Crashed"}}))
        (prof / "History").write_bytes(b"skip-history")
        (prof / "Favicons").write_bytes(b"skip-favicons")
        (prof / "WebStorage").mkdir()
        (prof / "WebStorage" / "huge.bin").write_bytes(b"skip-webstorage")
        (prof / "IndexedDB").mkdir()
        (prof / "IndexedDB" / "site.indexeddb.leveldb").mkdir()
        (prof / "IndexedDB" / "site.indexeddb.leveldb" / "000001.ldb").write_bytes(b"keep-leveldb")
        (prof / "IndexedDB" / "site.indexeddb.blob").mkdir()
        (prof / "IndexedDB" / "site.indexeddb.blob" / "blob1").write_bytes(b"skip-blob")
        (prof / "Local Storage" / "leveldb").mkdir(parents=True)
        (prof / "Local Storage" / "leveldb" / "000003.log").write_bytes(b"keep-ls")
        (prof / "Local Storage" / "leveldb" / "LOCK").write_bytes(b"")
        os.symlink(f"{socket.gethostname()}-{os.getpid()}", base / "SingletonLock")
        return base

    def test_sync_copies_auth_skips_caches_normalizes_exit_type(self):
        src = self._make_source()
        dst = self.root / "persistent"
        res = cli.sync_profile(str(src), dst)
        self.assertEqual(res["status"], "synced", res)
        self.assertTrue(res["source_running"])
        self.assertTrue((dst / "Local State").is_file())
        self.assertEqual((dst / "Default" / "Cookies").read_bytes(), b"sqlite-cookies")
        self.assertTrue((dst / "Default" / "IndexedDB" / "site.indexeddb.leveldb" / "000001.ldb").is_file())
        self.assertTrue((dst / "Default" / "Local Storage" / "leveldb" / "000003.log").is_file())
        # Excluded volatile caches, blobs, history, locks
        self.assertFalse((dst / "Default" / "History").exists())
        self.assertFalse((dst / "Default" / "Favicons").exists())
        self.assertFalse((dst / "Default" / "WebStorage").exists())
        self.assertFalse((dst / "Default" / "IndexedDB" / "site.indexeddb.blob").exists())
        self.assertFalse((dst / "Default" / "Local Storage" / "leveldb" / "LOCK").exists())
        self.assertFalse((dst / "SingletonLock").exists())
        # Preferences exit_type normalized
        prefs = json.loads((dst / "Default" / "Preferences").read_text())
        self.assertEqual(prefs["profile"]["exit_type"], "Normal")
        # Metadata written
        st = cli.profile_status(dst)
        self.assertTrue(st["exists"])
        self.assertFalse(st["in_use"])
        self.assertIsNotNone(st["synced_at"])
        self.assertEqual(st["source"], str(src / "Default"))

    def test_sync_refuses_when_target_is_locked(self):
        src = self._make_source()
        dst = self.root / "locked-target"
        (dst / "Default").mkdir(parents=True)
        (dst / "Default" / "Cookies").write_bytes(b"original-fresh-agent-cookies")
        os.symlink(f"{socket.gethostname()}-{os.getpid()}", dst / "SingletonLock")
        res = cli.sync_profile(str(src), dst)
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["error"], "persistent_profile_in_use")
        self.assertEqual(res["holder_pid"], os.getpid())
        # Must leave existing agent profile completely untouched
        self.assertEqual((dst / "Default" / "Cookies").read_bytes(), b"original-fresh-agent-cookies")

    def test_sync_ignores_stale_lock_and_replaces_atomically(self):
        src = self._make_source()
        dst = self.root / "stale-target"
        (dst / "Default").mkdir(parents=True)
        (dst / "Default" / "stale_marker").write_text("old")
        os.symlink(f"{socket.gethostname()}-999999999", dst / "SingletonLock")
        res = cli.sync_profile(str(src), dst)
        self.assertEqual(res["status"], "synced", res)
        self.assertFalse((dst / "Default" / "stale_marker").exists())
        self.assertFalse((self.root / "stale-target.prev").exists())
        self.assertEqual((dst / "Default" / "Cookies").read_bytes(), b"sqlite-cookies")

    def test_dry_run_does_not_write(self):
        src = self._make_source()
        dst = self.root / "dry-target"
        res = cli.sync_profile(str(src), dst, dry_run=True)
        self.assertEqual(res["status"], "dry_run")
        self.assertFalse(dst.exists())

    def test_configured_persistent_profile_respects_ab_args(self):
        cfg = self.root / "cfg.json"
        cfg.write_text(json.dumps({"profile": str(self.root / "persisted")}))
        self.assertEqual(
            cli.configured_persistent_profile(["--config", str(cfg)]),
            self.root / "persisted",
        )
        # Named profile (helium:Default) is not a persistent directory path
        cfg.write_text(json.dumps({"profile": "helium:Default"}))
        self.assertIsNone(cli.configured_persistent_profile(["--config", str(cfg)]))
        # Explicit --profile flag overrides config
        self.assertEqual(
            cli.configured_persistent_profile(["--config", str(cfg), "--profile", str(self.root / "override")]),
            self.root / "override",
        )


if __name__ == "__main__":
    unittest.main()
