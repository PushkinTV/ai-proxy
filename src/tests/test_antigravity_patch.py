import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import isolate
import antigravity_patch as ag


class PatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.target = self.folder / "agy.exe"
        self.target.write_bytes(b"original executable")
        self.helper = self.folder / "agpatch.exe"
        self.helper.write_bytes(b"test helper")
        self.monitor = ag.PatchMonitor(self.helper)
        for mocker in (patch.object(ag, "HELPER_SHA256", hashlib.sha256(b"test helper").hexdigest()),
                       patch.object(ag.cli_region, "inspect", return_value={"state": "patched"}),
                       patch.object(ag.cli_region, "apply"),
                       patch.object(ag, "discover", return_value=[("cli", self.target)])):
            mocker.start()
            self.addCleanup(mocker.stop)

    def response(self, state, code=None, target=None):
        return SimpleNamespace(returncode=code if code is not None else {"stock": 2, "patched": 0, "unsupported": 3}[state],
                               stderr="", stdout=json.dumps({"targets": [{"path": str(target or self.target), "status": state}]}))

    def test_checks_are_cached_until_file_changes(self):
        with patch.object(ag.subprocess, "run", side_effect=[self.response("patched"), self.response("stock")]) as run:
            self.assertEqual(self.monitor.check()[0]["state"], "patched")
            self.assertEqual(self.monitor.check()[0]["state"], "patched")
            self.assertEqual(run.call_count, 1)
            s = self.target.stat()
            os.utime(self.target, ns=(s.st_atime_ns, s.st_mtime_ns + 2_000_000_000))
            report = self.monitor.check()[0]
            self.assertEqual(report["state"], "stock")
            self.assertTrue(report["updated"])
            self.assertIn("обновлено", ag.status_text([report]))
            self.assertEqual(run.call_count, 2)

    def test_app_and_cli_are_checked_independently(self):
        desktop = self.folder / "language_server.exe"
        desktop.write_bytes(b"app")
        with patch.object(ag, "discover", return_value=[("app", desktop), ("cli", self.target)]), \
                patch.object(ag.subprocess, "run", side_effect=[self.response("patched", target=desktop), self.response("stock")]):
            reports = self.monitor.check()
            self.assertEqual([r["state"] for r in reports], ["patched", "stock"])
            self.assertIn("CLI agy: нужен патч", ag.status_text(reports))

    def test_base_patched_but_extra_cli_gate_stock_still_needs_patch(self):
        with patch.object(ag.cli_region, "inspect", return_value={"state": "stock"}), \
                patch.object(ag.subprocess, "run", return_value=self.response("patched")):
            self.assertEqual(self.monitor.check()[0]["state"], "stock")

    def test_unknown_extra_cli_gate_is_not_reported_patched(self):
        with patch.object(ag.cli_region, "inspect", return_value={"state": "unsupported", "error": "new shape"}), \
                patch.object(ag.subprocess, "run", return_value=self.response("patched")):
            report = self.monitor.check()[0]
            self.assertEqual(report["state"], "unsupported")
            self.assertIn("new shape", report["error"])

    def test_apply_preserves_backups_never_stops_sessions_and_rechecks(self):
        with patch.object(ag.subprocess, "run", side_effect=[self.response("stock"), self.response("patched"), self.response("patched")]) as run:
            self.assertEqual(self.monitor.apply()[0]["state"], "patched")
            self.assertEqual(run.call_count, 3)
            write = run.call_args_list[1].args[0]
            self.assertNotIn("--check", write)
            self.assertNotIn("--no-backup", write)
            self.assertIn("--no-stop", write)
            self.assertIn("--no-telegram", write)
            self.assertIn("--check", run.call_args_list[2].args[0])

    def test_already_patched_is_only_checked(self):
        with patch.object(ag.subprocess, "run", return_value=self.response("patched")) as run:
            self.monitor.apply()
            self.assertTrue(all("--check" in c.args[0] for c in run.call_args_list))

    def test_unsupported_build_is_never_written(self):
        with patch.object(ag.subprocess, "run", return_value=self.response("unsupported")) as run:
            with self.assertRaises(RuntimeError):
                self.monitor.apply()
            self.assertTrue(all("--check" in c.args[0] for c in run.call_args_list))

    def test_busy_file_error_is_not_reported_as_success(self):
        locked = SimpleNamespace(returncode=1, stdout="", stderr="file is being used by another process")
        with patch.object(ag.subprocess, "run", side_effect=[self.response("stock"), locked, self.response("stock")]):
            with self.assertRaisesRegex(RuntimeError, "закройте"):
                self.monitor.apply()

    def test_failed_verification_is_not_reported_as_success(self):
        with patch.object(ag.subprocess, "run", side_effect=[self.response("stock"), self.response("patched"), self.response("stock")]):
            with self.assertRaisesRegex(RuntimeError, "повторную проверку"):
                self.monitor.apply()

    def test_tampered_helper_is_not_executed(self):
        self.helper.write_bytes(b"changed helper")
        with patch.object(ag.subprocess, "run") as run:
            report = self.monitor.check()[0]
            self.assertEqual(report["state"], "error")
            self.assertIn("сумма", report["error"])
            run.assert_not_called()

    def test_wrong_target_response_is_rejected(self):
        with patch.object(ag.subprocess, "run", return_value=self.response("patched", target=self.folder / "other.exe")):
            self.assertEqual(self.monitor.check()[0]["state"], "error")

    def test_timeouts_are_retried_and_do_not_look_patched(self):
        with patch.object(ag.subprocess, "run", side_effect=[subprocess.TimeoutExpired("agpatch", 60), self.response("patched")]) as run:
            self.assertEqual(self.monitor.check()[0]["state"], "error")
            self.assertEqual(self.monitor.check()[0]["state"], "patched")
            self.assertEqual(run.call_count, 2)

    def test_removal_clears_cached_target(self):
        with patch.object(ag.subprocess, "run", return_value=self.response("patched")):
            self.monitor.check()
        with patch.object(ag, "discover", return_value=[]):
            self.assertEqual(self.monitor.check(), [])
            self.assertEqual(self.monitor.cache, {})
            with self.assertRaises(FileNotFoundError):
                self.monitor.apply()


class DiscoveryTests(unittest.TestCase):
    def test_local_and_gemini_cli_found_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = root / "local"
            cli = local / "agy/bin/agy.exe"
            other = root / ".gemini/bin/agy.exe"
            app = local / "Programs/antigravity/resources/bin/language_server.exe"
            for p in (cli, other, app):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"exe")
            with patch.dict(os.environ, {"LOCALAPPDATA": str(local), "PROGRAMFILES": str(root / "programs")}), \
                    patch.object(ag.Path, "home", return_value=root), \
                    patch.object(ag.shutil, "which", return_value=str(cli)):
                results = ag.discover()
                self.assertEqual(len(results), 3)
                self.assertEqual(sum(kind == "cli" for kind, _ in results), 2)


if __name__ == "__main__":
    unittest.main()
