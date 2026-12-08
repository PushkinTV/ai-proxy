# -*- coding: utf-8 -*-
"""codex.py against temporary copies of ~/.codex/config.toml."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import isolate  # noqa: F401  -- first: keeps every test away from the real settings, see isolate.py

import binding  # noqa: E402
import codex  # noqa: E402
import common  # noqa: E402

USUAL = ('model = "gpt-5"\n\n[marketplaces.openai-bundled]\nsource = "x"\n\n[features]\njs_repl = false\n\n'
         '[mcp_servers.node_repl]\ncommand = "node"\n\n[projects.\'c:\\projects\\demo\']\ntrust_level = "trusted"\n')


class CodexTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / ".codex" / "config.toml"
        p = patch.object(codex, "CONFIG", str(self.path))
        p.start()
        self.addCleanup(p.stop)

    def put(self, text):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(text.encode("utf-8"))

    def text(self):
        return self.path.read_bytes().decode("utf-8")

    def round_trip(self, original):
        self.put(original)
        self.assertFalse(codex.bound())
        codex.bind()
        self.assertTrue(codex.bound())
        once = self.text()
        codex.bind()
        self.assertEqual(self.text(), once, "binding twice must change nothing")
        codex.unbind()
        self.assertEqual(self.text(), original)
        codex.unbind()
        self.assertEqual(self.text(), original)
        return once

    def test_no_codex_on_this_pc(self):
        self.assertIsNone(codex.bound())
        codex.bind()
        codex.unbind()
        self.assertFalse(self.path.exists(), "a Codex settings file was created for a PC without Codex")

    def test_key_is_added_under_the_existing_section(self):
        bound = self.round_trip(USUAL)
        lines = bound.split("\n")
        i = lines.index("[features]")
        self.assertTrue(lines[i + 1].startswith("respect_system_proxy = true  # Claude Proxy"))
        self.assertEqual(lines[i + 2], "js_repl = false")
        self.assertEqual(bound.replace(lines[i + 1] + "\n", ""), USUAL, "nothing else in the file may change")

    def test_section_is_added_when_there_is_none(self):
        original = 'model = "gpt-5"\n\n[mcp_servers.node_repl]\ncommand = "node"\n'
        bound = self.round_trip(original)
        self.assertTrue(bound.startswith(original))
        self.assertIn("[features]  # Claude Proxy", bound)

    def test_windows_line_ends_are_kept(self):
        bound = self.round_trip(USUAL.replace("\n", "\r\n"))
        self.assertNotIn("\n", bound.replace("\r\n", ""))

    def test_the_users_false_comes_back(self):
        original = USUAL.replace("js_repl = false", "js_repl = false\nrespect_system_proxy = false")
        bound = self.round_trip(original)
        self.assertEqual(bound.count("respect_system_proxy"), 1)

    def test_the_users_true_is_left_alone(self):
        original = USUAL.replace("js_repl = false", "respect_system_proxy = true")
        self.put(original)
        self.assertTrue(codex.bound())
        codex.bind()
        codex.unbind()
        self.assertEqual(self.text(), original)

    def test_a_key_in_another_section_does_not_count(self):
        self.put('[other]\nrespect_system_proxy = true\n\n[features]\njs_repl = false\n')
        self.assertFalse(codex.bound())

    def test_added_section_stays_if_codex_put_something_under_it(self):
        self.put('model = "gpt-5"\n')
        codex.bind()
        self.put(self.text() + "shell_snapshot = true\n")   # Codex itself wrote a feature under our header
        codex.unbind()
        self.assertEqual(self.text(), 'model = "gpt-5"\n[features]\nshell_snapshot = true\n')

    def test_bind_user_follows_the_chatgpt_switch(self):
        self.put(USUAL)
        common.CFG.clear()
        common.CFG.update(listen_port=18080, services={"claude": False, "chatgpt": True})
        pac = [1, ""]
        with patch.object(binding, "system_pac", lambda: tuple(pac)), \
                patch.object(binding, "set_system_pac", lambda flags, url: pac.__setitem__(slice(None), [flags, url])), \
                patch.object(binding, "unbind_claude_code", lambda port: None):
            self.assertEqual(binding.bind_user(18080), {})
            self.assertTrue(codex.bound())
            common.CFG["services"]["chatgpt"] = False
            self.assertEqual(binding.bind_user(18080), {})
            self.assertEqual(self.text(), USUAL)
            common.CFG["services"]["chatgpt"] = True
            binding.bind_user(18080)
            self.assertEqual(binding.unbind_user(18080), {})
            self.assertEqual(self.text(), USUAL)


if __name__ == "__main__":
    unittest.main(verbosity=2)
