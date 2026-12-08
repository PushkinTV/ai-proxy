# -*- coding: utf-8 -*-
"""Imported FIRST by every test module, before any module of the program.

The program's modules take their data folder from LOCALAPPDATA at import time. A test file that
imports them with the real LOCALAPPDATA makes every test in the run write into the real
%LOCALAPPDATA%\\ClaudeProxy: on 16.11.2026 that replaced the settings of the installed program with
test data, and Claude stopped connecting after its next restart. So the folder is replaced here,
unconditionally, and everything else a test could reach by forgetting a patch points into it too.
"""
import os
import sys
import tempfile
from pathlib import Path

if "common" in sys.modules:
    raise RuntimeError("tests/isolate.py must be imported before the program's modules")
SANDBOX = tempfile.mkdtemp(prefix="claude-proxy-test-")
os.environ["LOCALAPPDATA"] = SANDBOX
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import binding  # noqa: E402
import codex  # noqa: E402
import common  # noqa: E402

binding.CLAUDE_SETTINGS = os.path.join(SANDBOX, "claude-home", ".claude", "settings.json")
binding.HOSTS = os.path.join(SANDBOX, "hosts")
codex.CONFIG = os.path.join(SANDBOX, "codex-home", ".codex", "config.toml")


def check():
    """Raises when anything the tests write to is outside the temporary folder (tests also make
    temporary folders of their own next to the sandbox)."""
    for what in (common.DATA, common.CONFIG, binding.CLAUDE_SETTINGS, binding.HOSTS, codex.CONFIG):
        if not os.path.abspath(str(what)).startswith(os.path.abspath(tempfile.gettempdir())):
            raise RuntimeError("a test would write to the real %s" % what)


check()
