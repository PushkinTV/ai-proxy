# -*- coding: utf-8 -*-
"""Codex (OpenAI's app and CLI) through the Windows proxy settings.

The window of the app follows the Windows proxy settings, so the PAC file is enough for it. Its engine
does not, unless the feature respect_system_proxy ("System proxy" under /experimental in Codex) is on:
it connects directly and, with ChatGPT's names closed in the hosts file, cannot even load the account.
While ChatGPT is on, this module keeps that feature on in ~/.codex/config.toml; it changes nothing
else in the file and takes back exactly what it wrote. Codex reads the file when it starts.
"""
import os
import re

from common import log

CONFIG = os.path.join(os.path.expanduser("~"), ".codex", "config.toml")
KEY = "respect_system_proxy"
MARK = "# Claude Proxy: Codex goes through the Windows proxy settings"
WAS_FALSE = " (was false)"
_SECTION = re.compile(r"^[ \t]*\[features\][ \t]*(#.*)?$")
_VALUE = re.compile(r"^[ \t]*" + KEY + r"[ \t]*=[ \t]*(true|false)\b", re.I)


def _read():
    """(lines with their line ends, index of the [features] header or None, index of the key or None);
    None when Codex is not installed for this user."""
    try:
        with open(CONFIG, encoding="utf-8", newline="") as f:
            lines = f.read().splitlines(keepends=True)
    except FileNotFoundError:
        return None
    head = next((i for i, x in enumerate(lines) if _SECTION.match(x.rstrip("\r\n"))), None)
    key = None
    if head is not None:
        for i in range(head + 1, len(lines)):
            if lines[i].lstrip().startswith("["):
                break
            if _VALUE.match(lines[i]):
                key = i
                break
    return lines, head, key


def _write(lines):
    tmp = CONFIG + ".claudeproxy.tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write("".join(lines))
    os.replace(tmp, CONFIG)


def _end(line):
    return line[len(line.rstrip("\r\n")):]


def bound():
    """True/False, or None when there is no Codex on this PC."""
    found = _read()
    if found is None:
        return None
    lines, _, key = found
    return key is not None and _VALUE.match(lines[key]).group(1).lower() == "true"


def bind():
    found = _read()
    if found is None:
        return
    lines, head, key = found
    if key is not None and _VALUE.match(lines[key]).group(1).lower() == "true":
        return
    nl = "\r\n" if any(x.endswith("\r\n") for x in lines) else "\n"
    ours = "%s = true  %s" % (KEY, MARK)
    if key is not None:
        lines[key] = ours + WAS_FALSE + nl   # the user's own "false" comes back on unbind
    elif head is not None:
        lines.insert(head + 1, ours + nl)
    else:
        if lines and not _end(lines[-1]):
            lines[-1] += nl
        lines += ["[features]  " + MARK + nl, ours + nl]
    _write(lines)
    log.info("Codex bound: %s = true", KEY)


def unbind():
    """Takes back exactly what bind() wrote; a value the user set himself is left alone."""
    found = _read()
    if found is None:
        return
    lines = found[0]
    out = []
    for i, x in enumerate(lines):
        if MARK not in x:
            out.append(x)
        elif _VALUE.match(x):
            if WAS_FALSE in x:
                out.append(KEY + " = false" + _end(x))
        else:
            # the [features] header this module added: it goes only if nothing else has settled under it
            rest = [y for y in lines[i + 1:] if y.strip() and MARK not in y]
            if rest and not rest[0].lstrip().startswith("["):
                out.append("[features]" + _end(x))
    if out != lines:
        _write(out)
        log.info("Codex unbound")
