# -*- coding: utf-8 -*-
"""Writes preset.dat for a "ready" build: a program file that already carries the proxies and what
goes through which, so the person who gets it only installs it. "build.cmd preset <name>" runs this,
builds and deletes preset.dat again.

The description of a ready build is ..\\presets\\<name>.json (see presets\\example.json):

  {"proxies": [{"name": "Сервер", "proxy": "socks5://login:password@host:port"},
               {"name": "США", "installed": "США"}],
   "routes": {"claude": "США", "chatgpt": "Сервер", "custom": "Сервер"},
   "on": ["claude", "chatgpt"]}

"proxy" is a proxy line; "installed" takes the proxy with that name from the Claude Proxy installed
on this PC (its settings are readable only by this Windows user). Every proxy is checked through the
VPN before it is packed (--no-check skips that). Passwords are never printed.
"""
import argparse
import json
import sys
from pathlib import Path

import bridge
import common

ROOT = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser(description="preset.dat for a ready build of Claude Proxy")
    ap.add_argument("name", help="presets\\<name>.json")
    ap.add_argument("--no-check", action="store_true", help="do not check the proxies before packing")
    a = ap.parse_args()
    path = ROOT / "presets" / (a.name + ".json")
    try:
        spec = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        sys.exit("cannot read %s: %s" % (path, e))

    installed = None
    proxies = []
    for i, item in enumerate(spec.get("proxies") or [], 1):
        if "installed" in item:
            if installed is None:
                try:
                    installed = {p["name"]: p for p in common.load_config()["proxies"]}
                except Exception as e:
                    sys.exit("cannot read the settings of the installed program (%s): %s" % (common.CONFIG, e))
            if item["installed"] not in installed:
                sys.exit("the installed program has no proxy named %r (it has: %s)" % (item["installed"], ", ".join(installed)))
            p = dict(installed[item["installed"]])
        else:
            p = common.parse_proxy_string(item.get("proxy", ""))
            if not p:
                sys.exit("proxy %d: cannot parse the proxy line" % i)
        p.update(id="p%d" % i, name=item["name"])
        if not a.no_check:
            bridge.rescan_net()
            try:
                p["expected_exit_ip"], p["exit_country"] = bridge.test_proxy(p)
            except Exception as e:
                sys.exit("proxy %r does not work: %s (is the VPN on?)" % (p["name"], bridge.describe_error(e)))
        proxies.append(p)
    if not proxies:
        sys.exit("no proxies in %s" % path)

    by_name = {p["name"]: p["id"] for p in proxies}
    routes = {}
    for svc, name in (spec.get("routes") or {}).items():
        if svc not in common.SERVICE_KEYS or name not in by_name:
            sys.exit("routes: unknown service %r or proxy %r" % (svc, name))
        routes[svc] = by_name[name]
    on = spec.get("on") or []
    for svc in on:
        if svc not in common.SERVICES or svc not in routes:
            sys.exit("on: %r is not a service with a proxy chosen in routes" % svc)
    d = {"proxies": proxies, "routes": routes, "autostart": True, "listen_port": common.DEFAULT_PORT,
         "services": dict({k: k in on for k in common.SERVICES}, custom=True)}
    (ROOT / "src" / common.PRESET_FILE).write_bytes(common.pack_preset(d))
    for p in proxies:
        used = [k for k, v in routes.items() if v == p["id"]]
        print("proxy %s: %s:%s, exit %s %s, for: %s" % (p["id"], p["socks_host"], p["socks_port"],
              p.get("expected_exit_ip", "not checked"), p.get("exit_country", ""), ", ".join(used) or "nothing"))
    print("switched on after the installation: %s" % (", ".join(on) or "nothing"))


if __name__ == "__main__":
    main()
