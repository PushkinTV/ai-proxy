# -*- coding: utf-8 -*-
"""Offline tests: local fake SOCKS5 servers, a temporary settings file, a temporary hosts file and a
test registry key. Nothing here touches the real Claude settings, the system proxy, the hosts file
or the firewall.
Run: python -m unittest discover -s tests -v   (from the src folder)"""
import asyncio
import json
import os
import sys
import tempfile
import unittest
import winreg
from pathlib import Path
from unittest.mock import patch

import isolate  # noqa: F401  -- first: keeps every test away from the real settings, see isolate.py

import binding  # noqa: E402
import bridge  # noqa: E402
import common  # noqa: E402
from bridge import STATE  # noqa: E402


def proxy(pid="p1", name="США", user="user", pw="pass", **kw):
    return dict({"id": pid, "name": name, "socks_host": "127.0.0.1", "socks_port": 1, "socks_user": user,
                 "socks_pass": pw}, **kw)


class IsolationTests(unittest.TestCase):
    def test_nothing_points_at_the_real_files(self):
        isolate.check()
        real = Path(os.environ.get("USERPROFILE", "~")) / "AppData" / "Local" / "ClaudeProxy"
        self.assertNotEqual(Path(common.DATA).resolve(), real.resolve())
        self.assertIn("claude-proxy-test-", str(common.CONFIG))


class ParseTests(unittest.TestCase):
    def test_formats(self):
        want = {"socks_host": "82.1.2.3", "socks_port": 51262, "socks_user": "user", "socks_pass": "p:ss"}
        for s in ("socks5://user:p%3Ass@82.1.2.3:51262", "user:p:ss@82.1.2.3:51262", "82.1.2.3:51262@user:p:ss",
                  "82.1.2.3:51262:user:p:ss", " socks5h://user:p%3Ass@82.1.2.3:51262/ "):
            self.assertEqual(common.parse_proxy_string(s), want, s)
        self.assertEqual(common.parse_proxy_string("user:pass:proxy.example.com:1080"),
                         {"socks_host": "proxy.example.com", "socks_port": 1080, "socks_user": "user", "socks_pass": "pass"})

    def test_garbage(self):
        for s in ("", "hello", "1.2.3.4:80", "1.2.3.4:99999:u:p", "socks5://1.2.3.4:1080"):
            self.assertIsNone(common.parse_proxy_string(s), s)


class ConfigTests(unittest.TestCase):
    def test_passwords_are_protected(self):
        d = {"proxies": [proxy(pw="пароль-secret"), proxy("p2", "Сервер", pw="second-secret")],
             "routes": {"claude": "p1", "chatgpt": "p2"}, "listen_port": 18080}
        common.save_config(d)
        text = common.CONFIG.read_text(encoding="utf-8")
        self.assertNotIn("secret", text)
        self.assertEqual(common.load_config(), d)
        self.assertEqual(d["proxies"][0]["socks_pass"], "пароль-secret", "saving must not change the running settings")

    def test_settings_of_version_2_become_one_proxy(self):
        common.save_config({"proxies": [proxy(pw="old-secret")]})
        stored = json.loads(common.CONFIG.read_text(encoding="utf-8"))
        old = {"socks_host": "82.1.2.3", "socks_port": 51262, "socks_user": "u", "require_vpn": False, "browsers": True,
               "autostart": True, "listen_port": 18080, "expected_exit_ip": "82.1.2.3", "exit_country": "US",
               "services": {"claude": True, "chatgpt": True},
               "password_protected": stored["proxies"][0]["password_protected"]}
        common.CONFIG.write_text(json.dumps(old), encoding="utf-8")
        d = common.load_config()
        self.assertEqual(d["proxies"], [{"id": "p1", "name": "США", "socks_host": "82.1.2.3", "socks_port": 51262,
                                         "socks_user": "u", "socks_pass": "old-secret", "expected_exit_ip": "82.1.2.3",
                                         "exit_country": "US"}])
        self.assertEqual(d["routes"], {"claude": "p1", "chatgpt": "p1", "google": "p1", "custom": "p1"})
        self.assertEqual(d["services"], {"claude": True, "chatgpt": True})
        self.assertNotIn("require_vpn", d, "a VPN is always required now")
        self.assertNotIn("socks_host", d)

    def test_proxy_of_and_ids(self):
        cfg = {"proxies": [proxy(), proxy("p3", "Сервер")], "routes": {"claude": "p1", "chatgpt": "p3", "custom": "gone"}}
        self.assertEqual(common.proxy_of("chatgpt", cfg)["name"], "Сервер")
        self.assertIsNone(common.proxy_of("custom", cfg), "a deleted proxy means no proxy, not some other one")
        self.assertEqual(common.new_proxy_id(cfg), "p2")
        self.assertEqual(common.new_proxy_id({"proxies": []}), "p1")


def fake_socks(test, *, user=b"user", pw=b"pass", reply_code=0, then=None):
    """A SOCKS5 server that checks the client's handshake and then runs then(reader, writer)."""
    async def serve(r, w):
        test.assertEqual(await r.readexactly(3), b"\x05\x01\x02")
        w.write(b"\x05\x02")
        await w.drain()
        ver, n = await r.readexactly(2)
        got_user = await r.readexactly(n)
        got_pw = await r.readexactly((await r.readexactly(1))[0])
        ok = got_user == user and got_pw == pw
        w.write(b"\x01" + (b"\x00" if ok else b"\x01"))
        await w.drain()
        if not ok:
            w.close()
            return
        head = await r.readexactly(4)
        if head[3] == 3:
            await r.readexactly((await r.readexactly(1))[0] + 2)
        else:
            await r.readexactly(4 + 2 if head[3] == 1 else 16 + 2)
        w.write(bytes([5, reply_code, 0, 1, 127, 0, 0, 1, 0, 0]))
        await w.drain()
        if then and reply_code == 0:
            await then(r, w)
        w.close()
    return serve


class BridgeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        bridge.STATE = STATE.__class__()
        self.proxy = proxy()
        common.CFG.clear()
        common.CFG.update(listen_port=18080, proxies=[self.proxy], routes={"claude": "p1"})
        self.servers, self.clients = [], []
        p = patch.object(bridge, "REQUIRE_VPN", False)   # the fake proxies live on 127.0.0.1
        p.start()
        self.addCleanup(p.stop)

    async def asyncTearDown(self):
        for w in self.clients:
            w.close()
        for s in self.servers:
            s.close()
            await s.wait_closed()
        await asyncio.sleep(0.05)  # let the bridge's own writers finish closing before the loop ends

    async def server(self, cb):
        s = await asyncio.start_server(cb, "127.0.0.1", 0)
        self.servers.append(s)
        return s.sockets[0].getsockname()[1]

    async def request(self, raw, svc="claude"):
        port = await self.server(lambda r, w: bridge.handle(r, w, svc))
        r, w = await asyncio.open_connection("127.0.0.1", port)
        self.clients.append(w)
        w.write(raw)
        await w.drain()
        return r, w

    async def use_socks(self, target=None, **kw):
        (target or self.proxy)["socks_port"] = await self.server(fake_socks(self, **kw))

    async def test_connect_through_socks(self):
        async def echo(r, w):
            self.assertEqual(await r.readexactly(4), b"ping")
            w.write(b"pong")
            await w.drain()
        await self.use_socks(then=echo)
        bridge.STATE.enabled.set()
        r, w = await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
        self.assertIn(b"200 Connection Established", await r.readuntil(b"\r\n\r\n"))
        w.write(b"ping")
        await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readexactly(4), 3), b"pong")
        w.close()
        self.assertEqual(bridge.STATE.hosts, {"api.anthropic.com": 1})
        self.assertEqual(bridge.STATE.by_service, {"claude": 1})

    async def test_each_service_goes_through_its_own_proxy(self):
        async def says(what):
            async def answer(r, w):
                w.write(what)
                await w.drain()
            return answer
        server = proxy("p2", "Сервер", user="srv", pw="srv-pass")
        common.CFG["proxies"].append(server)
        common.CFG.update(routes={"claude": "p1", "chatgpt": "p2"}, services={"claude": True, "chatgpt": True})
        await self.use_socks(then=await says(b"usa!"))
        await self.use_socks(server, user=b"srv", pw=b"srv-pass", then=await says(b"srv!"))
        bridge.STATE.enabled.set()
        for svc, want in (("claude", b"usa!"), ("chatgpt", b"srv!")):
            # the same host: the road is chosen by the port the connection arrived at, not by the name
            r, w = await self.request(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n", svc)
            await r.readuntil(b"\r\n\r\n")
            self.assertEqual(await asyncio.wait_for(r.readexactly(4), 3), want, svc)
            w.close()
        self.assertEqual(bridge.STATE.by_service, {"claude": 1, "chatgpt": 1})

    async def test_service_off_or_without_proxy_gets_nothing(self):
        await self.use_socks()
        bridge.STATE.enabled.set()
        r, w = await self.request(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n", "chatgpt")
        self.assertIn(b"503", await r.readuntil(b"\r\n\r\n"), "ChatGPT is off by default")
        common.CFG["services"] = {"chatgpt": True}
        r, w = await self.request(b"CONNECT chatgpt.com:443 HTTP/1.1\r\n\r\n", "chatgpt")
        self.assertIn(b"502", await r.readuntil(b"\r\n\r\n"), "on, but no proxy is chosen for it")
        self.assertEqual(bridge.STATE.by_service, {})

    async def test_switched_off_returns_503(self):
        await self.use_socks()
        r, w = await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"503", await r.readuntil(b"\r\n\r\n"))
        w.close()

    async def test_loopback_target_is_rejected_locally(self):
        called = []
        self.proxy["socks_port"] = await self.server(lambda r, w: called.append(1))
        bridge.STATE.enabled.set()
        for target in (b"127.0.0.1:60332", b"localhost:8080", b"[::1]:9000"):
            r, w = await self.request(b"CONNECT " + target + b" HTTP/1.1\r\n\r\n")
            self.assertIn(b"403", await r.readuntil(b"\r\n\r\n"))
            w.close()
        self.assertEqual(called, [], "loopback target must never be sent to SOCKS5")

    async def test_socks_down_returns_502(self):
        tmp = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0)
        port = tmp.sockets[0].getsockname()[1]
        tmp.close()
        await tmp.wait_closed()
        self.proxy["socks_port"] = port
        bridge.STATE.enabled.set()
        r, w = await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"502", await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5))
        w.close()

    async def test_wrong_password_returns_502(self):
        await self.use_socks(pw=b"other")
        bridge.STATE.enabled.set()
        r, w = await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"502", await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5))
        self.assertIn("логин или пароль", bridge.STATE.last_error)
        w.close()

    async def test_socks_refuses_target_returns_502(self):
        await self.use_socks(reply_code=5)
        bridge.STATE.enabled.set()
        r, w = await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"502", await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5))
        self.assertIn("в соединении отказано", bridge.STATE.last_error)
        w.close()

    async def test_switch_off_during_handshake(self):
        entered, release = asyncio.Event(), asyncio.Event()
        upstream_port = await self.server(lambda r, w: w.close())

        async def slow_socks(host, port, proxy):
            entered.set()
            await release.wait()
            return await asyncio.open_connection("127.0.0.1", upstream_port)
        bridge.STATE.enabled.set()
        with patch.object(bridge, "socks_open", slow_socks):
            r, w = await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
            await asyncio.wait_for(entered.wait(), 3)
            bridge.STATE.enabled.clear()
            release.set()
            self.assertIn(b"503", await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 3))
        w.close()

    async def test_plain_http_is_forwarded_without_proxy_headers(self):
        seen = []

        async def http(r, w):
            seen.append(await r.readuntil(b"\r\n\r\n"))
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            await w.drain()
        await self.use_socks(then=http)
        bridge.STATE.enabled.set()
        r, w = await self.request(b"GET http://example.test/a?b=1 HTTP/1.1\r\nHost: example.test\r\n"
                                  b"Proxy-Authorization: x\r\nProxy-Connection: keep-alive\r\n\r\n")
        self.assertIn(b"ok", await asyncio.wait_for(r.read(-1), 3))
        self.assertTrue(seen[0].startswith(b"GET /a?b=1 HTTP/1.1\r\n"))
        self.assertNotIn(b"Proxy-", seen[0])
        w.close()

    async def test_pac_and_show(self):
        common.CFG["services"] = {"claude": True, "chatgpt": True}
        with patch.object(bridge, "manual_system_proxy", return_value=(0, "", "")):
            # the PAC file is the same whichever port it is asked at
            r, w = await self.request(b"GET /proxy.pac?v=abc HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", "chatgpt")
            data = await asyncio.wait_for(r.read(-1), 3)
        self.assertIn(b"application/x-ns-proxy-autoconfig", data)
        self.assertIn(b'"claude.ai": 18080', data)
        self.assertIn(b'"chatgpt.com": 18081', data)
        self.assertIn(b'return "PROXY 127.0.0.1:" + ours[d]', data)
        self.assertIn(b'return "DIRECT"', data)
        r, w = await self.request(b"GET /__show__ HTTP/1.1\r\n\r\n")
        self.assertIn(bridge.APP_HEADER.encode(), await asyncio.wait_for(r.read(-1), 3))
        self.assertEqual(bridge.STATE.ui_queue.get_nowait(), "show")
        r, w = await self.request(b"GET /other HTTP/1.1\r\n\r\n")
        self.assertIn(b"404", await asyncio.wait_for(r.read(-1), 3))

    @patch.object(bridge, "upgrade_tls")
    async def test_exit_check_validates_answer(self, tls):
        answers = iter([b"HTTP/1.1 200 OK\r\n\r\n198.51.100.1", b"HTTP/1.1 500 Oops\r\n\r\n1.2.3.4",
                        b"HTTP/1.1 200 OK\r\n\r\n<html>blocked</html>"])

        async def http(r, w):
            await r.readuntil(b"\r\n\r\n")
            w.write(next(answers))
            await w.drain()
        await self.use_socks(then=http)
        ip, _ = await bridge.check_exit(self.proxy)
        self.assertEqual(ip, "198.51.100.1")
        with self.assertRaises(OSError):
            await bridge.check_exit(self.proxy)
        with self.assertRaises(OSError):
            await bridge.check_exit(self.proxy)

    @patch.object(bridge, "upgrade_tls")
    async def test_exit_check_does_not_wait_for_close(self, tls):
        # the proxy keeps the connection open after the answer
        async def http(r, w):
            await r.readuntil(b"\r\n\r\n")
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 12\r\n\r\n198.51.100.1")
            await w.drain()
            await r.read()  # closes only after the client has gone
        await self.use_socks(then=http)
        ip, secs = await asyncio.wait_for(bridge.check_exit(self.proxy), 5)
        self.assertEqual(ip, "198.51.100.1")
        self.assertLess(secs, 5)
        tls.assert_awaited_once_with(unittest.mock.ANY, "api.ipify.org")

    async def test_google_api_inherited_claude_proxy_uses_google_route(self):
        google = proxy("p2", user="other")
        common.CFG.update(proxies=[self.proxy,google], services={"google":True,"claude":True},
                          routes={"claude":"p1","google":"p2"})
        await self.use_socks(google,user=b"other")
        bridge.STATE.enabled.set()
        r, w = await self.request(b"CONNECT daily-cloudcode-pa.googleapis.com:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"200",await r.readuntil(b"\r\n\r\n"))
        self.assertEqual(bridge.STATE.by_service,{"google":1})

    async def test_wrong_exit_blocks_before_target_and_closes_only_its_streams(self):
        from unittest.mock import Mock
        bridge.STATE.enabled.set()
        self.proxy["expected_exit_ip"]="192.0.2.1"
        a,b = (Mock(),Mock()),(Mock(),Mock())
        bridge.STATE.conns.update((a,b))
        bridge.STATE.by_proxy.update({a:"p1",b:"p2"})
        with patch.object(bridge,"check_exit",return_value=("192.0.2.2",.1)) as verify, patch.object(bridge,"socks_open") as dial:
            for _ in range(2):
                r,w=await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
                self.assertIn(b"502",await r.readuntil(b"\r\n\r\n"))
            verify.assert_awaited_once()
            dial.assert_not_called()
            for writer in a: writer.close.assert_called_once()
            for writer in b: writer.close.assert_not_called()
        with patch.object(bridge,"check_exit",return_value=("192.0.2.1",.1)):
            await bridge.verify_configured(self.proxy)
            self.assertTrue(bridge.exit_verified(self.proxy))

    async def test_no_plaintext_fallback_after_tls_failure(self):
        bridge.STATE.enabled.set()
        self.proxy["expected_exit_ip"]="192.0.2.1"
        await self.use_socks()
        with patch.object(bridge,"upgrade_tls",side_effect=OSError("bad certificate")) as tls:
            r,w=await self.request(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\n\r\n")
            self.assertIn(b"502",await r.readuntil(b"\r\n\r\n"))
            tls.assert_awaited_once()

    async def test_concurrent_exit_checks_are_shared(self):
        self.proxy["expected_exit_ip"]="192.0.2.1"
        with patch.object(bridge,"check_exit",return_value=("192.0.2.1",.1)) as verify:
            await asyncio.gather(*(bridge.require_verified_exit(self.proxy) for i in range(10)))
            verify.assert_awaited_once()
            self.assertFalse(bridge.exit_verified(dict(self.proxy,socks_host="other.invalid")))

    async def test_without_vpn_refuses_before_any_packet(self):
        connections = []
        self.proxy["socks_port"] = await self.server(lambda r, w: connections.append(1))
        bridge.STATE.net = {"192.168.0.101": {"name": "Ethernet 2", "hw": True},
                            "172.19.0.1": {"name": "happ-xray", "hw": False}}
        bridge.STATE.net_ok = True
        bridge.STATE.net_try = 1e18  # no rescans
        with patch.object(bridge, "REQUIRE_VPN", True), patch.object(bridge, "route_source", return_value="192.168.0.101"):
            with self.assertRaises(bridge.DirectPathRefused) as cm:
                await bridge.socks_open("api.anthropic.com", 443, self.proxy)
        self.assertIn("Ethernet 2", str(cm.exception))
        await asyncio.sleep(0.1)
        self.assertEqual(connections, [], "a TCP connection to the proxy was opened without VPN")

    async def test_without_vpn_goes_only_when_the_user_allowed_it(self):
        await self.use_socks()
        bridge.STATE.net = {"192.168.0.101": {"name": "Ethernet 2", "hw": True}}
        bridge.STATE.net_ok = True
        bridge.STATE.net_try = 1e18
        common.CFG["allow_direct"] = True
        with patch.object(bridge, "REQUIRE_VPN", True), patch.object(bridge, "route_source", return_value="192.168.0.101"), \
                patch.object(bridge, "ensure_vpn", side_effect=AssertionError("the check must be skipped")):
            r, w = await bridge.socks_open("chatgpt.com", 443, self.proxy)
            w.close()
        common.CFG["allow_direct"] = False
        with patch.object(bridge, "REQUIRE_VPN", True), patch.object(bridge, "route_source", return_value="192.168.0.101"):
            with self.assertRaises(bridge.DirectPathRefused):
                await bridge.socks_open("chatgpt.com", 443, self.proxy)


class NetworkLogicTests(unittest.TestCase):
    def setUp(self):
        bridge.STATE = bridge.State()
        bridge.set_net({"ips": [{"ip": "192.168.0.101", "name": "Ethernet 2", "hw": True},
                                {"ip": "10.0.0.5", "name": "Wi-Fi", "hw": True},
                                {"ip": "172.19.0.1", "name": "happ-xray", "hw": False}]})

    def test_classify(self):
        self.assertEqual(bridge.classify("192.168.0.101"), "direct")
        self.assertEqual(bridge.classify("10.0.0.5"), "direct")   # a home 10.x network is caught too
        self.assertEqual(bridge.classify("172.19.0.1"), "vpn")
        self.assertEqual(bridge.classify("10.8.0.2"), "unknown")
        bridge.STATE = bridge.State()
        self.assertEqual(bridge.classify("172.19.0.1"), "unknown", "before the first scan nothing is trusted")
        bridge.set_net(None)
        self.assertEqual(bridge.classify("192.168.1.5"), "unknown")
        self.assertEqual(bridge.classify("172.19.0.1"), "unknown")
        bridge.set_net({"ips": [{"ip": "10.2.3.4", "hw": None}]})
        self.assertEqual(bridge.classify("10.2.3.4"), "unknown")

    def test_unknown_address_is_refused_after_rescan(self):
        async def run():
            with patch.object(bridge, "rescan_net", lambda: None):
                await bridge.ensure_vpn("172.19.0.1")
                with self.assertRaises(bridge.DirectPathRefused):
                    await bridge.ensure_vpn("192.168.0.101")
                with self.assertRaises(bridge.DirectPathRefused):
                    await bridge.ensure_vpn("10.99.0.1")
        asyncio.run(run())

    def test_virtual_switch_is_not_a_vpn_and_unrecognized_adapter_is_unknown(self):
        bridge.set_net({"ips":[{"ip":"172.16.0.2","hw":False,"name":"vEthernet (WSL)"},
                               {"ip":"172.16.0.3","hw":False,"name":"unidentified virtual adapter"}]})
        self.assertEqual(bridge.classify("172.16.0.2"),"direct")
        self.assertEqual(bridge.classify("172.16.0.3"),"unknown")

    def test_openai_outside_bridge_is_reported(self):
        bridge.apply_scan({"ips":[], "openai_leaks":[{"name":"ChatGPT","pid":99999}]})
        self.assertEqual(bridge.STATE.openai_leaks,["ChatGPT (PID 99999)"])
        bridge.apply_scan(None)
        self.assertTrue(bridge.STATE.scan_failed)

    def test_leaks_exclude_own_process(self):
        bridge.apply_scan({"ips": [], "leaks": [{"pid": os.getpid(), "name": "python"}, {"pid": 7, "name": "claude"}],
                           "google_leaks": [{"pid": os.getpid(), "name": "python"}, {"pid": 9, "name": "language_server"}],
                           "fw": {"rule": True, "off_profiles": []}})
        self.assertEqual(bridge.STATE.leaks, ["claude (PID 7)"])
        self.assertEqual(bridge.STATE.google_leaks, ["language_server (PID 9)"])
        self.assertEqual(bridge.STATE.firewall, {"rule": True, "off_profiles": []})
        bridge.apply_scan(None)
        self.assertIsNone(bridge.STATE.leaks)
        self.assertIsNone(bridge.STATE.google_leaks)

    def test_pac_fallback_follows_manual_proxy(self):
        self.assertEqual(bridge.fallback_js(0, "1.2.3.4:8080", ""), '  return "DIRECT";\n')
        js = bridge.fallback_js(1, "127.0.0.1:10809", "localhost;127.*;<local>")
        self.assertIn('shExpMatch(host, "127.*")', js)
        self.assertIn("isPlainHostName(host)", js)
        self.assertTrue(js.endswith('return "PROXY 127.0.0.1:10809";\n'))
        js = bridge.fallback_js(1, "http=1.1.1.1:80;https=2.2.2.2:443;socks=3.3.3.3:1080", "")
        self.assertIn('"PROXY 2.2.2.2:443"', js)
        self.assertIn('"SOCKS 3.3.3.3:1080"', bridge.fallback_js(1, "socks=3.3.3.3:1080", ""))


class ClaudeCodeBindingTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / ".claude" / "settings.json"
        binding.CLAUDE_SETTINGS = str(self.path)
        for f in (common.DATA / "claude-code-env.json",):
            if f.exists():
                f.unlink()
        common.DATA.mkdir(parents=True, exist_ok=True)

    def read(self):
        return json.loads(self.path.read_text(encoding="utf-8"))

    def test_round_trip_keeps_foreign_values(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({"model": "opus", "env": {"HTTP_PROXY": "http://corp:3128", "OTHER": "1"}}), encoding="utf-8")
        binding.bind_claude_code(18080)
        self.assertTrue(binding.claude_code_bound(18080))
        env = self.read()["env"]
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:18080")
        self.assertEqual(env["OTHER"], "1")
        binding.bind_claude_code(18080)  # second start must not overwrite the saved originals
        binding.unbind_claude_code(18080)
        self.assertEqual(self.read(), {"model": "opus", "env": {"HTTP_PROXY": "http://corp:3128", "OTHER": "1"}})
        self.assertFalse(binding.claude_code_bound(18080))

    def test_value_changed_by_user_is_left_alone(self):
        binding.bind_claude_code(18080)
        d = self.read()
        d["env"]["HTTPS_PROXY"] = "http://mine:1"
        self.path.write_text(json.dumps(d), encoding="utf-8")
        binding.unbind_claude_code(18080)
        self.assertEqual(self.read(), {"env": {"HTTPS_PROXY": "http://mine:1"}})

    def test_already_bound_by_first_version(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text(json.dumps({"env": binding.managed_env(18080)}), encoding="utf-8")
        binding.bind_claude_code(18080)
        binding.unbind_claude_code(18080)
        self.assertEqual(self.read(), {})

    def test_broken_file_is_not_overwritten(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(ValueError):
            binding.bind_claude_code(18080)
        self.assertEqual(self.path.read_text(encoding="utf-8"), "{not json")
        self.assertFalse(binding.claude_code_bound(18080))


class AdminPartTests(unittest.TestCase):
    """set_policy writes through HKEY_USERS\\<sid>, tested on a key the user may write without admin;
    the hosts block is tested on a temporary file."""
    KEY = r"Software\ClaudeProxyTest\Policies\Claude"
    OTHER = b"# my own lines\r\n127.0.0.1   example.invalid\r\n198.51.100.50 host.example.com\r\n"

    def setUp(self):
        self.sid = binding.current_sid()
        self.hosts = Path(tempfile.mkdtemp()) / "hosts"
        self.hosts.write_bytes(self.OTHER)
        for target, value in (("POLICY_KEY", self.KEY), ("HOSTS", str(self.hosts))):
            p = patch.object(binding, target, value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(binding.subprocess, "run")   # ipconfig /flushdns
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self):
        for k in (self.KEY, r"Software\ClaudeProxyTest\Policies", r"Software\ClaudeProxyTest"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, k)
            except OSError:
                pass

    def test_policy_round_trip(self):
        sid = self.sid
        self.assertTrue(sid.startswith("S-1-5-"))
        binding.set_policy(sid, "http://127.0.0.1:18080", 18080)
        self.assertTrue(binding.policy_bound(18080))
        self.assertFalse(binding.policy_bound(18081))
        binding.set_policy(sid, None, 18080)
        self.assertFalse(binding.policy_bound(18080))
        with self.assertRaises(FileNotFoundError):
            winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.KEY)

    def test_foreign_policy_value_is_kept(self):
        sid = self.sid
        binding.set_policy(sid, "http://corp-proxy:8080", 18080)
        binding.set_policy(sid, None, 18080)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.KEY) as k:
            self.assertEqual(winreg.QueryValueEx(k, "egressProxyUrl")[0], "http://corp-proxy:8080")

    def test_hosts_block_round_trip_keeps_the_rest(self):
        self.assertFalse(binding.hosts_block_present())
        binding.set_hosts_block(True)
        data = self.hosts.read_bytes()
        self.assertTrue(data.startswith(self.OTHER))
        for line in (b"0.0.0.0 chatgpt.com\r\n", b":: chatgpt.com\r\n", b"0.0.0.0 auth.openai.com\r\n", b"0.0.0.0 api.openai.com\r\n"):
            self.assertIn(line, data)
        self.assertTrue(binding.hosts_block_present())
        binding.set_hosts_block(True)   # twice is the same as once
        self.assertEqual(self.hosts.read_bytes(), data)
        self.assertEqual(Path(str(self.hosts) + ".before-claudeproxy").read_bytes(), self.OTHER)
        binding.set_hosts_block(False)
        self.assertEqual(self.hosts.read_bytes(), self.OTHER)
        self.assertFalse(binding.hosts_block_present(whole=False))

    def test_read_only_hosts_file_is_written_and_stays_read_only(self):
        os.chmod(self.hosts, 0o444)
        self.addCleanup(os.chmod, self.hosts, 0o666)
        binding.set_hosts_block(True)
        self.assertTrue(binding.hosts_block_present())
        self.assertFalse(os.access(self.hosts, os.W_OK))
        binding.set_hosts_block(False)
        self.assertEqual(self.hosts.read_bytes(), self.OTHER)
        self.assertFalse(os.access(self.hosts, os.W_OK))

    def test_damaged_hosts_block_does_not_count(self):
        binding.set_hosts_block(True)
        self.hosts.write_bytes(self.hosts.read_bytes().replace(b"0.0.0.0 chatgpt.com\r\n", b""))
        self.assertFalse(binding.hosts_block_present(), "someone removed a line: the road around is open")
        self.assertTrue(binding.hosts_block_present(whole=False), "but there is still something of ours to remove")
        binding.set_hosts_block(False)
        self.assertEqual(self.hosts.read_bytes(), self.OTHER)

    def test_ipv6_hosts_damage_is_detected(self):
        binding.set_hosts_block(True)
        self.hosts.write_bytes(self.hosts.read_bytes().replace(b":: chatgpt.com\r\n", b""))
        self.assertFalse(binding.hosts_block_present())

    def test_elevated_main_touches_only_what_is_named(self):
        guard = patch.object(binding, "set_client_guard")
        gguard = patch.object(binding, "set_google_guard")
        oai = patch.object(binding, "set_openai_guard")
        openai_mock = oai.start()
        self.addCleanup(oai.stop)
        guard_mock = guard.start()
        gguard_mock = gguard.start()
        self.addCleanup(guard.stop)
        self.addCleanup(gguard.stop)
        result = Path(tempfile.mkdtemp()) / "r.json"
        sid = self.sid
        with patch.object(binding, "set_firewall") as fw:
            self.assertEqual(binding.elevated_main([sid, "18080", str(result), "chatgpt=on"]), 0)
            fw.assert_not_called()
            openai_mock.assert_called_once_with(sid, True)
            guard_mock.assert_not_called()
            gguard_mock.assert_not_called()
        self.assertTrue(binding.hosts_block_present())
        self.assertFalse(binding.policy_bound(18080))
        with patch.object(binding, "set_firewall", side_effect=OSError("boom")):
            code = binding.elevated_main([sid, "18080", str(result), "claude=on"])
        guard_mock.assert_called_once_with(sid, True)
        gguard_mock.assert_not_called()
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(result.read_text(encoding="utf-8")), {"errors": ["брандмауэр: boom"]})
        self.assertTrue(binding.policy_bound(18080))
        self.assertTrue(binding.hosts_block_present(), "ChatGPT's block was not named and must stay")
        with patch.object(binding, "set_firewall") as fw:
            self.assertEqual(binding.elevated_main([sid, "18080", str(result), "google=on"]), 0)
            fw.assert_not_called()
        gguard_mock.assert_called_once_with(sid, True)
        with patch.object(binding, "set_firewall"):
            self.assertEqual(binding.elevated_main([sid, "18080", str(result), "claude=off", "chatgpt=off", "google=off"]), 0)
        guard_mock.assert_called_with(sid, False)
        gguard_mock.assert_called_with(sid, False)
        openai_mock.assert_called_with(sid, False)
        self.assertFalse(binding.policy_bound(18080))
        self.assertEqual(self.hosts.read_bytes(), self.OTHER)


class ServiceTests(unittest.TestCase):
    def setUp(self):
        common.CFG.clear()
        common.CFG.update(listen_port=18080)

    def test_version_2_settings_mean_claude_only(self):
        self.assertEqual(list(common.active_map()), common.SERVICES["claude"]["domains"])
        self.assertEqual(set(common.active_map().values()), {18080})
        self.assertTrue(common.service_on("claude"))
        self.assertFalse(common.service_on("chatgpt"))

    def test_hosts_follow_the_switches_and_get_the_port_of_their_service(self):
        common.CFG.update(services={"claude": False, "chatgpt": True, "custom": True},
                          custom_domains=["example.org", "chatgpt.com"])
        m = common.active_map()
        self.assertEqual(m["chatgpt.com"], 18081, "a site listed twice stays with the first service")
        self.assertEqual(m["example.org"], 18082)
        self.assertNotIn("claude.ai", m)
        common.CFG["services"]["custom"] = False
        self.assertNotIn("example.org", common.active_map())
        common.CFG["services"]["chatgpt"] = False
        self.assertEqual(common.active_map(), {})

    def test_pac_tag_changes_with_the_file(self):
        a = common.pac_tag()
        common.CFG["services"] = {"claude": True, "chatgpt": True}
        b = common.pac_tag()
        common.CFG["listen_port"] = 19000
        self.assertEqual(len({a, b, common.pac_tag()}), 3)
        self.assertTrue(binding.pac_url(18080, a).startswith("http://127.0.0.1:18080/proxy.pac?v="))
        for url in (binding.pac_url(18080, a), binding.pac_url(18080, b), binding.pac_url(18080)):
            self.assertTrue(binding._our_pac(url, 18080))
        self.assertFalse(binding._our_pac("http://127.0.0.1:18081/proxy.pac", 18080))
        self.assertFalse(binding._our_pac("http://corp/proxy.pac", 18080))

    def test_clean_domains(self):
        self.assertEqual(common.clean_domains(" https://www.Perplexity.ai/search?q=1 \n*.example.org, foo.bar:8080\n"
                                              "example.org\nне сайт\nlocalhost\nпример.рф"),
                         ["perplexity.ai", "example.org", "foo.bar", "xn--e1afmkfd.xn--p1ai"])

    def test_preset_round_trip(self):
        d = {"proxies": [proxy(pw="пароль-secret", socks_host="82.1.2.3")], "routes": {"chatgpt": "p1"},
             "services": {"claude": False, "chatgpt": True}}
        path = Path(tempfile.mkdtemp()) / common.PRESET_FILE
        path.write_bytes(common.pack_preset(d))
        self.assertNotIn("secret".encode(), path.read_bytes())
        self.assertNotIn(b"82.1.2.3", path.read_bytes())
        self.assertEqual(common.load_preset(path), dict(d, listen_port=18080))
        self.assertIsNone(common.load_preset(path.with_name("missing.dat")))
        path.write_bytes(b"garbage")
        self.assertIsNone(common.load_preset(path))
        self.assertIsNone(common.load_preset(), "the source tree must never pick up a preset")


class BindUserTests(unittest.TestCase):
    """bind_user against a temporary Claude settings file and a fake Internet Options store."""

    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / ".claude" / "settings.json"
        binding.CLAUDE_SETTINGS = str(self.path)
        common.DATA.mkdir(parents=True, exist_ok=True)
        backup = common.DATA / "claude-code-env.json"
        if backup.exists():
            backup.unlink()
        common.CFG.clear()
        common.CFG.update(listen_port=18080)
        self.pac = [1, ""]
        for name, fn in (("system_pac", lambda: tuple(self.pac)),
                         ("set_system_pac", lambda flags, url: self.pac.__setitem__(slice(None), [flags, url]))):
            p = patch.object(binding, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def test_claude_only(self):
        self.assertEqual(binding.bind_user(18080), {})
        self.assertTrue(binding.claude_code_bound(18080))
        self.assertEqual(self.pac, [5, binding.pac_url(18080, common.pac_tag())])
        self.assertTrue(binding.browsers_bound(18080))

    def test_switching_services_rebinds(self):
        binding.bind_user(18080)
        first = self.pac[1]
        common.CFG["services"] = {"claude": True, "chatgpt": True}
        self.assertFalse(binding.browsers_bound(18080), "the old PAC address must not count as bound")
        self.assertEqual(binding.bind_user(18080), {})
        self.assertNotEqual(self.pac[1], first, "browsers would keep the old PAC file")
        self.assertTrue(binding.browsers_bound(18080))
        common.CFG["services"] = {"claude": False, "chatgpt": True}
        self.assertEqual(binding.bind_user(18080), {})
        self.assertFalse(binding.claude_code_bound(18080))
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8")), {})
        self.assertTrue(binding.browsers_bound(18080))
        common.CFG["services"] = {"claude": False, "chatgpt": False}
        self.assertEqual(binding.bind_user(18080), {})
        self.assertEqual(self.pac, [1, ""])

    def test_chatgpt_only_leaves_claude_settings_alone(self):
        common.CFG["services"] = {"claude": False, "chatgpt": True}
        self.assertEqual(binding.bind_user(18080), {})
        self.assertFalse(self.path.exists(), "a Claude settings file was created for a PC without Claude")
        self.path.parent.mkdir(parents=True)
        self.path.write_text("{not json", encoding="utf-8")
        self.assertEqual(binding.bind_user(18080), {}, "a broken Claude file is not this user's problem")

    def test_foreign_pac_is_kept(self):
        self.pac[:] = [5, "http://corp/proxy.pac"]
        self.assertIn("другой PAC", binding.bind_user(18080)["browser"])
        self.assertEqual(self.pac, [5, "http://corp/proxy.pac"])
        binding.unbind_browsers(18080)
        self.assertEqual(self.pac, [5, "http://corp/proxy.pac"])

    def test_version_2_address_is_replaced_and_removed(self):
        self.pac[:] = [5, "http://127.0.0.1:18080/proxy.pac"]
        self.assertEqual(binding.bind_user(18080), {})
        self.assertIn("?v=", self.pac[1])
        binding.unbind_browsers(18080)
        self.assertEqual(self.pac, [1, ""])


class SystemReadTests(unittest.TestCase):
    """Read-only checks against this Windows: adapter scan, firewall query, Internet Options, hosts."""

    def test_scan(self):
        d = bridge.scan()
        self.assertIsNotNone(d, "PowerShell scan failed")
        ips = {x["ip"]: x for x in d["ips"]}
        self.assertIn("127.0.0.1", ips)
        self.assertFalse(ips["127.0.0.1"]["hw"])
        self.assertTrue(any(x["hw"] for x in d["ips"]), "no hardware adapter found")
        self.assertIn("rule", d["fw"])
        self.assertIsInstance(d["leaks"], list)

    def test_firewall_rule_detection_matches_netsh(self):
        """Without admin rights the scan must see the rule exactly when netsh does."""
        import subprocess
        r = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=" + bridge.FW_RULE], capture_output=True)
        self.assertEqual(bridge.scan(leaks=False)["fw"]["rule"], r.returncode == 0)

    def test_system_pac_query(self):
        flags, url = binding.system_pac()
        self.assertTrue(flags & 1, "PROXY_TYPE_DIRECT is always set")
        self.assertIsInstance(url, str)

    def test_real_hosts_file_is_readable(self):
        real = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
        with patch.object(binding, "HOSTS", real):
            self.assertIsInstance(binding.hosts_block_present(), bool)
        self.assertTrue(os.path.isfile(real))


if __name__ == "__main__":
    unittest.main(verbosity=2)
