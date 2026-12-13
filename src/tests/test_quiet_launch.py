import asyncio
from importlib.machinery import SourceFileLoader
from pathlib import Path
import queue
import sys
import unittest
from unittest.mock import patch

import isolate
import bridge

app = SourceFileLoader('quiet_launch_app', str(Path(__file__).parents[1]/'app.pyw')).load_module()


class RunningProbeTests(unittest.IsolatedAsyncioTestCase):
    async def probe(self, handler, **kwargs):
        async with await asyncio.start_server(handler, '127.0.0.1', 0) as server:
            port = server.sockets[0].getsockname()[1]
            return await asyncio.to_thread(app.poke_running, port, **kwargs)

    async def test_quiet_probe_identifies_proxy_without_requesting_window(self):
        requests = queue.Queue()
        with patch.object(bridge.STATE, 'ui_queue', requests), \
             patch.object(bridge, 'manual_system_proxy', return_value=(0, '', '')):
            self.assertTrue(await self.probe(bridge.handle, show=False))
            self.assertTrue(requests.empty())

    async def test_normal_second_launch_still_requests_window(self):
        requests = queue.Queue()
        with patch.object(bridge.STATE, 'ui_queue', requests):
            self.assertTrue(await self.probe(bridge.handle))
            self.assertEqual(requests.get_nowait(), 'show')
            self.assertTrue(requests.empty())

    async def test_foreign_http_server_is_not_accepted_as_proxy(self):
        async def foreign(reader, writer):
            await reader.readuntil(b'\r\n\r\n')
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')
            await writer.drain()
            writer.close()
            await writer.wait_closed()
        self.assertFalse(await self.probe(foreign, show=False))


class AntigravityLaunchTests(unittest.TestCase):
    def test_antigravity_checks_proxy_quietly_and_launches_editor(self):
        cfg = {'listen_port': 18080, 'services': {'google': True},
               'proxies': [{'id': 'test-proxy'}], 'routes': {'google': 'test-proxy'}}
        with patch.object(sys, 'argv', ['ClaudeProxy.exe', '--antigravity']), \
             patch.object(app.install, 'is_installed_copy', return_value=True), \
             patch.object(app, 'load_config', return_value=cfg), \
             patch.object(app, 'poke_running', return_value=True) as probe, \
             patch.object(app.antigravity, 'unproxied_running', return_value=False), \
             patch.object(app.antigravity, 'launch') as launch, \
             patch.object(app, 'hidden_root', side_effect=AssertionError('unexpected UI')):
            app.main()
        probe.assert_called_once_with(18080, show=False)
        launch.assert_called_once_with(18083, restart_if_unproxied=False)
