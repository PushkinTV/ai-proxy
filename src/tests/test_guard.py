import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import isolate
import antigravity
import binding
import common
import install
import protected_browser


class ProtectedBrowserTests(unittest.TestCase):
    def test_private_profile_is_prepared_before_chrome_starts(self):
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            protected_browser.prepare_profile(profile)
            prefs = profile / 'Default' / 'Preferences'
            settings = json.loads(prefs.read_text())
            self.assertEqual(settings['webrtc']['ip_handling_policy'], 'disable_non_proxied_udp')
            settings['custom'] = 42
            prefs.write_text(json.dumps(settings))
            protected_browser.prepare_profile(profile)
            self.assertEqual(json.loads(prefs.read_text()), settings)
            settings['webrtc'].clear()
            prefs.write_text(json.dumps(settings))
            with self.assertRaises(ValueError):
                protected_browser.prepare_profile(profile)
            self.assertEqual(json.loads(prefs.read_text()), settings)

    def test_existing_profile_without_preferences_stays_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / 'Local State').write_text('{}')
            with self.assertRaises(ValueError):
                protected_browser.prepare_profile(folder)

    def test_shortcut_uses_configured_port_and_separate_profile(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(protected_browser, 'DATA', Path(tmp)), \
                patch.object(protected_browser, 'find_chrome', return_value=Path('chrome.exe')), \
                patch.object(protected_browser.subprocess, 'Popen') as popen:
            protected_browser.launch(19381)
            args = popen.call_args.args[0]
            self.assertIn('--proxy-server=http://127.0.0.1:19381',args)
            self.assertIn('--proxy-bypass-list=<-loopback>',args)
            self.assertIn('--disable-quic',args)
            self.assertIn('--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',args)
            self.assertTrue((Path(tmp)/'protected-chrome-19381/Default/Preferences').is_file())

    def test_claude_browser_reuses_existing_claude_us_profile(self):
        with tempfile.TemporaryDirectory() as root_tmp:
            data_dir = Path(root_tmp) / 'ClaudeProxy'
            legacy = Path(root_tmp) / 'ClaudeProxy-browser'
            protected_browser.prepare_profile(legacy)
            with patch.object(protected_browser, 'DATA', data_dir), \
                    patch.object(protected_browser, 'find_chrome', return_value=Path('chrome.exe')), \
                    patch.object(protected_browser.subprocess, 'Popen') as popen:
                protected_browser.launch(18080)
                args = popen.call_args.args[0]
                self.assertIn('--user-data-dir=' + str(legacy), args)
                self.assertFalse((data_dir / 'protected-chrome-18080').exists())

    def test_all_four_urls_and_widget_domain_use_claude_port(self):
        from urllib.parse import urlsplit
        urls = ('https://api.anthropic.com/api/event_logging/v2/batch',
                'https://api.anthropic.com/api/claude_code/metrics',
                'https://http-intake.logs.us5.datadoghq.com/api/v2/logs',
                'https://browser-intake-us5-datadoghq.com/api/v2/logs',
                'https://widget.claudemcpcontent.com')
        routes=common.active_map({'listen_port':19811,'services':{'claude':True,'custom':False,'chatgpt':True}})
        for url in urls:
            host=urlsplit(url).hostname
            self.assertEqual(next((port for domain,port in routes.items() if host==domain or host.endswith('.'+domain)),None),19811,url)

    def test_uninstall_finds_partial_guard(self):
        fw={'fw':{'rule':False,'guard':{'owned':True,'ready':False}}}
        with patch.object(binding,'scan',return_value=fw), patch.object(binding,'policy_bound',return_value=False), \
                patch.object(binding,'hosts_block_present',return_value=False):
            self.assertEqual(binding.admin_parts_present(19811),{'claude':False})

    def test_shortcut_round_trip_in_temporary_start_menu(self):
        # Exercise the actual Windows shortcut API using a private Programs folder.
        with tempfile.TemporaryDirectory() as tmp:
            original = install._shell
            def shell(script, **env):
                return original(script.replace("[Environment]::GetFolderPath('Programs')", "$env:CP_TEST_MENU"), CP_TEST_MENU=tmp, **env)
            link = Path(tmp)/protected_browser.SHORTCUT
            with patch.object(install,'is_installed_copy',return_value=True), patch.object(install,'_shell',side_effect=shell):
                install.protected_shortcut(True)
                self.assertTrue(link.is_file())
                install.protected_shortcut(True)
                install.protected_shortcut(False)
                self.assertFalse(link.exists())

    def test_google_service_routes_ai_and_auth_without_youtube_or_drive(self):
        from urllib.parse import urlsplit
        cfg = {'listen_port': 18080, 'services': {'claude': False, 'chatgpt': False, 'google': True, 'custom': False}}
        routes = common.active_map(cfg)
        self.assertEqual(common.service_port('google', cfg), 18083)
        self.assertEqual(common.service_port('custom', cfg), 18082)
        def matched_port(url):
            host = urlsplit(url).hostname
            return next((port for domain, port in routes.items() if host == domain or host.endswith('.' + domain)), None)
        for url in (
            'https://antigravity.google/',
            'https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist',
            'https://generativelanguage.googleapis.com/v1beta/models',
            'https://gemini.google.com/app',
            'https://aistudio.google.com/welcome',
            'https://accounts.google.com/ServiceLogin',
            'https://oauth2.googleapis.com/token',
        ):
            self.assertEqual(matched_port(url), 18083, url)
        for bypassed in (
            'https://www.youtube.com/watch?v=1',
            'https://rr1---sn.googlevideo.com/videoplayback',
            'https://drive.google.com/drive/my-drive',
            'https://docs.google.com/document/u/0/',
        ):
            self.assertIsNone(matched_port(bypassed), bypassed)

    def test_google_browser_and_antigravity_launchers(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(protected_browser, 'DATA', Path(tmp)), \
                patch.object(protected_browser, 'find_chrome', return_value=Path('chrome.exe')), \
                patch.object(protected_browser.subprocess, 'Popen') as popen:
            protected_browser.launch(18083, url=protected_browser.GOOGLE_URLS, bypass='127.0.0.1;localhost;[::1]')
            args = popen.call_args.args[0]
            self.assertIn('--proxy-server=http://127.0.0.1:18083', args)
            self.assertIn('--proxy-bypass-list=127.0.0.1;localhost;[::1]', args)
            self.assertIn('--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost', args)
            self.assertIn('--disable-quic', args)
            self.assertIn('https://gemini.google.com/', args)
            self.assertIn('https://aistudio.google.com/apps', args)
            self.assertTrue((Path(tmp) / 'protected-chrome-18083/Default/Preferences').is_file())
        with patch.object(antigravity, 'find_antigravity', return_value=Path(r'C:\fake\Antigravity.exe')), \
                patch.object(antigravity.subprocess, 'Popen') as popen:
            antigravity.launch(18083)
            args = popen.call_args.args[0]
            env = popen.call_args.kwargs['env']
            self.assertIn('--proxy-server=http://127.0.0.1:18083', args)
            self.assertIn('--proxy-bypass-list=127.0.0.1;localhost;[::1];<local>', args)
            self.assertNotIn('--proxy-bypass-list=<-loopback>', args)
            self.assertIn('--disable-quic', args)
            self.assertEqual(env['HTTPS_PROXY'], 'http://127.0.0.1:18083')
            self.assertEqual(env['HTTP_PROXY'], 'http://127.0.0.1:18083')
            self.assertEqual(env['NO_PROXY'], 'localhost,127.0.0.1,::1')

    def test_uninstall_finds_google_guard(self):
        fw = {'fw': {'rule': False, 'guard': {'owned': False, 'ready': True}, 'google_guard': {'owned': True, 'ready': True}}}
        with patch.object(binding, 'scan', return_value=fw), patch.object(binding, 'policy_bound', return_value=False), \
                patch.object(binding, 'hosts_block_present', return_value=False):
            self.assertEqual(binding.admin_parts_present(19811), {'google': False})

    def test_google_shortcuts_round_trip_in_temp_folders(self):
        with tempfile.TemporaryDirectory() as tmp:
            menu = Path(tmp) / 'menu'
            desk = Path(tmp) / 'desk'
            fake_ag = Path(tmp) / 'Antigravity.exe'
            menu.mkdir()
            desk.mkdir()
            fake_ag.write_bytes(b'')
            original = install._shell
            def shell(script, **env):
                patched = (script.replace("[Environment]::GetFolderPath('Programs')", "$env:CP_TEST_MENU")
                                 .replace("[Environment]::GetFolderPath('Desktop')", "$env:CP_TEST_DESK"))
                return original(patched, CP_TEST_MENU=str(menu), CP_TEST_DESK=str(desk), **env)
            with patch.object(install, 'is_installed_copy', return_value=True), \
                    patch.object(install, '_shell', side_effect=shell), \
                    patch.object(antigravity, 'find_antigravity', return_value=fake_ag):
                install.google_shortcuts(True)
                self.assertTrue((menu / protected_browser.GOOGLE_SHORTCUT).is_file())
                self.assertTrue((menu / 'Antigravity.lnk').is_file())
                self.assertFalse((desk / 'Antigravity.lnk').exists())
                self.assertTrue(install.google_shortcuts_bound())
                install.google_shortcuts(False)
                self.assertTrue((menu / protected_browser.GOOGLE_SHORTCUT).is_file())
                # The Start entry stays in place; an absent Desktop entry stays absent.
                self.assertTrue((menu / 'Antigravity.lnk').is_file())
                self.assertFalse((desk / 'Antigravity.lnk').exists())
                self.assertFalse(install.google_shortcuts_bound())
                install.remove_google_browser_shortcut()
                self.assertFalse((menu / protected_browser.GOOGLE_SHORTCUT).exists())


class GoogleShortcutLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.menu, self.desk = self.root/'menu', self.root/'desk'
        self.menu.mkdir()
        self.desk.mkdir()
        self.ag = self.root/'Antigravity.exe'
        self.ag.write_bytes(b'')
        self.shell = install._shell

        def redirected(script, **env):
            script = (script.replace("[Environment]::GetFolderPath('Programs')", "$env:CP_TEST_MENU")
                            .replace("[Environment]::GetFolderPath('Desktop')", "$env:CP_TEST_DESK"))
            return self.shell(script, CP_TEST_MENU=str(self.menu), CP_TEST_DESK=str(self.desk), **env)

        for mocker in (patch.object(install, '_shell', side_effect=redirected),
                       patch.object(install, 'is_installed_copy', return_value=True),
                       patch.object(antigravity, 'find_antigravity', return_value=self.ag)):
            mocker.start()
            self.addCleanup(mocker.stop)

    def make_desktop_link(self, target):
        r = self.shell("$w = New-Object -ComObject WScript.Shell; "
                       "$l = $w.CreateShortcut($env:CP_LINK); $l.TargetPath=$env:CP_TARGET; $l.Save()",
                       CP_LINK=str(self.desk/'Antigravity.lnk'), CP_TARGET=str(target))
        self.assertEqual(r.returncode, 0)

    def test_existing_desktop_link_updates_but_deleted_one_is_not_recreated(self):
        self.make_desktop_link(self.ag)
        install.google_shortcuts(True)
        self.assertTrue(install.google_shortcuts_bound())
        r = self.shell("$w = New-Object -ComObject WScript.Shell; "
                       "$l=$w.CreateShortcut($env:CP_LINK); $l.TargetPath; $l.Arguments",
                       CP_LINK=str(self.desk/'Antigravity.lnk'))
        self.assertIn('--antigravity', r.stdout.decode('utf-8', 'replace'))
        start_path = self.menu/'Antigravity.lnk'
        self.assertTrue(start_path.exists())
        (self.desk/'Antigravity.lnk').unlink()
        self.assertTrue(install.google_shortcuts_bound())
        install.google_shortcuts(True)
        self.assertFalse((self.desk/'Antigravity.lnk').exists())
        self.assertTrue(start_path.exists())
        self.assertTrue(install.google_shortcuts_bound())

    def test_unrelated_desktop_shortcut_is_not_a_binding_error(self):
        other = self.root/'Other.exe'
        other.write_bytes(b'')
        self.make_desktop_link(other)
        before = (self.desk/'Antigravity.lnk').read_bytes()
        install.google_shortcuts(True)
        self.assertTrue(install.google_shortcuts_bound())
        self.assertEqual((self.desk/'Antigravity.lnk').read_bytes(), before)
