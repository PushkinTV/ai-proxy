from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import isolate
import install


class LauncherInstallTests(unittest.TestCase):
    def test_bundled_cli_launcher_is_refreshed_with_correct_emergency_shortcut(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundled, data = root/'bundle', root/'data'
            bundled.mkdir()
            data.mkdir()
            (bundled/'emergency_unbind.cmd').write_bytes(b'emergency')
            (bundled/'agy_proxy.ps1').write_bytes(b'launcher v1')
            with patch.object(install, 'is_installed_copy', return_value=True), \
                    patch.object(install, 'DATA', data), \
                    patch.object(sys, '_MEIPASS', str(bundled), create=True), \
                    patch.object(install, '_shell') as shell:
                install.install_emergency()
                self.assertEqual((data/'agy-proxy.ps1').read_bytes(), b'launcher v1')
                self.assertEqual((data/install.EMERGENCY_NAME).read_bytes(), b'emergency')
                self.assertEqual(shell.call_args.kwargs['CP_TARGET'], str(data/install.EMERGENCY_NAME))
                (bundled/'agy_proxy.ps1').write_bytes(b'launcher v2')
                install.install_emergency()
                self.assertEqual((data/'agy-proxy.ps1').read_bytes(), b'launcher v2')
