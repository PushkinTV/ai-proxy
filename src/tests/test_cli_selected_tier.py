from pathlib import Path
import struct
import tempfile
import unittest

import isolate
import cli_region as cr
from test_cli_region import executable


def selected_executable():
    data = executable()
    # Keep the PE/Go headers, replace only the synthetic function's code/size.
    struct.pack_into('<I', data, 0x1000+8, 0x700)
    start, end = 0x600, 0xb00
    data[start:end] = b'\x90'*(end-start)
    data[start+0x12:start+0x1d] = bytes.fromhex('554889e54881ec10010000')
    guard, site, nil_return, error = 0x700, 0x800, 0x900, 0x920
    data[guard:guard+17] = (bytes.fromhex('4885d20f84') +
                           struct.pack('<i', nil_return-(guard+9)) +
                           bytes.fromhex('48899424a0000000'))
    data[site-8:site] = bytes.fromhex('488bb424a0000000')
    data[site:site+24] = (cr.SELECTED_STOCK + struct.pack('<i', error-(site+16)) +
                         bytes.fromhex('488bb42420010000'))
    data[site+24:site+27] = bytes.fromhex('4885f6')
    data[nil_return:nil_return+4] = bytes.fromhex('31c0c9c3')
    data[error:error+6] = bytes.fromhex('31f631ffeb0a')
    return data


class SelectedTierTests(unittest.TestCase):
    def test_new_recipe_recognized_by_function_and_code_shape(self):
        report = cr.inspect_bytes(selected_executable())
        self.assertEqual(report['state'], 'stock')
        self.assertEqual(report['recipe'], 'selected-tier-1.5.28')
        self.assertEqual(report['site'], 0x800)

    def test_only_location_code_returns_nil(self):
        report = cr.inspect_bytes(selected_executable())
        p, site = report['payload'], report['site']
        self.assertEqual(len(p), 24)
        self.assertEqual(p[:6], bytes.fromhex('837e08030f84'))
        self.assertEqual(site+10+struct.unpack_from('<i', p, 6)[0], 0x900)
        self.assertEqual(p[10:16], bytes.fromhex('837e08000f85'))
        self.assertEqual(site+20+struct.unpack_from('<i', p, 16)[0], 0x920)
        self.assertEqual(p[20:], bytes.fromhex('488b7510'))
        # Model the two comparisons/branches for every declared reason code.
        for reason in range(14):
            target = 0x900 if reason == p[3] else (0x920 if reason != p[13] else site+24)
            self.assertEqual(target, 0x900 if reason == 3 else site+24 if reason == 0 else 0x920)

    def test_apply_is_idempotent_and_preserves_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'agy.exe'
            original = bytes(selected_executable())
            path.write_bytes(original)
            cr.apply(path)
            patched = path.read_bytes()
            self.assertEqual(cr.inspect(path)['state'], 'patched')
            self.assertTrue(all(0x800 <= i < 0x818 for i,(a,b) in enumerate(zip(original,patched)) if a != b))
            saved = list(Path(tmp).glob('*.orig'))
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0].read_bytes(), original)
            cr.apply(path)
            self.assertEqual(path.read_bytes(), patched)

    def test_unknown_frame_pointer_storage_and_targets_fail_closed(self):
        for offset in (0x61b, 0x70e, 0x7fa, 0x818, 0x900, 0x920):
            data = selected_executable()
            data[offset] ^= 0x01
            self.assertEqual(cr.inspect_bytes(data)['state'], 'unsupported', hex(offset))

    def test_edited_payload_is_not_recognized_as_patched(self):
        data = selected_executable()
        p = cr.inspect_bytes(data)['payload']
        data[0x800:0x818] = p
        data[0x803] = 5
        self.assertEqual(cr.inspect_bytes(data)['state'], 'unsupported')
