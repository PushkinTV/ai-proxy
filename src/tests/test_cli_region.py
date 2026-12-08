from pathlib import Path
import struct
import tempfile
import unittest

import isolate
import cli_region as cr


def executable():
    """Small synthetic PE/Go function table; never reaches real installations."""
    data = bytearray(b"\0"*8192)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", data, 0x84, 0x8664, 1)
    struct.pack_into("<H", data, 0x94, 0xf0)
    struct.pack_into("<Q", data, 0xb0, 0x140000000)
    section = 0x80+24+0xf0
    data[section:section+8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section+8, 0x800, 0x1000, 0x800, 0x400)
    header = 0xd00
    data[header:header+8] = bytes.fromhex("f1ffffff00000108")
    struct.pack_into("<8Q", data, header+8, 1, 1, 0, 0x48, 0x200, 0x210, 0x220, 0x300)
    data[header+0x48:header+0x48+len(cr.SYMBOL)] = cr.SYMBOL
    table = header+0x300
    struct.pack_into("<III", data, table, 0x200, 16, 0x500)
    struct.pack_into("<Ii", data, table+16, 0x200, 0)
    start = 0x600
    data[start-24:start] = b"\xcc"*24
    data[start:start+0x300] = b"\x90"*0x300
    again = start+0x50
    data[again:again+8] = bytes.fromhex("488b44246848ffc0")
    marker = start+0x100
    guard = marker-len(cr.GUARD)-4-len(cr.WORD)-4
    data[guard:guard+len(cr.GUARD)] = cr.GUARD
    struct.pack_into("<i", data, guard+len(cr.GUARD), again-(guard+len(cr.GUARD)+4))
    word = guard+len(cr.GUARD)+4
    data[word:word+len(cr.WORD)] = cr.WORD
    struct.pack_into("<i", data, marker-4, again-marker)
    data[marker:marker+len(cr.TIER)] = cr.TIER
    branch = marker+4
    struct.pack_into("<i", data, branch+2, again-(branch+6))
    site = branch+6
    data[site:site+len(cr.ORIGINAL)] = cr.ORIGINAL
    return data


class RegionGateTests(unittest.TestCase):
    def test_find_stock_gate_without_version_offsets(self):
        data = executable()
        result = cr.inspect_bytes(data)
        self.assertEqual(result["state"], "stock")
        self.assertEqual(result["site"], 0x70a)

    def test_payload_only_skips_unsupported_location_and_preserves_register_loads(self):
        result = cr.inspect_bytes(executable())
        p, site = result["payload"], result["site"]
        self.assertEqual(p[:6], bytes.fromhex("837a08030f84"))
        self.assertEqual(site+10+struct.unpack_from("<i", p, 6)[0], 0x650)
        self.assertEqual(p[10:20], bytes.fromhex("488b7210488b7a18eb05"))
        self.assertEqual(len(p), len(cr.ORIGINAL))

    def test_apply_backup_verify_and_idempotence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"agy.exe"
            original = bytes(executable())
            path.write_bytes(original)
            cr.apply(path)
            self.assertEqual(cr.inspect(path)["state"], "patched")
            backups = list(Path(tmp).glob("*.orig"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), original)
            patched = path.read_bytes()
            report = cr.inspect_bytes(patched)
            differences = [i for i, (a, b) in enumerate(zip(original, patched)) if a != b]
            self.assertTrue(all(report["site"] <= i < report["site"]+len(cr.ORIGINAL) for i in differences))
            cr.apply(path)
            self.assertEqual(path.read_bytes(), patched)
            self.assertEqual(len(list(Path(tmp).glob("*.orig"))), 1)

    def test_unknown_code_is_never_changed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"agy.exe"
            data = executable()
            data[0x70a] = 0x90
            path.write_bytes(data)
            self.assertEqual(cr.inspect(path)["state"], "unsupported")
            with self.assertRaises(RuntimeError):
                cr.apply(path)
            self.assertEqual(path.read_bytes(), bytes(data))
            self.assertFalse(list(Path(tmp).glob("*.orig")))

    def test_unknown_non_null_guard_fails_closed(self):
        data = executable()
        marker = 0x700
        guard = marker-len(cr.GUARD)-4-len(cr.WORD)-4
        data[guard] = 0x90
        self.assertEqual(cr.inspect_bytes(data)["state"], "unsupported")

    def test_corrupt_backup_prevents_write(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"agy.exe"
            data = bytes(executable())
            path.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            path.with_name(path.name+".region-"+digest[:16]+".orig").write_bytes(b"corrupt")
            with self.assertRaisesRegex(RuntimeError, "повреждена"):
                cr.apply(path)
            self.assertEqual(path.read_bytes(), data)

    def test_malformed_pe_fails_closed(self):
        for data in (b"", b"MZ", b"\0"*100):
            self.assertEqual(cr.inspect_bytes(data)["state"], "unsupported")


if __name__ == "__main__":
    unittest.main()
