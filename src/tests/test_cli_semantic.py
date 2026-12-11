import json
from pathlib import Path
import struct
import tempfile
import unittest

import isolate
import cli_semantic as sem

CASES = json.loads((Path(__file__).parent/'fixtures/semantic_x64.json').read_text())


def pe_image(case, namespace='google3/changed/package/'):
    b = bytearray(b'\0'*65536)
    b[:2] = b'MZ'
    struct.pack_into('<I',b,0x3c,0x80)
    b[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HH',b,0x84,0x8664,1)
    struct.pack_into('<H',b,0x94,0xf0)
    struct.pack_into('<Q',b,0xb0,0x140000000)
    section = 0x80+24+0xf0
    b[section:section+8] = b'.text\0\0\0'
    struct.pack_into('<IIII',b,section+8,0x3000,0x1000,0x3000,0x400)
    raw = bytes.fromhex(case['code'])
    b[0x600:0x600+len(raw)] = raw
    header = 0x5000
    names = ([(case['symbols']['fixture'],namespace+'authclient.(*PersonalAuthValidator).Validate'),
              (case['symbols']['auth_getter'],namespace+'proto.(*AuthResult).GetHasValidAuth'),
              (case['symbols']['validate_stub'],namespace+'authclient.ValidateAndOnboardAccount')]
             if case['kind'] == 'primary' else [(case['symbols']['fixture'],namespace+'authclient.checkFreeTierEligibility'),
             (case['symbols']['reason_getter'],namespace+'proto.(*IneligibleTier).GetReasonCode'),
             (case['symbols']['message_getter'],namespace+'proto.(*IneligibleTier).GetReasonMessage'),
             (case['symbols']['tier_getter'],namespace+'proto.(*IneligibleTier).GetTierId')])
    names.sort()
    b[header:header+8] = bytes.fromhex('f1ffffff00000108')
    struct.pack_into('<8Q',b,header+8,len(names),1,0,0x48,0x1000,0x1100,0x1200,0x2000)
    cursor = 0x48
    table = header+0x2000
    for n,(offset,name) in enumerate(names):
        text = name.encode()+b'\0'
        b[header+cursor:header+cursor+len(text)] = text
        meta = 0x100+n*16
        struct.pack_into('<II',b,table+n*8,0x200+offset,meta)
        struct.pack_into('<Ii',b,table+meta,0x200+offset,cursor-0x48)
        cursor += len(text)
    struct.pack_into('<I',b,table+len(names)*8,0x200+case['symbols']['all_end'])
    return b


class SemanticTests(unittest.TestCase):
    def test_compiler_variants_from_independent_assembler(self):
        for case in CASES:
            with self.subTest(case=case['name']):
                data = pe_image(case)
                inspect = sem.inspect_primary if case['kind'] == 'primary' else sem.inspect
                if not case['accepted']:
                    with self.assertRaises(ValueError):
                        inspect(data)
                    continue
                report = inspect(data)
                self.assertEqual(report['state'],'stock')
                field = 'bool_offset' if case['kind'] == 'primary' else 'reason_offset'
                self.assertEqual(report[field],case['config']['fields'][0])
                self.assertIn('dataflow',report['recipe'])
                at,payload = report['site'],report['payload']
                original = bytes(data)
                data[at:at+len(payload)] = payload
                self.assertEqual(len(data),len(original))
                result = inspect(data)
                self.assertEqual(result['state'],'patched')
                self.assertEqual(result['payload'],payload)
                self.assertEqual(data[:at],original[:at])
                self.assertEqual(data[at+len(payload):],original[at+len(payload):])

    def test_primary_backup_and_idempotence(self):
        import cli_region
        case = next(c for c in CASES if c['kind'] == 'primary' and c['accepted'])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'agy.exe'
            original = bytes(pe_image(case))
            path.write_bytes(original)
            cli_region.apply_primary(path)
            self.assertEqual(cli_region.inspect_primary(path)['state'],'patched')
            self.assertEqual(next(Path(tmp).glob('*.auth-*.orig')).read_bytes(),original)
            patched = path.read_bytes()
            cli_region.apply_primary(path)
            self.assertEqual(path.read_bytes(),patched)

    def test_incomplete_or_corrupt_code_is_rejected(self):
        case = CASES[0]
        for prefix in (b'',b'MZ',b'\0'*100):
            with self.assertRaises((ValueError,struct.error)):
                sem.inspect(prefix)
        data = pe_image(case)
        a,b = sem.GoImage(data).functions(['authclient.checkFreeTierEligibility'])['authclient.checkFreeTierEligibility']
        data[a:a+2] = b'\x0f\xff'
        with self.assertRaises(ValueError):
            sem.inspect(data)

    def test_tampered_region_code_is_not_patched(self):
        for case in (CASES[0],CASES[18]):
            with self.subTest(kind=case['kind']):
                data = pe_image(case)
                r = sem.inspect(data)
                data[r['site']:r['site']+len(r['payload'])] = r['payload']
                # The first instruction is CMP dword [receiver+field],3.
                decoded = sem.disassemble(data,r['site'],r['site']+len(r['payload']))
                cmp = decoded[0]
                data[cmp.address+cmp.imm_offset] = 5
                with self.assertRaises(ValueError):
                    sem.inspect(data)
