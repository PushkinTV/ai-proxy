# -*- coding: utf-8 -*-
"""Extra Windows agy region gate (validated on CLI 1.5.25).

agpatch 1.2.0 handles PersonalAuthValidator.Validate. New agy also calls
checkFreeTierEligibility during onboarding. Ignore only a free-tier entry with
reason code 3 (UNSUPPORTED_LOCATION); all other entries and errors retain their
original control flow. Find the Go function by name, never by a version's offset.
Fail closed if its exact code shape and non-null guards no longer match.
"""
import mmap
from pathlib import Path
import struct

SYMBOL = b"google3/third_party/jetski/language_server/auth_client/authclient.checkFreeTierEligibility\0"
ORIGINAL = bytes.fromhex("4885d2740a488b7210488b7a18eb0abf00000000be00000000")
TIER = bytes.fromhex("807e08720f85")
GUARD = bytes.fromhex("4885d2740a488b7220488b7a28eb0431ff31f64883ff090f85")
WORD = bytes.fromhex("48bf667265652d7469650f1f0048393e0f85")


def _function(data):
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    if data[:2] != b"MZ" or data[pe:pe+4] != b"PE\0\0":
        raise ValueError("not PE")
    if struct.unpack_from("<H", data, pe+4)[0] != 0x8664:
        raise ValueError("not x64")
    nsec = struct.unpack_from("<H", data, pe+6)[0]
    opts = struct.unpack_from("<H", data, pe+20)[0]
    base = struct.unpack_from("<Q", data, pe+48)[0]
    sections = []
    for i in range(nsec):
        pos = pe+24+opts+i*40
        name = data[pos:pos+8].rstrip(b"\0")
        vs, va, rs, raw = struct.unpack_from("<IIII", data, pos+8)
        sections.append((name, va, vs, raw, rs))
    text_section = next(s for s in sections if s[0] == b".text")
    header = data.find(bytes.fromhex("f1ffffff00000108"))
    if header < 0:
        raise ValueError("no Go function table")
    nfunc, _, text, names, cu, _, _, pcln = struct.unpack_from("<8Q", data, header+8)
    if not 0 < nfunc < 2_000_000 or header+pcln+nfunc*8+4 > len(data):
        raise ValueError("invalid Go function table")
    name_pos = data.find(SYMBOL, header+names, header+cu)
    if name_pos < 0:
        raise ValueError("unknown CLI region gate")
    name_offset = name_pos-(header+names)
    text = text or base+text_section[1]
    table = header+pcln

    def file_offset(entry):
        rva = text+entry-base
        if not text_section[1] <= rva < text_section[1]+text_section[4]:
            raise ValueError("function outside .text")
        return text_section[3]+rva-text_section[1]

    found = []
    for i in range(nfunc):
        entry, off = struct.unpack_from("<II", data, table+i*8)
        name = struct.unpack_from("<i", data, table+off+4)[0]
        if name == name_offset:
            end_entry = struct.unpack_from("<I", data, table+(i+1)*8)[0]
            found.append((file_offset(entry), file_offset(end_entry)))
    if len(found) != 1:
        raise ValueError("ambiguous CLI region gate")
    start, end = found[0]
    if not 128 < end-start < 4096:
        raise ValueError("unknown CLI region gate shape")
    return start, end


def _payload(site, again):
    # The validated 'free-tier' string checks already prove rdx is non-null:
    # a nil entry has string length zero and branches back to the loop.
    # Reuse the redundant nil-getter block IN PLACE (no trampoline outside
    # Go stack/GC metadata). Non-region paths keep the same registers and ZF=0.
    return (bytes.fromhex("837a08030f84") + struct.pack("<i", again-(site+10)) +
            bytes.fromhex("488b7210488b7a18eb05") + b"\x90"*5)


def inspect_bytes(data):
    try:
        start, end = _function(data)
        code = data[start:end]
        marker = code.find(TIER)
        if marker < 0 or code.find(TIER, marker+1) >= 0:
            raise ValueError("unknown tier test")
        # JNE after comparing the last byte of 'free-tier' leads to the
        # original loop's next-entry block. Validate that destination too.
        branch = start+marker+4
        again = branch+6+struct.unpack_from("<i", data, branch+2)[0]
        if not start <= again < end or data[again:again+8] != bytes.fromhex("488b44246848ffc0"):
            raise ValueError("unknown tier loop")
        guard = start+marker-len(GUARD)-4-len(WORD)-4
        word = guard+len(GUARD)+4
        if (data[guard:guard+len(GUARD)] != GUARD or data[word:word+len(WORD)] != WORD or
                guard+len(GUARD)+4+struct.unpack_from("<i", data, guard+len(GUARD))[0] != again or
                start+marker+struct.unpack_from("<i", data, start+marker-4)[0] != again):
            raise ValueError("unknown non-null/free-tier guard")
        site = branch+6
        payload = _payload(site, again)
        if data[site:site+len(ORIGINAL)] == ORIGINAL:
            state = "stock"
        elif data[site:site+len(payload)] == payload:
            state = "patched"
        else:
            raise ValueError("unknown CLI gate instructions")
        return {"state": state, "site": site, "payload": payload}
    except (ValueError, StopIteration, IndexError, struct.error, OverflowError) as e:
        return {"state": "unsupported", "error": str(e)}


def inspect(path):
    with Path(path).open("rb") as f:
        if not f.seek(0, 2):
            return {"state": "unsupported", "error": "empty executable"}
        f.seek(0)
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            return inspect_bytes(data)


def apply(path):
    path = Path(path)
    # Opening for write must succeed before creating or trusting a backup:
    # a running Windows executable is locked and remains untouched.
    with path.open("r+b") as f:
        data = f.read()
        report = inspect_bytes(data)
        if report["state"] == "patched":
            return
        if report["state"] != "stock":
            raise RuntimeError("Дополнительная проверка CLI не поддерживается: " + report.get("error", ""))
        import hashlib
        digest = hashlib.sha256(data).hexdigest()
        backup = path.with_name(path.name+".region-"+digest[:16]+".orig")
        if backup.exists():
            if hashlib.sha256(backup.read_bytes()).hexdigest() != digest:
                raise RuntimeError("Резервная копия CLI повреждена. Файл не изменён.")
        else:
            with backup.open("xb") as saved:
                saved.write(data)
                saved.flush()
        try:
            f.seek(report["site"])
            f.write(report["payload"])
            f.flush()
            f.seek(0)
            if inspect_bytes(f.read())["state"] != "patched":
                raise RuntimeError("Повторная проверка CLI не прошла")
        except Exception:
            f.seek(0)
            f.write(data)
            f.truncate()
            f.flush()
            raise
