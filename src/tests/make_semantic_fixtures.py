"""Regenerate the public synthetic corpus using GNU as, independently of our encoder.

No installed agy binaries, accounts or credentials are used or included.
"""
import json
from pathlib import Path
import subprocess
import tempfile

BIN = Path(r'C:\msys64\ucrt64\bin')


def shorter(r):
    return r+'d' if r[1:].isdigit() else 'e'+r[1:]


def assembly(kind, c):
    t,s,l,w = c['tier_reg'],c['source_reg'],c['len_reg'],c['word_reg']
    reason,msg,tid = c['fields']
    frame,slot = c['frame'],c['slot']
    n = lambda count: f'.rept {count}\nnop\n.endr\n'
    out = '.intel_syntax noprefix\n.text\n.globl fixture\nfixture:\n'+n(c['leading'])
    out += f'push rbp\nmov rbp,rsp\nsub rsp,{frame}\n'
    if kind == 'primary':
        out += 'call .Lvalidate\ntest rbx,rbx\njne .Ldone\n'
        out += f'cmp BYTE PTR [rax+{reason}],0\n'+n(c['padding'])+'je .Ldone\n'
        if c.get('flags_used'):
            out += 'jne .Ldone\n'
        out += f'mov rdx,QWORD PTR [rsp+{slot}]\ncmp edx,0\njne .Ldone\n'
        out += '.Ldone:\nleave\nret\n'+n(140)
    elif kind == 'selected':
        if c.get('unsafe_entry'):
            out += 'test rax,rax\njne .Linside\n'
        out += f'test {s},{s}\nje .Lnil\nmov QWORD PTR [rsp+{slot}],{s}\n'
        out += n(c['middle'])
        out += f'mov {t},QWORD PTR [rsp+{slot+c.get("slot_delta",0)}]\n'
        out += f'cmp DWORD PTR [{t}+{reason+c.get("reason_delta",0)}],0\n.Linside:\n'
        out += n(c['padding'])
        out += f'jne .Lerror\nmov {t},QWORD PTR [rsp+{frame+16}]\n'
        out += n(c['trailing'])
        out += f'test {t},{t}\nje .Lcontinuation\n'
        out += n(c['distance'])
        out += '.Lerror:\nxor esi,esi\nxor edi,edi\njmp .Lcontinuation\n'
        out += '.Lcontinuation:\nmov eax,1\nleave\nret\n.Lnil:\nxor eax,eax\nleave\nret\n'
    else:
        out += '.Lloop:\ninc rcx\ncmp rcx,r11\njge .Lnil\n'
        out += f'test {t},{t}\nje .Lempty_id\nmov {s},QWORD PTR [{t}+{tid}]\n'
        out += n(c['middle'])
        out += f'mov {l},QWORD PTR [{t}+{tid+8}]\njmp .Llength\n'
        out += f'.Lempty_id:\nxor {shorter(l)},{shorter(l)}\nxor {shorter(s)},{shorter(s)}\n'
        out += f'.Llength:\ncmp {l},9\njne .Lloop\nmovabs {w},0x6569742d65657266\n'
        out += n(c['padding'])
        out += f'cmp QWORD PTR [{s}],{w}\njne .Lloop\ncmp BYTE PTR [{s}+8],114\njne .Lloop\n'
        out += f'test {t},{t}\nje .Lempty_message\nmov {s},QWORD PTR [{t}+{msg}]\n'
        out += n(c['trailing'])
        out += f'mov {l},QWORD PTR [{t}+{msg+8}]\njmp .Ljoin\n'
        out += f'.Lempty_message:\nmov {shorter(l)},0\nmov {shorter(s)},0\n'
        out += '.Ljoin:\nje .Lnil\nmov eax,1\nleave\nret\n.Lnil:\nxor eax,eax\nleave\nret\n'
    out += '.rept 140\nnop\n.endr\n'
    if kind == 'primary':
        out += f'.p2align 5\n.globl auth_getter\nauth_getter:\ntest rax,rax\nje .Lauth_zero\nmovzx eax,BYTE PTR [rax+{reason}]\nret\n.Lauth_zero:\nxor eax,eax\nret\n'
        out += '.p2align 5\n.globl validate_stub\nvalidate_stub:\n.Lvalidate:\nret\n'
    for name,offset,is_string in ([] if kind == 'primary' else [('reason_getter',reason,False),('message_getter',msg,True),('tier_getter',tid,True)]):
        out += f'.p2align 5\n.globl {name}\n{name}:\ntest rax,rax\nje .Lzero_{name}\n'
        out += (f'mov rcx,QWORD PTR [rax+{offset}]\nmov rbx,QWORD PTR [rax+{offset+8}]\nmov rax,rcx\n'
                if is_string else f'mov eax,DWORD PTR [rax+{offset}]\n')
        out += f'ret\n.Lzero_{name}:\nxor eax,eax\n'+('xor ebx,ebx\n' if is_string else '')+'ret\n'
    out += '.p2align 5\n.globl all_end\nall_end:\n.byte 0xcc\n'
    return out


def make():
    cases = []
    for kind in ('selected','legacy'):
        regs = [('rsi','rdx','rdi','r10'),('r9','r8','r12','rbx'),('r12','r10','r9','r8')]
        for k in range(18):
            tier,source,length,word = regs[k%len(regs)]
            cfg = dict(tier_reg=tier,source_reg=source,len_reg=length,word_reg=word,
                       fields=[8,16,32] if k%2 == 0 else [24,32,48],
                       frame=[0x90,0x110,0x180][k%3],slot=[32,64,96][k%3],
                       leading=k%7,middle=k%4,padding=6+k%7,trailing=k%3,distance=[0,96,220][k%3])
            cases.append({'name':f'{kind}_{k}','kind':kind,'config':cfg,'accepted':True})
    for name,changes in [('insufficient_space',dict(padding=0,trailing=0,distance=0)),
                         ('bypassed_guard',dict(unsafe_entry=True)),
                         ('wrong_slot',dict(slot_delta=8)),
                         ('wrong_field',dict(reason_delta=4))]:
        cfg = dict(cases[0]['config'],**changes)
        cases.append({'name':name,'kind':'selected','config':cfg,'accepted':False})
    for k in range(10):
        cfg = dict(cases[k]['config'])
        cases.append({'name':f'primary_{k}','kind':'primary','config':cfg,'accepted':True})
    cases.append({'name':'live_flags','kind':'primary','config':dict(cases[0]['config'],flags_used=True),'accepted':False})
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for case in cases:
            source = assembly(case['kind'],case['config'])
            (tmp/'f.s').write_text(source,encoding='ascii')
            subprocess.run([str(BIN/'as.exe'),'--64','-o',str(tmp/'f.o'),str(tmp/'f.s')],check=True,capture_output=True)
            subprocess.run([str(BIN/'objcopy.exe'),'-O','binary','-j','.text',str(tmp/'f.o'),str(tmp/'f.bin')],check=True)
            result = subprocess.run([str(BIN/'nm.exe'),'-n','--defined-only',str(tmp/'f.o')],check=True,capture_output=True,text=True)
            symbols = {}
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[2] in ('fixture','reason_getter','message_getter','tier_getter','auth_getter','validate_stub','all_end'):
                    symbols[parts[2]] = int(parts[0],16)
            case.update(code=(tmp/'f.bin').read_bytes().hex(),symbols=symbols)
    path = Path(__file__).parent/'fixtures'/'semantic_x64.json'
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(cases,indent=2),encoding='utf-8')
    print('Generated',len(cases),'independently assembled fixtures:',path)


if __name__ == '__main__':
    make()
