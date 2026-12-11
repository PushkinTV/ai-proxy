# -*- coding: utf-8 -*-
"""Conservative x64/Go analysis for the selected-tier region gate.

There are no release numbers, fixed registers, stack slots or instruction offsets
in the recognizer. Protobuf getters identify the fields; instruction operands,
control flow and stack dataflow prove the insertion site. No code caves, calls,
new sections, stack-size changes or incoming branch targets are introduced.
"""
from collections import deque
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

REGS = ('rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi',
        'r8','r9','r10','r11','r12','r13','r14','r15')


class MetadataMissing(ValueError):
    pass


def disassemble(data, start, end):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    out = list(md.disasm(bytes(data[start:end]), start))
    if not out or out[-1].address+out[-1].size != end:
        raise ValueError('incomplete instruction decoding')
    return out


def reg(i, op):
    return i.reg_name(op.reg) if op.type == X86_OP_REG else None


def nop(i):
    return i.mnemonic == 'nop' or (i.mnemonic == 'xchg' and len(i.operands) == 2 and
                                  reg(i,i.operands[0]) == reg(i,i.operands[1]))


def jump(i):
    return (i.operands[0].imm if i.group(CS_GRP_JUMP) and len(i.operands) == 1 and
            i.operands[0].type == X86_OP_IMM else None)


def zero(i, name=None):
    short = (name+'d' if name and name.startswith('r') and name[1:].isdigit()
             else 'e'+name[1:] if name else None)
    if i.mnemonic == 'xor' and len(i.operands) == 2:
        a,b = i.operands
        r = reg(i,a)
        return bool(r and r == reg(i,b) and a.size in (4,8) and
                    (name is None or r in (name, short)))
    if i.mnemonic == 'mov' and len(i.operands) == 2:
        a,b = i.operands
        r = reg(i,a)
        return bool(r and a.size in (4,8) and b.type == X86_OP_IMM and b.imm == 0 and
                    (name is None or r in (name, short)))
    return False


def self_test(i, name=None):
    return (i.mnemonic == 'test' and len(i.operands) == 2 and
            reg(i,i.operands[0]) == reg(i,i.operands[1]) and
            reg(i,i.operands[0]) is not None and (name is None or reg(i,i.operands[0]) == name))


def plain_mem(i, op):
    return (op.type == X86_OP_MEM and not op.mem.index and not op.mem.segment and
            i.reg_name(op.mem.base) in REGS)


def mem_key(i, op):
    if not plain_mem(i,op):
        return None
    return i.reg_name(op.mem.base), op.mem.disp, op.size


def cmp_mem(i, offset, immediate):
    return (i.mnemonic == 'cmp' and len(i.operands) == 2 and
            plain_mem(i,i.operands[0]) and i.operands[0].size == 4 and
            i.operands[0].mem.disp == offset and i.operands[1].type == X86_OP_IMM and
            i.operands[1].imm == immediate)


class GoImage:
    def __init__(self, data):
        self.data = data
        pe = struct.unpack_from('<I',data,0x3c)[0]
        if data[:2] != b'MZ' or data[pe:pe+4] != b'PE\0\0' or struct.unpack_from('<H',data,pe+4)[0] != 0x8664:
            raise ValueError('not an x64 PE image')
        nsec, opts = struct.unpack_from('<H',data,pe+6)[0], struct.unpack_from('<H',data,pe+20)[0]
        self.base = struct.unpack_from('<Q',data,pe+48)[0]
        sections = []
        for n in range(nsec):
            p = pe+24+opts+n*40
            vs,va,rs,raw = struct.unpack_from('<IIII',data,p+8)
            if data[p:p+8].rstrip(b'\0') == b'.text':
                sections.append((va,rs,raw))
        if len(sections) != 1:
            raise ValueError('ambiguous code section')
        self.section = sections[0]
        h = data.find(bytes.fromhex('f1ffffff00000108'))
        if h < 0:
            raise ValueError('unknown Go function table')
        n,_,text,names,cu,_,_,table = struct.unpack_from('<8Q',data,h+8)
        if not 0 < n < 2_000_000 or h+table+n*8+4 > len(data):
            raise ValueError('invalid Go function table')
        self.h, self.n, self.text = h,n,text or self.base+self.section[0]
        self.names, self.names_end, self.table = h+names,h+cu,h+table
        self.resolved = {}
        self.noreturn = set()

    def functions(self, suffixes):
        wanted = {}
        for suffix in suffixes:
            needle = suffix.encode()+b'\0'
            p = self.data.find(needle,self.names,self.names_end)
            while p >= 0:
                begin = self.data.rfind(b'\0',self.names,p)+1
                if begin < self.names:
                    begin = self.names
                wanted[begin-self.names] = suffix
                p = self.data.find(needle,p+1,self.names_end)
        found = {s:[] for s in suffixes}
        terminal_names = set()
        for prefix in (b'runtime.panicIndex', b'runtime.panicSlice', b'runtime.goPanicIndex',
                       b'runtime.goPanicSlice', b'runtime.gopanic', b'runtime.throw', b'runtime.abort'):
            p = self.data.find(prefix,self.names,self.names_end)
            while p >= 0:
                if p == self.names or self.data[p-1] == 0:
                    terminal_names.add(p-self.names)
                p = self.data.find(prefix,p+1,self.names_end)
        for n in range(self.n):
            entry,off = struct.unpack_from('<II',self.data,self.table+n*8)
            name = struct.unpack_from('<i',self.data,self.table+off+4)[0]
            if name in terminal_names:
                self.noreturn.add(self.section[2]+self.text+entry-self.base-self.section[0])
            if name in wanted:
                last = struct.unpack_from('<I',self.data,self.table+(n+1)*8)[0]
                def file_offset(e):
                    rva = self.text+e-self.base
                    va,size,raw = self.section
                    if not va <= rva < va+size:
                        raise ValueError('Go function outside code section')
                    return raw+rva-va
                found[wanted[name]].append((file_offset(entry),file_offset(last)))
        if any(len(v) != 1 for v in found.values()):
            raise MetadataMissing('required Go functions missing or ambiguous')
        return {k:v[0] for k,v in found.items()}


def fields(image, symbols):
    result = {}
    for key,suffix in (('reason','.(*IneligibleTier).GetReasonCode'),
                       ('tier','.(*IneligibleTier).GetTierId'),
                       ('message','.(*IneligibleTier).GetReasonMessage')):
        a,b = symbols[suffix]
        ins = [i for i in disassemble(image.data,a,b) if not nop(i) and i.mnemonic != 'int3']
        if len(ins) < 2 or not self_test(ins[0],'rax') or ins[1].mnemonic != 'je':
            raise ValueError('unknown protobuf getter')
        loads = []
        for i in ins:
            if i.mnemonic == 'mov' and len(i.operands) == 2 and plain_mem(i,i.operands[1]):
                if i.reg_name(i.operands[1].mem.base) != 'rax':
                    raise ValueError('unknown protobuf field receiver')
                loads.append((i.operands[1].mem.disp,i.operands[1].size))
            if i.group(CS_GRP_CALL) or any(o.type == X86_OP_MEM and o.access & 2 for o in i.operands):
                raise ValueError('protobuf getter has side effects')
        expected = 4 if key == 'reason' else 8
        if not loads or any(size != expected for _,size in loads):
            raise ValueError('unknown protobuf field size')
        disp = min(d for d,_ in loads)
        if not 0 < disp < 512 or disp % expected:
            raise ValueError('unknown protobuf field layout')
        if key != 'reason' and sorted(loads) != [(disp,8),(disp+8,8)]:
            raise ValueError('unknown protobuf string layout')
        result[key] = disp
    if len(set(result.values())) != 3:
        raise ValueError('overlapping protobuf fields')
    return result


class Flow:
    def __init__(self, ins, noreturn=()):
        self.ins = ins
        self.at = {i.address:i for i in ins}
        self.index = {i.address:n for n,i in enumerate(ins)}
        self.edges, self.pred = {}, {i.address:set() for i in ins}
        for i in ins:
            nxt = i.address+i.size
            edges = []
            terminal_call = (i.group(CS_GRP_CALL) and i.operands and
                             i.operands[0].type == X86_OP_IMM and i.operands[0].imm in noreturn)
            if i.mnemonic not in ('ret','int3','ud2') and not terminal_call:
                target = jump(i)
                if i.group(CS_GRP_JUMP):
                    # Go morestack restarts the function at its entry. Model
                    # that as a fresh invocation, not an in-frame loop join.
                    if i.mnemonic == 'jmp' and target == ins[0].address:
                        target = None
                    if target in self.at:
                        edges.append(target)
                    elif target is not None and i.mnemonic != 'jmp':
                        raise ValueError('conditional branch outside function')
                    if i.mnemonic != 'jmp' and nxt in self.at:
                        edges.append(nxt)
                elif nxt in self.at:
                    edges.append(nxt)
            self.edges[i.address] = edges
            for dest in edges:
                self.pred[dest].add(i.address)
        self.stack = self._stack_states()
        reachable = set(self.stack)
        entry = ins[0].address
        self.dom = {p:({p} if p == entry else set(reachable)) for p in reachable}
        changed = True
        while changed:
            changed = False
            for p in reachable-{entry}:
                parents = [self.dom[q] for q in self.pred[p] if q in reachable]
                value = {p} | (set.intersection(*parents) if parents else set())
                if value != self.dom[p]:
                    self.dom[p] = value
                    changed = True

    def _stack_states(self):
        states = {self.ins[0].address:(0,None)}
        todo = deque(states)
        while todo:
            p = todo.popleft()
            i = self.at[p]
            sp,bp = states[p]
            ops = i.operands
            if i.mnemonic == 'push':
                sp = None if sp is None else sp-8
            elif i.mnemonic == 'pop':
                sp = None if sp is None else sp+8
                if ops and reg(i,ops[0]) == 'rbp':
                    bp = None
            elif i.mnemonic == 'leave':
                sp,bp = (None if bp is None else bp+8),None
            elif len(ops) == 2 and reg(i,ops[0]) == 'rsp' and ops[0].access & 2:
                if i.mnemonic in ('sub','add') and ops[1].type == X86_OP_IMM and sp is not None:
                    sp += ops[1].imm * (-1 if i.mnemonic == 'sub' else 1)
                else:
                    sp = None
            elif len(ops) == 2 and reg(i,ops[0]) == 'rbp' and ops[0].access & 2:
                bp = sp if i.mnemonic == 'mov' and reg(i,ops[1]) == 'rsp' else None
            value = sp,bp
            for dest in self.edges[p]:
                old = states.get(dest)
                merged = value if old is None else tuple(a if a == b else None for a,b in zip(old,value))
                if old != merged:
                    states[dest] = merged
                    todo.append(dest)
        return states

    def next(self, p, count=1):
        n = self.index[p]
        while count:
            n += 1
            while n < len(self.ins) and nop(self.ins[n]):
                n += 1
            count -= 1
        if n >= len(self.ins):
            raise ValueError('unexpected function end')
        return self.ins[n]

    def previous(self,p):
        n = self.index[p]-1
        while n >= 0 and nop(self.ins[n]):
            n -= 1
        if n < 0:
            raise ValueError('missing instruction predecessor')
        return self.ins[n]

    def slot(self,i,op):
        if not plain_mem(i,op):
            return None
        sp,bp = self.stack.get(i.address,(None,None))
        r = i.reg_name(op.mem.base)
        base = sp if r == 'rsp' else bp if r == 'rbp' else None
        return None if base is None else base+op.mem.disp

    def nil_return(self,p):
        i = self.at.get(p)
        if i is None or not zero(i,'rax'):
            return False
        for _ in range(5):
            i = self.next(i.address)
            if i.mnemonic == 'ret':
                return True
            if i.mnemonic not in ('leave','pop','add'):
                return False
        return False

    def guards(self,load):
        slot = self.slot(load,load.operands[1])
        if slot is None:
            raise ValueError('pointer not loaded from a proven stack slot')
        stores = []
        for i in self.ins:
            if (i.mnemonic == 'mov' and len(i.operands) == 2 and i.operands[0].type == X86_OP_MEM and
                    self.slot(i,i.operands[0]) == slot):
                stores.append(i)
        if len(stores) != 1:
            raise ValueError('selected-tier stack slot is ambiguous')
        store = stores[0]
        if store.operands[0].size != 8 or store.operands[1].type != X86_OP_REG:
            raise ValueError('unknown selected-tier store')
        branch = self.previous(store.address)
        check = self.previous(branch.address)
        if not self_test(check,reg(store,store.operands[1])) or branch.mnemonic != 'je':
            raise ValueError('missing selected-tier null guard')
        nil = jump(branch)
        if not self.nil_return(nil):
            raise ValueError('null guard does not return nil')
        if store.address not in self.dom.get(load.address,set()):
            raise ValueError('pointer store does not dominate its use')
        if branch.address not in self.dom.get(store.address,set()):
            raise ValueError('null guard can be bypassed')
        return nil

    def no_incoming(self,start,end):
        for i in self.ins:
            dest = jump(i)
            if not start <= i.address < end and dest is not None and start < dest < end:
                raise ValueError('branch enters rewritten instructions')


def mem_encoding(base,disp,regfield):
    n = REGS.index(base)
    # ModRM/SIB plus a signed displacement, without changing address semantics.
    if disp == 0 and n%8 != 5:
        mod,d = 0,b''
    elif -128 <= disp < 128:
        mod,d = 1,struct.pack('<b',disp)
    else:
        mod,d = 2,struct.pack('<i',disp)
    out = bytes([(mod<<6)|((regfield&7)<<3)|(n&7)])
    if n%8 == 4:
        out += b'\x24'
    return out+d


def encode_cmp(base,disp,value):
    n = REGS.index(base)
    rex = bytes([0x41]) if n >= 8 else b''
    return rex+b'\x83'+mem_encoding(base,disp,7)+bytes([value])


def encode_move(dest,base,disp):
    r,b = REGS.index(dest),REGS.index(base)
    return bytes([0x48 | (4 if r >= 8 else 0) | (1 if b >= 8 else 0)])+b'\x8b'+mem_encoding(base,disp,r)


def encode_bool(base,disp):
    n = REGS.index(base)
    return (b'\x41' if n >= 8 else b'')+b'\xc6'+mem_encoding(base,disp,0)+b'\x01'


def _flags_unused(flow,p):
    pending,seen = [p],set()
    while pending:
        a = pending.pop()
        if a in seen:
            continue
        seen.add(a)
        i = flow.at[a]
        if i.group(CS_GRP_JUMP):
            if i.mnemonic != 'jmp':
                return False
        elif i.group(CS_GRP_CALL) or i.mnemonic == 'ret' or i.eflags:
            continue
        pending.extend(flow.edges[a])
    return True


def inspect_primary(data):
    image = GoImage(data)
    method = 'authclient.(*PersonalAuthValidator).Validate'
    getter = '.(*AuthResult).GetHasValidAuth'
    validator = 'authclient.ValidateAndOnboardAccount'
    symbols = image.functions([method,getter,validator])
    gi = [i for i in disassemble(data,*symbols[getter]) if not nop(i) and i.mnemonic != 'int3']
    if len(gi) < 4 or not self_test(gi[0],'rax') or gi[1].mnemonic != 'je':
        raise ValueError('unknown AuthResult getter')
    loads = [i for i in gi if i.mnemonic == 'movzx' and len(i.operands) == 2 and
             reg(i,i.operands[0]) == 'eax' and plain_mem(i,i.operands[1]) and
             i.reg_name(i.operands[1].mem.base) == 'rax' and i.operands[1].size == 1]
    if len(loads) != 1:
        raise ValueError('AuthResult bool layout is not proven')
    offset = loads[0].operands[1].mem.disp
    if not 0 < offset < 512:
        raise ValueError('unknown AuthResult bool offset')
    start,end = symbols[method]
    if not 32 < end-start < 16384:
        raise ValueError('unreasonable auth function size')
    flow = Flow(disassemble(data,start,end),image.noreturn)
    candidates = []
    for i in flow.ins:
        if i.mnemonic not in ('cmp','mov') or len(i.operands) != 2 or mem_key(i,i.operands[0]) != ('rax',offset,1):
            continue
        if i.operands[1].type != X86_OP_IMM:
            continue
        state = 'stock' if i.mnemonic == 'cmp' and i.operands[1].imm == 0 else (
            'patched' if i.mnemonic == 'mov' and i.operands[1].imm == 1 else None)
        if state is None:
            continue
        try:
            error_branch = flow.previous(i.address)
            error_test = flow.previous(error_branch.address)
            call = flow.previous(error_test.address)
            if (error_branch.mnemonic != 'jne' or not self_test(error_test,'rbx') or
                    not call.group(CS_GRP_CALL) or len(call.operands) != 1 or
                    call.operands[0].type != X86_OP_IMM or call.operands[0].imm != symbols[validator][0]):
                continue
            if state == 'stock':
                failed = flow.next(i.address)
                if failed.mnemonic != 'je' or jump(failed) != jump(error_branch):
                    continue
                finish = failed.address+failed.size
            else:
                finish = i.address+i.size
                while finish in flow.at and nop(flow.at[finish]):
                    finish += flow.at[finish].size
            if finish not in flow.at or jump(error_branch) not in flow.at or not _flags_unused(flow,finish):
                continue
            flow.no_incoming(i.address,finish)
            payload = encode_bool('rax',offset)
            if len(payload) > finish-i.address:
                continue
            payload += b'\x90'*(finish-i.address-len(payload))
            if state == 'patched' and data[i.address:finish] != payload:
                continue
            candidates.append({'state':state,'site':i.address,'payload':payload,
                               'recipe':'auth-result-dataflow','bool_offset':offset})
        except ValueError:
            continue
    if len(candidates) != 1:
        raise ValueError('auth-result dataflow is missing or ambiguous')
    return candidates[0]


def encode_jump(kind,pc,target):
    if kind == 'je':
        short,long = b'\x74',b'\x0f\x84'
    elif kind == 'jne':
        short,long = b'\x75',b'\x0f\x85'
    else:
        short,long = b'\xeb',b'\xe9'
    if -128 <= target-(pc+2) < 128:
        return short+struct.pack('<b',target-(pc+2))
    return long+struct.pack('<i',target-(pc+len(long)+4))


def inspect(data):
    image = GoImage(data)
    target = 'authclient.checkFreeTierEligibility'
    suffixes = [target]+['.(*IneligibleTier).'+s for s in ('GetReasonCode','GetTierId','GetReasonMessage')]
    symbols = image.functions(suffixes)
    f = fields(image,symbols)
    start,end = symbols[target]
    if not 128 < end-start < 16384:
        raise ValueError('unreasonable region function size')
    flow = Flow(disassemble(data,start,end),image.noreturn)
    matches = []
    for candidate in flow.ins:
        if not cmp_mem(candidate,f['reason'],0):
            continue
        try:
            result = selected(data,flow,candidate,f)
            if result:
                matches.append(result)
        except ValueError:
            pass
    for candidate in flow.ins:
        if (candidate.mnemonic == 'cmp' and len(candidate.operands) == 2 and
                plain_mem(candidate,candidate.operands[0]) and candidate.operands[0].size == 1 and
                candidate.operands[0].mem.disp == 8 and candidate.operands[1].type == X86_OP_IMM and
                candidate.operands[1].imm == ord('r')):
            try:
                result = legacy(data,flow,candidate,f)
                if result:
                    matches.append(result)
            except ValueError:
                pass
    if len(matches) != 1:
        raise ValueError('region dataflow is missing or ambiguous')
    return matches[0]


def _zero_flags_only(flow,p):
    pending,seen = [p],set()
    while pending:
        a = pending.pop()
        if a in seen:
            continue
        seen.add(a)
        i = flow.at[a]
        if i.group(CS_GRP_JUMP):
            if i.mnemonic not in ('jmp','je','jne'):
                return False
        elif i.group(CS_GRP_CALL) or i.mnemonic == 'ret' or i.eflags:
            continue
        pending.extend(flow.edges[a])
    return True


def legacy(data,flow,last_char,f):
    str_reg = last_char.reg_name(last_char.operands[0].mem.base)
    skip = flow.next(last_char.address)
    again = jump(skip)
    if skip.mnemonic != 'jne' or again not in flow.at or again >= last_char.address:
        raise ValueError('unknown free-tier loop')
    # Prove the preceding length and word comparisons, including both skip edges.
    window = [i for i in flow.ins[:flow.index[last_char.address]] if not nop(i)][-20:]
    words = [i for i in window if i.mnemonic == 'cmp' and len(i.operands) == 2 and
             mem_key(i,i.operands[0]) == (str_reg,0,8) and i.operands[1].type == X86_OP_REG and
             jump(flow.next(i.address)) == again and flow.next(i.address).mnemonic == 'jne']
    if len(words) != 1:
        raise ValueError('unknown free-tier word comparison')
    word = words[0]
    define_word = flow.previous(word.address)
    while nop(define_word):
        define_word = flow.previous(define_word.address)
    if (define_word.mnemonic not in ('mov','movabs') or len(define_word.operands) != 2 or
            reg(define_word,define_word.operands[0]) != reg(word,word.operands[1]) or
            define_word.operands[1].type != X86_OP_IMM or
            define_word.operands[1].imm != int.from_bytes(b'free-tie','little')):
        raise ValueError('free-tier word is not proven')
    lengths = [i for i in window if i.mnemonic == 'cmp' and len(i.operands) == 2 and
               i.operands[0].type == X86_OP_REG and i.operands[1].type == X86_OP_IMM and
               i.operands[1].imm == 9 and flow.next(i.address).mnemonic == 'jne' and
               jump(flow.next(i.address)) == again]
    if len(lengths) != 1:
        raise ValueError('free-tier length is not proven')
    length = lengths[0]
    length_reg = reg(length,length.operands[0])
    before = [i for i in flow.ins[:flow.index[length.address]] if not nop(i)][-12:]
    ptrs = [i for i in before if i.mnemonic == 'mov' and len(i.operands) == 2 and
            reg(i,i.operands[0]) == str_reg and plain_mem(i,i.operands[1]) and
            i.operands[1].size == 8 and i.operands[1].mem.disp == f['tier']]
    lens = [i for i in before if i.mnemonic == 'mov' and len(i.operands) == 2 and
            reg(i,i.operands[0]) == length_reg and plain_mem(i,i.operands[1]) and
            i.operands[1].size == 8 and i.operands[1].mem.disp == f['tier']+8]
    if len(ptrs) != 1 or len(lens) != 1:
        raise ValueError('free-tier protobuf field is not proven')
    tier = ptrs[0].reg_name(ptrs[0].operands[1].mem.base)
    if lens[0].reg_name(lens[0].operands[1].mem.base) != tier:
        raise ValueError('tier string comes from different objects')
    guard_branch = flow.previous(min(ptrs[0].address,lens[0].address))
    guard_test = flow.previous(guard_branch.address)
    if not self_test(guard_test,tier) or guard_branch.mnemonic != 'je':
        raise ValueError('unknown tier string null guard')
    fallback = flow.at.get(jump(guard_branch))
    if fallback is None or not ({str_reg,length_reg} == {
            next((r for r in REGS if zero(fallback,r)),''),
            next((r for r in REGS if zero(flow.next(fallback.address),r)),'')}):
        raise ValueError('nil tier does not produce an empty string')
    for p in (length.address,word.address):
        if p not in flow.dom.get(last_char.address,set()):
            raise ValueError('free-tier comparison can be bypassed')
    site_ins = flow.next(skip.address)
    state = 'stock'
    if cmp_mem(site_ins,f['reason'],3) and site_ins.reg_name(site_ins.operands[0].mem.base) == tier:
        state = 'patched'
        branch = flow.next(site_ins.address)
        if branch.mnemonic != 'je' or jump(branch) != again:
            raise ValueError('unknown patched loop target')
        first = flow.next(branch.address)
        second = flow.next(first.address)
        done = flow.next(second.address)
        finish = jump(done)
    else:
        if not self_test(site_ins,tier):
            raise ValueError('unknown reason-message getter')
        branch = flow.next(site_ins.address)
        if branch.mnemonic != 'je':
            raise ValueError('unknown reason-message null guard')
        first = flow.next(branch.address)
        second = flow.next(first.address)
        done = flow.next(second.address)
        finish = jump(done)
        fallback = flow.at.get(jump(branch))
        expected = {reg(first,first.operands[0]),reg(second,second.operands[0])}
        actual = ({next((r for r in REGS if zero(fallback,r)),''),
                   next((r for r in REGS if zero(flow.next(fallback.address),r)),'')}
                  if fallback is not None else set())
        if actual != expected:
            raise ValueError('unknown nil reason-message path')
    for i,offset in ((first,f['message']),(second,f['message']+8)):
        if (i.mnemonic != 'mov' or len(i.operands) != 2 or i.operands[0].type != X86_OP_REG or
                mem_key(i,i.operands[1]) != (tier,offset,8)):
            raise ValueError('unknown reason-message field')
    if done.mnemonic != 'jmp' or finish not in flow.at or finish <= done.address:
        raise ValueError('unknown reason-message join')
    if not _zero_flags_only(flow,finish):
        raise ValueError('continuation depends on changed flags')
    site = site_ins.address
    flow.no_incoming(site,finish)
    out = encode_cmp(tier,f['reason'],3)
    out += encode_jump('je',site+len(out),again)
    out += bytes(first.bytes)+bytes(second.bytes)
    out += encode_jump('jmp',site+len(out),finish)
    if len(out) > finish-site:
        raise ValueError('insufficient proven loop instruction space')
    out += b'\x90'*(finish-site-len(out))
    if state == 'patched' and data[site:finish] != out:
        raise ValueError('modified semantic loop patch')
    return {'state':state,'site':site,'payload':out,'recipe':'free-tier-dataflow','reason_offset':f['reason']}


def selected(data,flow,cmp0,f):
    branch = flow.next(cmp0.address)
    if branch.mnemonic != 'jne' or jump(branch) not in flow.at:
        raise ValueError('unknown nonzero reason branch')
    load = flow.previous(cmp0.address)
    state = 'stock'
    cmp3 = None
    # Already-patched form: cmp(reason,3), je nil, cmp(reason,0), jne error.
    if load.mnemonic == 'je':
        cmp3 = flow.previous(load.address)
        if not cmp_mem(cmp3,f['reason'],3) or mem_key(cmp3,cmp3.operands[0]) != mem_key(cmp0,cmp0.operands[0]):
            raise ValueError('unknown region condition')
        nil_branch = load
        load = flow.previous(cmp3.address)
        state = 'patched'
    if (load.mnemonic != 'mov' or len(load.operands) != 2 or
            reg(load,load.operands[0]) != cmp0.reg_name(cmp0.operands[0].mem.base) or
            load.operands[0].size != 8):
        raise ValueError('unknown tier pointer load')
    nil = flow.guards(load)
    site = cmp3.address if cmp3 else cmp0.address
    if state == 'patched' and jump(nil_branch) != nil:
        raise ValueError('region condition has wrong target')
    if flow.stack.get(site) != flow.stack.get(nil) or None in flow.stack.get(site,(None,None)):
        raise ValueError('nil return has a different stack frame')
    error = flow.at[jump(branch)]
    e2 = flow.next(error.address)
    e3 = flow.next(e2.address)
    if not zero(error) or not zero(e2) or e3.mnemonic != 'jmp' or jump(e3) not in flow.at:
        raise ValueError('unknown error continuation')
    reload = flow.next(branch.address)
    if reload.mnemonic != 'mov' or len(reload.operands) != 2 or reload.operands[0].size != 8:
        raise ValueError('unknown response reload')
    after = flow.next(reload.address)
    if not self_test(after,reg(reload,reload.operands[0])):
        raise ValueError('response continuation is not proven')
    finish = after.address
    flow.no_incoming(site,finish)
    slot = flow.slot(reload,reload.operands[1])
    sp,bp = flow.stack.get(reload.address,(None,None))
    if slot is None or sp is None or bp is None:
        raise ValueError('response stack location is not proven')
    aliases = [encode_move(reg(reload,reload.operands[0]),base,slot-value)
               for base,value in (('rsp',sp),('rbp',bp))]
    move = min(aliases,key=len)
    base = cmp0.reg_name(cmp0.operands[0].mem.base)
    out = encode_cmp(base,f['reason'],3)
    out += encode_jump('je',site+len(out),nil)
    out += encode_cmp(base,f['reason'],0)
    out += encode_jump('jne',site+len(out),jump(branch))
    out += move
    if len(out) > finish-site:
        raise ValueError('insufficient proven instruction space')
    out += b'\x90'*(finish-site-len(out))
    if state == 'patched' and data[site:finish] != out:
        raise ValueError('modified semantic patch')
    return {'state':state,'site':site,'payload':out,'recipe':'selected-tier-dataflow',
            'reason_offset':f['reason']}
