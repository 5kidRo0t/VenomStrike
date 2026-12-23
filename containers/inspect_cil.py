# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded static CIL disassembly. Never load the target into a CLR."""
import collections
import hashlib
import importlib.metadata as md
import json
from pathlib import Path
import sys

import dnfile
from dncil.cil.body.reader import read_method_body_from_bytes
from dncil.cil.enums import OperandType
from dncil.clr.token import Token

MAX_METHODS = 4000
MAX_BODY = 128 * 1024
MAX_INSTRUCTIONS = 50000
MAX_DETAILS_BYTES = 6 * 1024 * 1024


def text(value, limit=240):
    return str(value if value is not None else '')[:limit]


def disassemble(path):
    pe = dnfile.dnPE(str(path), clr_lazy_load=True)
    try:
        net = pe.net
        if not net or not net.mdtables:
            raise ValueError('CLR metadata tables unavailable')
        tables = net.mdtables

        def rows(name):
            table = getattr(tables, name, None)
            return table.rows if table is not None else []

        methods = rows('MethodDef')
        limits = []
        if len(rows('Assembly')) > 1:
            limits.append('Nonconforming CLR metadata: Assembly table contains more than one row.')
        if len(methods) > MAX_METHODS:
            limits.append('Method enumeration limit reached.')
        # Use raw MethodList start indexes instead of expanding malicious ranges.
        owners = {}
        types = rows('TypeDef')
        type_details = []
        if len(types) > MAX_METHODS:
            limits.append('Type enumeration limit reached.')
        for i, row in enumerate(types[:MAX_METHODS]):
            try:
                name = '.'.join(filter(None, (text(row.TypeNamespace), text(row.TypeName))))
                type_details.append(name)
                start = row.struct.MethodList_Index
                end = types[i+1].struct.MethodList_Index if i+1 < len(types) else len(methods)+1
                if not 1 <= start <= end <= len(methods)+1:
                    if 'Invalid TypeDef method range.' not in limits:
                        limits.append('Invalid TypeDef method range.')
                    continue
                for rid in range(start, min(end, MAX_METHODS+1)):
                    owners.setdefault(rid, name)
            except Exception:
                if 'Some TypeDef rows could not be decoded.' not in limits:
                    limits.append('Some TypeDef rows could not be decoded.')

        def target(token):
            # Preserve the token even if the corresponding metadata is malformed.
            if not isinstance(token, Token):
                if isinstance(token, list):
                    return text(token[:32]) + (' …' if len(token)>32 else '')
                return text(token)
            base = f'0x{token.value:08x}'
            try:
                if token.table == 0x70 and net.user_strings:
                    value = net.user_strings.get(token.rid)
                    return base + ' ' + text(value, 160)
                names = {1:'TypeRef', 2:'TypeDef', 4:'Field', 6:'MethodDef', 10:'MemberRef'}
                kind = names.get(token.table)
                if kind and 0 < token.rid <= len(rows(kind)):
                    row = rows(kind)[token.rid - 1]
                    name = text(getattr(row, 'Name', getattr(row, 'TypeName', '')))
                    prefix = owners.get(token.rid, '') if kind == 'MethodDef' else ''
                    if kind == 'MemberRef':
                        parent = getattr(getattr(row, 'Class', None), 'row', None)
                        prefix = '.'.join(filter(None, (text(getattr(parent, 'TypeNamespace', '')),
                                                       text(getattr(parent, 'TypeName', '')))))
                    return text(base + ' ' + '.'.join(filter(None, (prefix, name))))
            except Exception:
                pass
            return base

        entries, calls, errors = [], collections.Counter(), []
        counters = dict(method_count=len(methods), methods_examined=0, methods_disassembled=0,
                        no_cil_body=0, method_errors=0, instruction_count=0)
        raw_budget = MAX_DETAILS_BYTES
        for rid, row in enumerate(methods[:MAX_METHODS], 1):
            if counters['instruction_count'] >= MAX_INSTRUCTIONS or raw_budget <= 0:
                limits.append('Disassembly output limit reached.')
                break
            counters['methods_examined'] += 1
            try:
                rva = row.Rva
                # Only methods declared to contain managed IL, never native bodies.
                if not rva or row.struct.ImplFlags & 7:
                    counters['no_cil_body'] += 1
                    continue
                data = pe.get_data(rva, MAX_BODY)
                if not data:
                    raise ValueError('Method RVA is not backed by file bytes')
                # Reject implausible fat method sizes before invoking the parser.
                if data[0] & 3 == 3 and (len(data) < 12 or int.from_bytes(data[4:8], 'little') > MAX_BODY-12):
                    raise ValueError('Method body exceeds size limit')
                body = read_method_body_from_bytes(data)
                if body.size > len(data):
                    raise ValueError('Truncated method body')
                count = len(body.instructions)
                if count > MAX_INSTRUCTIONS - counters['instruction_count']:
                    limits.append('Instruction enumeration limit reached.')
                    break
                listing = []
                local_calls = collections.Counter()
                for ins in body.instructions:
                    if ins.opcode.operand_type in (OperandType.InlineBrTarget, OperandType.ShortInlineBrTarget):
                        operand = f'IL_{ins.operand - body.header_size:04x}'
                    elif ins.opcode.operand_type == OperandType.InlineSwitch:
                        operand = text([f'IL_{n-body.header_size:04x}' for n in ins.operand[:32]])
                        if len(ins.operand)>32:
                            operand += ' … (more targets)'
                    else:
                        operand = target(ins.operand)
                    listing.append([ins.offset - body.header_size, text(ins.mnemonic, 40), operand])
                    if ins.mnemonic in ('call','callvirt','newobj','jmp','ldftn','ldvirtftn') and operand:
                        local_calls[operand] += 1
                entry = {'token':f'0x{0x06000000+rid:08x}', 'rva':rva,
                         'type':owners.get(rid, ''), 'name':text(row.Name),
                         'code_bytes':body.code_size, 'exception_handlers':len(body.exception_handlers),
                         'instructions':listing}
                entry_size = len(json.dumps(entry, ensure_ascii=True).encode('ascii'))+2
                if entry_size > raw_budget:
                    limits.append('Disassembly report byte limit reached.')
                    break
                entries.append(entry)
                raw_budget -= entry_size
                calls.update(local_calls)
                counters['methods_disassembled'] += 1
                counters['instruction_count'] += count
            except Exception as exc:
                counters['method_errors'] += 1
                if len(errors) < 50:
                    errors.append({'token':f'0x{0x06000000+rid:08x}', 'reason':text(exc)})
        if counters['method_errors']:
            limits.append('Some method bodies could not be disassembled.')
        return {**counters, 'types':type_details[:500],
                'assembly_rows':len(rows('Assembly')), 'calls':[{'target':k,'count':v} for k,v in calls.most_common(100)],
                'instruction_columns':['il_offset','mnemonic','operand'],
                'methods':entries, 'errors':errors, 'limitations':limits}
    finally:
        pe.close()


if __name__ == '__main__':
    path = Path(sys.argv[1])
    with path.open('rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    details = disassemble(path)
    print(json.dumps({'schema':1,'tool':'cil','sha256':digest,'version':md.version('dncil'),
                      'dnfile_version':md.version('dnfile'),'details':details}, allow_nan=False))
