# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the upstream CIL interpreter on a managed entry point inside Podman."""
import contextlib
import hashlib
import importlib.metadata
import json
from pathlib import Path
import sys
import time

REVISION = '07f2cc56986385337a7ddeb1b88e9ab7c99263d1'
MAX_INSTRUCTIONS = 500_000
TIME_LIMIT = 30
UI_STYLE_CALL = b'System.Windows.Forms.Application.EnableVisualStyles'

def ui_style_initializer(target, raw_name):
    """Only the exact external, static void WinForms initializer is modeled.

    No GUI, file access, process creation or other Windows API is invoked.
    Never simulate an arbitrary unresolved function or an internal MethodDef.
    """
    if raw_name != UI_STYLE_CALL or target.get_token() >> 24 != 0x0a:
        return False
    parent = target.get_parent_type()
    if parent is None or parent.get_token() >> 24 != 0x01:
        return False
    scope = parent.get_column('ResolutionScope').get_value()
    return (scope is not None and scope.get_table_name() == 'AssemblyRef'
            and scope.get_column('Name').get_value() == b'System.Windows.Forms'
            and target.is_method() and target.is_static_method()
            and not target.get_param_types() and not target.has_return_value()
            and target.get_method_signature().get_calling_conv() == 0)

def call_target(emu, instr):
    # The current upstream disassembler resolves token operands to RowObjects.
    target = instr.get_argument()
    if isinstance(target,int):
        target = emu.get_method_obj().get_dotnetpe().get_token_value(target)
    return target


class EmulationLimit(Exception):
    pass

def analyze(path):
    from dotnetutils import dotnetpefile, net_emulator, net_opcodes, net_emu_types, net_sigs, net_exceptions
    details = {'status':'failed','reason':'','entry_token':None,'instructions':0,
               'method_calls':0,'calls':{},'simulated_ui_calls':{},'return_i32':None}
    start = time.monotonic()
    def observe(emu, _):
        details['instructions'] += 1
        if details['instructions'] > MAX_INSTRUCTIONS or time.monotonic()-start > TIME_LIMIT:
            raise EmulationLimit('Instruction or time limit reached.')
        instr = emu.get_instr()
        if instr.get_name().lower() in ('call','callvirt','calli','newobj'):
            details['method_calls'] += 1
            try:
                target = call_target(emu,instr)
                raw_name = target.get_full_name()
                if not isinstance(raw_name,(bytes,str)):
                    return True
                name = (raw_name.decode('utf-8','replace') if isinstance(raw_name,bytes) else raw_name)[:240]
                calls = details['calls']
                if len(calls) < 128 or name in calls:
                    calls[name] = calls.get(name,0)+1
                # A void, argumentless cosmetic initializer can be represented
                # without a real windowing subsystem. Record the approximation.
                # False skips only this specific instruction's default handler;
                # upstream increments its offset. All other calls execute normally.
                if instr.get_name().lower() == 'call' and ui_style_initializer(target,raw_name):
                    simulated = details['simulated_ui_calls']
                    simulated[name] = simulated.get(name,0)+1
                    return False
            except (AttributeError,TypeError,ValueError,KeyError,IndexError,net_exceptions.OperationNotSupportedException):
                pass
        return True
    try:
        # The interpreter parses PE bytes and never invokes the Windows loader.
        pe = dotnetpefile.DotNetPeFile(file_path=str(path),raise_exc=True)
        method = pe.get_entry_point()
        if method is None or method.get_token() >> 24 != 6:
            details.update(status='unsupported',reason='No managed MethodDef entry point.')
            return details
        details['entry_token'] = method.get_token()
        params = method.get_param_types()
        if not method.is_static_method() or len(params)>1:
            details.update(status='unsupported',reason='Unsupported managed entry-point signature.')
            return details
        emulator = net_emulator.DotNetEmulator(method,timeout_seconds=TIME_LIMIT,
                break_on_unsupported=False,ignore_security_exceptions=False)
        if params:
            if not isinstance(params[0],net_sigs.SZArraySig):
                details.update(status='unsupported',reason='Entry-point arguments are not a supported array.')
                return details
            # Only the standard empty string[] entry-point argument is provided.
            string_type = pe.get_type_by_full_name(b'System.String')
            if string_type is None:
                details.update(status='unsupported',reason='System.String metadata unavailable for argv.')
                return details
            element = params[0].get_next()
            # If the signature cannot establish the expected element type,
            # do not provide guessed values or execute an arbitrary method.
            if element is None or element.get_element_type() != 0x0e:
                details.update(status='unsupported',reason='Entry-point argument element type unavailable.')
                return details
            emulator.setup_method_params([net_emu_types.DotNetArray(emulator,0,string_type,True)])
        else:
            emulator.setup_method_params([])
        # The Invalid opcode is the upstream fallback handler; it observes
        # instructions without suppressing their default handlers.
        emulator.get_appdomain().register_instr_handler(net_opcodes.Opcodes.Invalid,observe,None)
        emulator.run_function()
        if method.has_return_value():
            result = emulator.get_stack().pop_obj()
            if isinstance(result,net_emu_types.DotNetInt32):
                data=result.as_bytes()
                if len(data)==4:
                    details['return_i32']=int.from_bytes(data,'little',signed=True)
        details.update(status='reported',reason=('Managed entry point returned with simulated UI initialization.'
                       if details['simulated_ui_calls'] else 'Managed entry point returned.'))
    except Exception as exc:
        details.update(status='partial' if details['instructions'] > 0 else 'failed',
                       reason=f'{type(exc).__name__}: {str(exc)[:650]}')
    return details

def main():
    path=Path(sys.argv[1])
    with path.open('rb') as stream:
        digest=hashlib.file_digest(stream,'sha256').hexdigest()
    # Third-party diagnostics are isolated from the machine-readable report.
    with contextlib.redirect_stdout(sys.stderr):
        result=analyze(path)
    print(json.dumps({'schema':1,'tool':'dotnetutils','version':importlib.metadata.version('dotnetutils'),
                      'source_revision':REVISION,'sha256':digest,'details':result},allow_nan=False))

if __name__ == '__main__':
    main()
