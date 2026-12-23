# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and smoke-test all four candidate images before switching generation."""
import json
import hashlib
import os
import struct
import tempfile
from pathlib import Path
from . import image_update
from .analyzers import capa, intelligence, managed_static
from .container_manager import INPUT, CRUN, run_isolated, check_image_availability, recover_containers

PROJECT = Path(__file__).resolve().parents[1]
EXPECTED = {
    'PEFILE_SPEC': 'pefile', 'PEFRAME_SPEC': 'peframe-ds',
    'FLOSS_SPEC': 'flare-floss', 'PLATFORMDIRS_SPEC': 'platformdirs',
    'YARA_PYTHON_SPEC': 'yara-python', 'PYZIPPER_SPEC': 'pyzipper',
    'SPEAKEASY_SPEC': 'speakeasy-emulator', 'CAPA_SPEC': 'flare-capa',
    'DIE_SPEC':'die-python', 'DNFILE_SPEC':'dnfile', 'DNCIL_SPEC':'dncil',
    'LIGHTGBM_SPEC':'lightgbm', 'SIGNIFY_SPEC':'signify',
}
ARGS = {
    'static': ('PEFILE_SPEC', 'PEFRAME_SPEC', 'FLOSS_SPEC', 'PLATFORMDIRS_SPEC',
               'YARA_PYTHON_SPEC', 'PYZIPPER_SPEC', 'CAPA_SPEC', 'DIE_SPEC',
               'DNFILE_SPEC', 'DNCIL_SPEC', 'LIGHTGBM_SPEC','SIGNIFY_SPEC'),
    'pe': ('PEFILE_SPEC',), 'clamav': (), 'speakeasy': ('SPEAKEASY_SPEC',),
}


def prepare_context(role, root):
    config = image_update.specs(PROJECT / 'containers/versions.json', EXPECTED)
    if config['CAPA_SPEC'] != 'flare-capa==' + capa.ENGINE:
        raise ValueError('capa must match the pinned rules and signatures release.')
    if config['DNCIL_SPEC'] != 'dncil==' + managed_static.DN_CIL_VERSION:
        raise ValueError('dncil must match the reviewed static report adapter version.')
    directory = root / role
    source = (PROJECT / 'containers/speakeasy/Containerfile' if role == 'speakeasy'
              else PROJECT / f'containers/Containerfile.{role}')
    image_update.copy_input(source, directory / 'Containerfile')
    if role == 'static':
        image_update.copy_input(PROJECT / 'modules/third_party/pecheck.py',
                                directory / 'modules/third_party/pecheck.py')
        for name in ('inspect_intel.py','ember_models.json','fetch_ember_models.py','inspect_cil.py','fetch_ilspy.py'):
            image_update.copy_input(PROJECT / 'containers' / name, directory / 'containers' / name)
    if role == 'pe':
        image_update.copy_input(PROJECT / 'containers/inspect_pe.py', directory / 'inspect_pe.py')
    return directory, {key: config[key] for key in ARGS[role]}


def construct(podman, role, tag, root):
    directory, args = prepare_context(role, root)
    return podman.build(tag, directory, args)


def preflight():
    with tempfile.TemporaryDirectory(prefix='venomstrike-preflight-') as tmp:
        for role in image_update.state.ROLES:
            prepare_context(role, Path(tmp))


def managed_header_fixture():
    """A synthetic PE header and non-executable data, no instructions or program."""
    data = bytearray(0x400)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, 0x14c, 1, 0, 0, 0, 224, 0x0102)
    op = 0x98
    struct.pack_into('<H', data, op, 0x10b)
    struct.pack_into('<III', data, op+20, 0x1000, 0x1000, 0x400000)
    struct.pack_into('<II', data, op+32, 0x1000, 0x200)
    struct.pack_into('<HH', data, op+40, 4, 0)
    struct.pack_into('<II', data, op+56, 0x2000, 0x200)
    struct.pack_into('<H', data, op+68, 3)
    struct.pack_into('<IIIIII', data, op+72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    section = op+224
    data[section:section+8] = b'.rdata\0\0'
    struct.pack_into('<IIIIIIHHI', data, section+8, 0x200, 0x1000, 0x200, 0x200,
                     0, 0, 0, 0, 0x40000040)
    struct.pack_into('<II', data, op+96+14*8, 0x1000, 72)
    struct.pack_into('<IHHIII', data, 0x200, 72, 2, 5, 0x1080, 32, 1)
    data[0x280:0x284] = b'BSJB'
    return bytes(data)


def managed_metadata_fixture():
    """Minimal managed metadata tables, not a runnable .NET assembly."""
    data = bytearray(managed_header_fixture())
    strings = b'\0SmokeModule\0SmokeAssembly\0'
    table = struct.pack('<IBBBBQQII',0,2,0,0,1,(1<<0)|(1<<32),0,1,1)
    table += struct.pack('<HHHHH',0,1,1,0,0)
    table += struct.pack('<IHHHHIHHH',0x8004,1,0,0,0,0,0,13,0)
    streams = [(b'#~',table),(b'#Strings',strings),(b'#GUID',bytes(16)),(b'#Blob',b'\0')]
    version = b'v4.0.30319\0\0'
    root = struct.pack('<IHHII',0x424a5342,1,1,0,len(version))+version+struct.pack('<HH',0,len(streams))
    offset = len(root)+sum(8+((len(name)+1+3)//4)*4 for name,_ in streams)
    payload = bytearray()
    for name,value in streams:
        name = (name+b'\0').ljust(((len(name)+1+3)//4)*4,b'\0')
        root += struct.pack('<II',offset+len(payload),len(value))+name
        payload.extend(value)
        payload.extend(bytes((-len(payload)) % 4))
    metadata = root + payload
    struct.pack_into('<I',data,0x20c,len(metadata))
    data[0x280:0x280+len(metadata)] = metadata
    return bytes(data)


def managed_entry_fixture(with_args=False, *, ui_call=None, duplicate_assembly=False):
    """Harmless CIL fixture returning 42, optionally with a synthetic UI call/invalid table."""
    data = bytearray(managed_header_fixture()) + bytearray(0x400)
    op = 0x98
    section = op+224
    data[section:section+8] = b'.text\0\0\0'
    struct.pack_into('<IIIIIIHHI',data,section+8,0x600,0x1000,0x600,0x200,0,0,0,0,0x60000020)
    struct.pack_into('<I',data,op+4,0x600)
    strings=bytearray(b'\0')
    def string(name):
        index=len(strings); strings.extend(name.encode()+b'\0'); return index
    module,modtype,program,main,assembly,mscorlib,system,obj,st,arr = map(string,(
        'SmokeModule','<Module>','SmokeProgram','Main','SmokeAssembly','mscorlib','System','Object','String','Array'))
    signature = b'\x00\x01\x08\x1d\x0e' if with_args else b'\x00\x00\x08'
    blobs=b'\0'+bytes([len(signature)])+signature
    mscorlib_key=len(blobs)
    blobs+=b'\x08\xb7\x7a\x5c\x56\x19\x34\xe0\x89'
    if ui_call not in (None,'supported','unknown','other_assembly'):
        raise ValueError('Unknown smoke fixture mode.')
    if ui_call:
        forms=string('System.Windows.Forms' if ui_call!='other_assembly' else 'SmokeExternal')
        forms_namespace=string('System.Windows.Forms')
        application=string('Application')
        call_name=string('EnableVisualStyles' if ui_call!='unknown' else 'UnknownSmokeMethod')
        ui_signature=len(blobs)
        blobs+=b'\x03\x00\x00\x01'
        forms_key=len(blobs)
        blobs+=b'\x08\xb7\x7a\x5c\x56\x19\x34\xe0\x89'
    counts={0:1,1:4 if ui_call else 3,2:2,6:1,32:2 if duplicate_assembly else 1,35:2 if ui_call else 1}
    if ui_call:
        counts[10]=1
    valid=sum(1<<n for n in counts)
    table=struct.pack('<IBBBBQQ',0,2,0,0,1,valid,0)
    table+=b''.join(struct.pack('<I',counts[n]) for n in sorted(counts))
    table+=struct.pack('<HHHHH',0,module,1,0,0)
    table+=struct.pack('<HHH',6,obj,system)
    table+=struct.pack('<HHH',6,st,system)
    table+=struct.pack('<HHH',6,arr,system)
    if ui_call:
        table+=struct.pack('<HHH',10,application,forms_namespace)
    table+=struct.pack('<IHHHHH',0,modtype,0,0,1,1)
    table+=struct.pack('<IHHHHH',1,program,0,5,1,1)
    table+=struct.pack('<IHHHHH',0x1500,0,0x0016,main,1,1)
    if ui_call:
        table+=struct.pack('<HHH',33,call_name,ui_signature)
    assembly_row=struct.pack('<IHHHHIHHH',0x8004,1,0,0,0,0,0,assembly,0)
    table+=assembly_row*(2 if duplicate_assembly else 1)
    table+=struct.pack('<HHHHIHHHH',4,0,0,0,0,mscorlib_key,mscorlib,0,0)
    if ui_call:
        table+=struct.pack('<HHHHIHHHH',4,0,0,0,0,forms_key,forms,0,0)
    streams=[(b'#~',table),(b'#Strings',bytes(strings)),(b'#GUID',bytes(range(16))),(b'#Blob',blobs),(b'#US',b'\0')]
    streams=[(name,value.ljust((len(value)+3)//4*4,b"\0")) for name,value in streams]
    version=b'v4.0.30319\0\0'
    root=struct.pack('<IHHII',0x424a5342,1,1,0,len(version))+version+struct.pack('<HH',0,len(streams))
    offset=len(root)+sum(8+((len(name)+4)//4)*4 for name,_ in streams)
    payload=bytearray()
    for name,value in streams:
        name=(name+b'\0').ljust(((len(name)+4)//4)*4,b'\0')
        root+=struct.pack('<II',offset+len(payload),len(value))+name
        payload.extend(value)
        payload.extend(bytes((-len(payload))%4))
    metadata=root+payload
    struct.pack_into('<I',data,0x20c,len(metadata))
    struct.pack_into('<I',data,0x214,0x06000001)
    data[0x280:0x280+len(metadata)]=metadata
    code=(b'\x28\x01\x00\x00\x0a' if ui_call else b'')+b'\x1f\x2a\x2a'
    data[0x700:0x701+len(code)]=bytes([(len(code)<<2)|2])+code
    return bytes(data)


def native_header_fixture():
    """Minimal inert PE for parser smoke tests only; never executed."""
    data = bytearray(managed_header_fixture())
    op = 0x98
    struct.pack_into('<I', data, op+4, 0x200)  # SizeOfCode
    struct.pack_into('<I', data, op+16, 0x1000)  # entry point
    struct.pack_into('<II', data, op+96+14*8, 0, 0)  # no CLR
    section = op+224
    data[section:section+8] = b'.text\0\0\0'
    struct.pack_into('<I', data, section+36, 0x60000020)
    data[0x200:] = b'\0' * 0x200
    data[0x200:0x203] = b'\x31\xc0\xc3'  # return zero; static analysis only
    data[0x240:0x25a] = b'VenomStrike capa smoke\0'.ljust(26, b'\0')
    return bytes(data)


def verify(role, image, root, candidate):
    sample = root / 'safe-test.txt'
    sample.write_text('VenomStrike installer smoke test\n', encoding='ascii')
    available, reason = check_image_availability(image)
    if not available:
        raise RuntimeError(f'{role}: {reason}')
    memory = {'memory_mb': 4096} if role == 'clamav' else {}

    def test(command, **kwargs):
        result = run_isolated(image, sample, command, **memory, **kwargs)
        if result.returncode:
            raise RuntimeError(f'{role}: exit {result.returncode}\n'
                               f'{result.stderr[:3000]}\n{result.stdout[:2000]}')
        return result.stdout.strip()

    # Check the effective boundary with synthetic data, not only CLI flags.
    namespaces = ('user', 'mnt', 'pid', 'net', 'ipc')
    host_ns = [os.readlink(f'/proc/self/ns/{name}') for name in namespaces]
    test(['/bin/sh', '-ec', '''
test "$(id -u)" != 0
grep -Eq '^CapEff:[[:space:]]+0+$' /proc/self/status
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/self/status
for name in user mnt pid net ipc; do
    test "$(readlink "/proc/self/ns/$name")" != "$1"
    shift
done
test -r /input/sample.exe
test ! -w /input/sample.exe
awk '$2=="/" && $4 ~ /(^|,)ro(,|$)/ {ok=1} END{exit !ok}' /proc/mounts
awk '$2=="/input/sample.exe" && $4 ~ /(^|,)ro(,|$)/ && $4 ~ /(^|,)noexec(,|$)/ {ok=1} END{exit !ok}' /proc/mounts
awk -F: 'NR>2 && $1 !~ /^ *lo *$/ {bad=1} END{exit bad}' /proc/net/dev
test ! -e /run/podman/podman.sock
test ! -e /var/run/docker.sock
test ! -e /dev/kvm
''', 'verify', *host_ns])
    versions = {}

    def apt(*packages):
        output = test(['dpkg-query', '-W', '-f=${Package}\t${Version}\n', *packages])
        for line in output.splitlines():
            name, version = line.split('\t', 1)
            versions[name] = version

    def pip(python, *packages):
        output = test([python, '-c',
            'import importlib.metadata as m,json,sys; print(json.dumps({n:m.version(n) for n in sys.argv[1:]}))',
            *packages])
        versions.update(json.loads(output))

    if role == 'static':
        for command in (['binwalk', '--help'], ['pecheck.py', '-h'], ['peframe', '-h'],
                        ['exiftool', '-ver'], ['floss', '-h'], ['strings', '--version']):
            test(command)
        if 'VenomStrike installer smoke test' not in test(['strings', INPUT]):
            raise RuntimeError('strings did not read the synthetic sample.')
        test(['binwalk', INPUT])
        test(['python', '-c', 'import pefile,yara,pyasn1,pyzipper; from floss.main import main'])
        # Test capa even when rolling back: a pre-capa image is incompatible
        # with this application release and must not silently become active.
        if test(['/opt/capa/bin/capa', '--version']) != 'capa ' + capa.ENGINE:
            raise RuntimeError('Unexpected capa version.')
        if test(['cat', '/opt/capa-data/rules-revision']) != capa.RULES_REVISION:
            raise RuntimeError('Unexpected capa rules revision.')
        if test(['cat', '/opt/capa-data/source-revision']) != capa.SOURCE_REVISION:
            raise RuntimeError('Unexpected capa source revision.')
        sample.write_bytes(native_header_fixture())
        output = test(list(capa.COMMAND), timeout=capa.TIMEOUT, memory_mb=capa.MEMORY_MB,
                      max_output=capa.MAX_REPORT + 1024*1024)
        capa.parse_report(output.encode('utf-8'), hashlib.sha256(sample.read_bytes()).hexdigest())
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        for model in intelligence.MODEL_HASHES:
            output = test(intelligence.command('ember',model), timeout=intelligence.TIMEOUT, memory_mb=intelligence.MEMORY_MB)
            intelligence.parse_report(output.encode('utf-8'),'ember',digest,model)
        for key in ('die',):
            output = test(intelligence.command(key),timeout=intelligence.TIMEOUT,memory_mb=intelligence.MEMORY_MB)
            summary = intelligence.parse_report(output.encode('utf-8'),key,digest)
        test(['/opt/intel/bin/python','-c','import dnfile; assert dnfile.dnPE("/input/sample.exe").net is None'])
        sample.write_bytes(managed_metadata_fixture())
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        output = test(intelligence.command('dotnet'),timeout=intelligence.TIMEOUT,memory_mb=intelligence.MEMORY_MB)
        managed = intelligence.parse_report(output.encode('utf-8'),'dotnet',digest)
        if managed.get('assembly') != ['SmokeAssembly']:
            raise RuntimeError('dnfile did not parse the synthetic managed metadata fixture.')
        # Contrast the metadata validation finding with a second parser.
        sample.write_bytes(managed_entry_fixture(duplicate_assembly=True))
        digest=hashlib.sha256(sample.read_bytes()).hexdigest()
        output=test(intelligence.command('dotnet'),timeout=intelligence.TIMEOUT,memory_mb=intelligence.MEMORY_MB)
        invalid_metadata=intelligence.parse_report(output.encode('utf-8'),'dotnet',digest)
        if invalid_metadata['table_counts']['Assembly']!=2:
            raise RuntimeError('dnfile did not identify duplicate Assembly rows in the inert fixture.')
        # Verify the static tools against synthetic IL, without invoking it.
        sample.write_bytes(managed_entry_fixture())
        digest=hashlib.sha256(sample.read_bytes()).hexdigest()
        output=test(managed_static.command('cil'),timeout=managed_static.TIMEOUT,memory_mb=managed_static.MEMORY_MB)
        disassembly=managed_static.parse_cil(output.encode('utf-8'),digest)
        if disassembly['methods_disassembled'] != 1 or disassembly['instruction_count'] != 2 or disassembly['limitations']:
            raise RuntimeError(f'dncil did not disassemble the benign fixture: {disassembly}')
        if 'ilspycmd: '+managed_static.ILSPY_VERSION not in test(['/opt/dotnet/dotnet','/opt/ilspy/ilspycmd.dll','--version']):
            raise RuntimeError('Unexpected ILSpyCmd version.')
        output=test(managed_static.command('ilspy'),timeout=managed_static.TIMEOUT,memory_mb=managed_static.MEMORY_MB)
        managed_static.parse_ilspy(output.encode('utf-8'),digest)
        if 'return 42;' not in output:
            raise RuntimeError('ILSpy did not decompile the benign IL fixture.')
        # Recover static evidence despite duplicate Assembly rows; do not repair metadata.
        sample.write_bytes(managed_entry_fixture(duplicate_assembly=True))
        digest=hashlib.sha256(sample.read_bytes()).hexdigest()
        output=test(managed_static.command('cil'),timeout=managed_static.TIMEOUT,memory_mb=managed_static.MEMORY_MB)
        malformed=managed_static.parse_cil(output.encode('utf-8'),digest)
        if malformed['assembly_rows']!=2 or malformed['methods_disassembled']!=1 or not malformed['limitations']:
            raise RuntimeError('dncil did not report recoverable malformed CLR metadata.')
        if candidate:
            pip('/opt/intel/bin/python','thrember','lightgbm','signify','oscrypto','die-python','dnfile','dncil')
            versions['ILSpyCmd']=managed_static.ILSPY_VERSION
            versions['.NET runtime']=test(['/opt/dotnet/dotnet','--list-runtimes'])
            actual=test(['sha256sum','/opt/inspect_cil.py']).split()[0]
            if actual!=hashlib.sha256((PROJECT/'containers/inspect_cil.py').read_bytes()).hexdigest():
                raise RuntimeError('CIL adapter SHA256 does not match candidate source.')
            versions['CIL adapter SHA256']=actual
            versions['EMBER2024 source commit'] = intelligence.SOURCE
            versions['oscrypto source commit'] = '1547f535001ba568b239b8797465536759c742a3'
            for model,digest in intelligence.MODEL_HASHES.items():
                versions[f'EMBER2024 {model} SHA256'] = digest
            pip('/opt/capa/bin/python', 'flare-capa')
            versions['capa rules commit'] = capa.RULES_REVISION
            versions['capa signatures source commit'] = capa.SOURCE_REVISION
            apt('binwalk', 'python3-binwalk', 'binutils', 'libimage-exiftool-perl')
            pip('python', 'pefile', 'peframe-ds', 'flare-floss', 'platformdirs', 'yara-python', 'pyzipper')
            versions['pecheck.py SHA256'] = test(['sha256sum', '/opt/tools/bin/pecheck.py']).split()[0]
            if not versions['binwalk'].startswith('2.4.'):
                raise RuntimeError('Unexpected Binwalk version; review its CLI compatibility.')
    elif role == 'pe':
        output = test(['python3', '/opt/inspect_pe.py', INPUT])
        if json.loads(output) != {'invalid': 'The submitted file is not a valid PE.'}:
            raise RuntimeError('PE inspector did not reject harmless non-PE input.')
        rules = root / 'test-rules'
        rules.mkdir(exist_ok=True)
        (rules / 'check.yar').write_text(
            'rule InstallerCheck { strings: $a = "VenomStrike installer smoke test" condition: $a }\n')
        if 'InstallerCheck' not in test(['yara', '/rules/check.yar', INPUT], rules=rules):
            raise RuntimeError('YARA did not match the synthetic file.')
        if candidate:
            # Exercise the actual PE inspector's CLR compatibility contract,
            # without loading or emulating a real Windows program.
            sample.write_bytes(managed_header_fixture())
            pe = json.loads(test(['python3', '/opt/inspect_pe.py', INPUT])).get('pe', {})
            if pe.get('architecture') != 'x86' or pe.get('clr') != 'il_only':
                raise RuntimeError('PE inspector no longer classifies the synthetic CLR header correctly.')
            apt('yara')
            pip('python3', 'pefile')
    elif role == 'clamav':
        result = test(['clamscan', '--no-summary', '--allmatch=yes',
                       '--alert-exceeds-max=yes', '--max-filesize=100M',
                       '--max-scansize=400M', '--', INPUT],
                      timeout=180, database='/var/lib/clamav')
        if f'{INPUT}: OK' not in result:
            raise RuntimeError('ClamAV did not report the synthetic file as OK.')
        if candidate:
            apt('clamav')
    elif role == 'speakeasy':
        output = test(['speakeasy', '--help'], timeout=60)
        for flag in ('--no-auto-mount', '--limits-per-run-time', '--limits-total-time'):
            if flag not in output:
                raise RuntimeError(f'Speakeasy CLI missing {flag}.')
        if candidate:
            pip('python3', 'speakeasy-emulator')
    else:
        raise ValueError(f'Unexpected role {role}')
    print(f'[OK] {role}: isolated runtime and tool smoke tests passed', flush=True)
    return versions


if __name__ == '__main__':
    raise SystemExit(image_update.main(construct, verify,
                     flags=('--cgroup-manager=systemd', '--runtime=' + CRUN),
                     description='VenomStrike clean image updater', before_change=recover_containers, preflight=preflight))
