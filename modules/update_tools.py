# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and smoke-test all four candidate images before switching generation."""
import json
import os
import struct
from pathlib import Path
from . import image_update
from .container_manager import INPUT, CRUN, run_isolated, check_image_availability, recover_containers

PROJECT = Path(__file__).resolve().parents[1]
EXPECTED = {
    'PEFILE_SPEC': 'pefile', 'PEFRAME_SPEC': 'peframe-ds',
    'FLOSS_SPEC': 'flare-floss', 'PLATFORMDIRS_SPEC': 'platformdirs',
    'YARA_PYTHON_SPEC': 'yara-python', 'PYZIPPER_SPEC': 'pyzipper',
    'SPEAKEASY_SPEC': 'speakeasy-emulator',
}
ARGS = {
    'static': ('PEFILE_SPEC', 'PEFRAME_SPEC', 'FLOSS_SPEC', 'PLATFORMDIRS_SPEC',
               'YARA_PYTHON_SPEC', 'PYZIPPER_SPEC'),
    'pe': ('PEFILE_SPEC',), 'clamav': (), 'speakeasy': ('SPEAKEASY_SPEC',),
}


def construct(podman, role, tag, root):
    config = image_update.specs(PROJECT / 'containers/versions.json', EXPECTED)
    directory = root / role
    source = (PROJECT / 'containers/speakeasy/Containerfile' if role == 'speakeasy'
              else PROJECT / f'containers/Containerfile.{role}')
    image_update.copy_input(source, directory / 'Containerfile')
    if role == 'static':
        image_update.copy_input(PROJECT / 'modules/third_party/pecheck.py',
                                directory / 'modules/third_party/pecheck.py')
    if role == 'pe':
        image_update.copy_input(PROJECT / 'containers/inspect_pe.py', directory / 'inspect_pe.py')
    return podman.build(tag, directory, {key: config[key] for key in ARGS[role]})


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
        if candidate:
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
                     description='VenomStrike transactional image updater', before_change=recover_containers))
