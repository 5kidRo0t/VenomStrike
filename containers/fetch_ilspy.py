# SPDX-License-Identifier: GPL-3.0-or-later
"""Build-time only: install hash-verified upstream runtime and ILSpy tool."""
import hashlib
from pathlib import Path
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile

RUNTIME_VERSION = '10.0.16'
RUNTIME_URL = f'https://builds.dotnet.microsoft.com/dotnet/Runtime/{RUNTIME_VERSION}/dotnet-runtime-{RUNTIME_VERSION}-linux-x64.tar.gz'
RUNTIME_SHA512 = 'b4cd850a1a2e35254220372ee825feca202df3f51d869c14e7b98ea348ee125c3bbc4f6fa41270f73041d3a167cac2010f148aa2e3070c7791eeb75ad706265d'
ILSPY_VERSION = '10.1.1.8388'
ILSPY_URL = f'https://api.nuget.org/v3-flatcontainer/ilspycmd/{ILSPY_VERSION}/ilspycmd.{ILSPY_VERSION}.nupkg'
ILSPY_SHA256 = '17a8baf571c889516bf8c268e3089156ba4cdfc2192a814206a3233581c9ae77'

def fetch(url, dest, algorithm, expected, limit):
    digest=hashlib.new(algorithm)
    total=0
    with urllib.request.urlopen(url,timeout=60) as source, dest.open('wb') as out:
        while block:=source.read(1024*1024):
            total+=len(block)
            if total>limit:
                raise ValueError('Unexpected download size')
            digest.update(block)
            out.write(block)
    if digest.hexdigest()!=expected:
        raise ValueError('Upstream package hash mismatch: '+url)

def main():
    with tempfile.TemporaryDirectory() as tmp:
        runtime=Path(tmp)/'runtime.tar.gz'
        package=Path(tmp)/'ilspy.nupkg'
        fetch(RUNTIME_URL,runtime,'sha512',RUNTIME_SHA512,128*1024*1024)
        fetch(ILSPY_URL,package,'sha256',ILSPY_SHA256,64*1024*1024)
        dotnet,ilspy=Path('/opt/dotnet'),Path('/opt/ilspy')
        dotnet.mkdir()
        ilspy.mkdir()
        with tarfile.open(runtime) as archive:
            archive.extractall(dotnet,filter='data')
        prefix='tools/net10.0/any/'
        with zipfile.ZipFile(package) as archive:
            for info in archive.infolist():
                if info.is_dir() or not info.filename.startswith(prefix):
                    continue
                relative=Path(info.filename.removeprefix(prefix))
                if relative.is_absolute() or '..' in relative.parts:
                    raise ValueError('Unexpected package path')
                dest=ilspy/relative
                dest.parent.mkdir(parents=True,exist_ok=True)
                with archive.open(info) as source,dest.open('wb') as target:
                    shutil.copyfileobj(source,target)
            # Retain upstream package metadata/README alongside the tools.
            for name in ('ilspycmd.nuspec','README.md'):
                (ilspy/name).write_bytes(archive.read(name))
        if not (ilspy/'ilspycmd.dll').is_file():
            raise ValueError('ILSpy entry point missing')

if __name__=='__main__':
    main()
