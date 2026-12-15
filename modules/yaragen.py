#!/usr/bin/env python3

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path
import tempfile
if __package__:
    from .container_manager import run_isolated, ContainerError, PE_IMAGE, INPUT
    from .clamav_scanner import scan_clamav
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from modules.container_manager import run_isolated, ContainerError, PE_IMAGE, INPUT
    from modules.clamav_scanner import scan_clamav

CHUNK_SIZE = 1024 * 1024
MAX_FILE_SIZE = 100 * 1024 * 1024

def calculate_hashes(file_path):
    algorithms = {
        "md5": hashlib.md5(),
        "sha256": hashlib.sha256(),
        "sha512": hashlib.sha512()
    }

    with file_path.open("rb") as sample:
        while chunk := sample.read(CHUNK_SIZE):
            for digest in algorithms.values():
                digest.update(chunk)

    return {
        name: digest.hexdigest()
        for name, digest in algorithms.items()
    }

def detect_malware_name(sample_path, md5):
    result = scan_clamav(sample_path)
    if result['status'] == 'detected':
        return result['signature'], 'DETECTED'
    if result['status'] == 'undetected':
        return f'Unknown_{md5}', 'CLEAN'
    return f'Unknown_{md5}', 'CLAMAV_ERROR'

def yara_identifier(name):
    identifier = re.sub(
        r"[^A-Za-z0-9_]",
        "_",
        name
    )

    if not identifier:
        identifier = "sample"

    elif identifier[0].isdigit():
        identifier = f"sample_{identifier}"

    return identifier

def yara_string(value):
    replacements = {
        "\\": "\\\\",
        '"': '\\"',
        "\n": "\\n",
        "\r": "\\r",
        "\t": "\\t"
    }

    return "".join(
        replacements.get(char, char)
        for char in value
    )

def build_rule(file_path, hashes, author, malware_name, clamav_status):
    file_size = file_path.stat().st_size
    rule_name = f"{yara_identifier(malware_name)}_malware"

    md5 = hashes["md5"]
    sha256 = hashes["sha256"]
    sha512 = hashes["sha512"]

    return f'''import "hash"

rule {rule_name}
{{
    meta:
        author = "{yara_string(author)}"
        description = "Exact malware sample identification"
        filename = "{yara_string(file_path.name)}"
        malware_name = "{yara_string(malware_name)}"
        clamav_status = "{clamav_status}"
        md5 = "{md5}"
        sha256 = "{sha256}"
        sha512 = "{sha512}"

    condition:
        filesize == {file_size} and
        hash.sha256(0, filesize) == "{sha256}"
}}
'''

def validate_with_yara(rule_path, sample_path, expected_rule):
    try:
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copyfile(rule_path, Path(tmp) / 'generated.yar')
            result = run_isolated(PE_IMAGE, sample_path, ['yara', '/rules/generated.yar', INPUT], timeout=30, max_output=1024*1024, rules=tmp)
    except (subprocess.TimeoutExpired, OSError, ContainerError):
        return False

    if result.returncode != 0:
        return False

    matches = [
        line.split(maxsplit=1)[0]
        for line in result.stdout.splitlines()
        if line.strip()
    ]

    return expected_rule in matches

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("sample")
    parser.add_argument("-o", "--output")
    parser.add_argument("--author", default="5kidRo0t")

    args = parser.parse_args()

    sample_path = Path(args.sample).expanduser().resolve()

    if not sample_path.is_file():
        return 1

    try:
        if sample_path.stat().st_size > MAX_FILE_SIZE:
            return 1

        hashes = calculate_hashes(sample_path)

        malware_name, clamav_status = detect_malware_name(
            sample_path,
            hashes["md5"]
        )

        output_path = (
            Path(args.output).expanduser()
            if args.output
            else Path(__file__).resolve().parent / "yar_rules" / f"{sample_path.stem}.yar"
        )

        if output_path.resolve() == sample_path.resolve():
            return 1

        rule = build_rule(
            sample_path,
            hashes,
            args.author,
            malware_name,
            clamav_status
        )

        rule_name = f"{yara_identifier(malware_name)}_malware"
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / 'candidate.yar'
            candidate.write_text(rule, encoding='utf-8')
            if not validate_with_yara(candidate, sample_path, rule_name):
                return 2
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=output_path.parent, delete=False) as handle:
            staged = Path(handle.name)
            try:
                handle.write(rule)
                handle.flush()
                handle.close()
                staged.replace(output_path)
            finally:
                staged.unlink(missing_ok=True)
    except (OSError, EOFError):
        return 1

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
