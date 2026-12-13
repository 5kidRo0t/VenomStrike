# SPDX-License-Identifier: GPL-3.0-or-later
from .container_manager import run_emulator
from .speakeasy_parser import parse_report

def scan_speakeasy(sample, output_dir, write_json):
    raw = run_emulator(sample)
    report, summary = parse_report(raw)
    write_json(output_dir / 'speakeasy.json', report)
    write_json(output_dir / 'speakeasy_summary.json', summary)
    return summary
