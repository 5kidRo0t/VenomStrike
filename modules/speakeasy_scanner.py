# SPDX-License-Identifier: GPL-3.0-or-later
from .container_manager import run_emulator, UnsupportedEmulationError
from .speakeasy_parser import parse_report


def check_compatibility(pe_info):
    if pe_info.get('architecture') not in ('x86', 'x64'):
        raise UnsupportedEmulationError('Speakeasy supports x86/x64 PE files only.')
    if pe_info.get('clr') == 'il_only':
        raise UnsupportedEmulationError('Speakeasy does not support .NET assembly emulation.')


def execution_outcome(report):
    """A valid JSON report is not proof that all execution runs completed."""
    # v2 reports use runs. Older versions can use entry_points.
    runs = report.get('runs', report.get('entry_points'))
    if report.get('error') or report.get('errors'):
        return 'partial', 'Speakeasy reported execution errors or limits.'
    if not isinstance(runs, list) or not runs:
        return 'partial', 'Speakeasy produced no execution run results.'
    if any(not isinstance(run, dict) or not run or run.get('error') or run.get('errors') for run in runs):
        return 'partial', 'One or more Speakeasy runs were incomplete.'
    return 'reported', None


def scan_speakeasy(sample, output_dir, write_json):
    raw = run_emulator(sample)
    report, summary = parse_report(raw)
    status, reason = execution_outcome(report)
    summary['execution_status'] = status
    summary['execution_reason'] = reason
    write_json(output_dir / 'speakeasy.json', report)
    write_json(output_dir / 'speakeasy_summary.json', summary)
    return summary
