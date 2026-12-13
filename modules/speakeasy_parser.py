# SPDX-License-Identifier: GPL-3.0-or-later
import json

def parse_report(raw):
    def invalid_constant(value):
        raise ValueError('Nonstandard JSON constant: ' + value)
    report = json.loads(raw, parse_constant=invalid_constant)
    if not isinstance(report, dict) or not report:
        raise ValueError('Expected a nonempty JSON object.')
    # Schema-neutral until the first real report is available.
    return report, {'top_level_fields': list(report), 'report_bytes': len(raw)}
