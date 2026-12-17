# SPDX-License-Identifier: GPL-3.0-or-later
import json
import math
from .scoring_engine import emulation_scoring_summary

def parse_report(raw):
    def invalid_constant(value):
        raise ValueError('Nonstandard JSON constant: ' + value)
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError('Report too large.')
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('Duplicate JSON key.')
            result[key] = value
        return result
    try:
        report = json.loads(raw, parse_constant=invalid_constant, object_pairs_hook=unique_pairs)
    except RecursionError as exc:
        raise ValueError('Report nesting too deep.') from exc
    stack = [(iter((report,)), 0)]
    count = 0
    while stack:
        iterator, depth = stack[-1]
        try:
            value = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        count += 1
        if count > 1000000 or depth > 64:
            raise ValueError('Report complexity limit exceeded.')
        if isinstance(value, dict):
            stack.append((iter(value.values()), depth + 1))
        elif isinstance(value, list):
            stack.append((iter(value), depth + 1))
        elif isinstance(value, float) and not math.isfinite(value):
            raise ValueError('Nonfinite JSON number.')
    if not isinstance(report, dict) or not report:
        raise ValueError('Expected a nonempty JSON object.')
    return report, {'top_level_fields': list(report), 'report_bytes': len(raw),
                    'scoring': emulation_scoring_summary(report)}
