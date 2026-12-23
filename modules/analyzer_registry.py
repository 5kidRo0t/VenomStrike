# SPDX-License-Identifier: GPL-3.0-or-later
"""Registry for structured analyzers; existing text reports remain compatible."""
from dataclasses import dataclass
from typing import Callable

from functools import partial
from .analyzers import capa, intelligence, managed_static
from .analysis_progress import report_stage
from .cancellation import checkpoint
from .container_manager import ContainerCleanupError


@dataclass(frozen=True)
class Analyzer:
    key: str
    label: str
    report: str
    image_role: str
    scan: Callable
    summary_schema: int
    context: bool = False
    managed_only: bool = False


STRUCTURED_ANALYZERS = (
    Analyzer('capa', 'capa capabilities', capa.REPORT, 'static', capa.scan, capa.SUMMARY_SCHEMA),
    *(Analyzer(key, label, f'{key}.json', 'static', partial(intelligence.scan,key),
               intelligence.SCHEMA, context=True, managed_only=(key == 'dotnet'))
      for key,label in intelligence.LABELS.items()),
    *(Analyzer(key, label, managed_static.REPORTS[key], 'static', partial(managed_static.scan,key),
               managed_static.SCHEMA, managed_only=True)
      for key,label in (('cil','dncil static disassembly'),('ilspy','ILSpy C# decompilation'))),
)
STRUCTURED_REPORTS = {'capa': capa.REPORT, **managed_static.REPORTS}
STRUCTURED_STATUS_KEYS = tuple(engine.key for engine in STRUCTURED_ANALYZERS)


def run_structured(sample, output_dir, metadata, images, save):
    """Record each result independently, including failure, without changing risk scoring."""
    for analyzer in STRUCTURED_ANALYZERS:
        checkpoint()
        key = analyzer.key
        status_key, summary_key, error_key = f'{key}_status', f'{key}_summary', f'{key}_error'
        report_stage(key)
        pe = metadata.get('pe') or {}
        if analyzer.managed_only and not intelligence.managed(pe):
            metadata[status_key] = 'not_applicable' if pe.get('clr') == 'none' else 'unsupported'
            metadata.pop(error_key,None)
            metadata.pop(summary_key,None)
            if metadata[status_key] == 'unsupported':
                metadata[error_key] = 'CLR metadata could not be established.'
            save()
            continue
        record = images.get(analyzer.image_role)
        used = metadata.setdefault('analysis_engines', {})
        previous = metadata.get(summary_key)
        # A summary is the durable analysis record. Explicit raw-report deletion
        # does not invalidate this cache or cause automatic regeneration.
        if (metadata.get(status_key) == 'completed' and isinstance(previous, dict)
                and previous.get('schema') == analyzer.summary_schema
                and previous.get('sha256') == metadata['sha256']
                and record and used.get(key) == record):
            continue
        metadata[status_key] = 'running'
        metadata.pop(error_key, None)
        save()
        try:
            args = (sample, output_dir, metadata['sha256'])
            status, summary, reason = analyzer.scan(*args, pe) if analyzer.context else analyzer.scan(*args)
        except ContainerCleanupError as error:
            metadata[status_key] = 'failed'
            metadata[error_key] = str(error)[:1200]
            save()
            raise
        if summary is not None:
            metadata[summary_key] = summary
            if record:
                used[key] = record
        metadata[status_key] = status
        if reason:
            metadata[error_key] = reason
        save()
    return all(metadata.get(f'{analyzer.key}_status') in ('completed','not_applicable') for analyzer in STRUCTURED_ANALYZERS)
