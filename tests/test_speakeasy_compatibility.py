# SPDX-License-Identifier: GPL-3.0-or-later
"""Compatibility tests with non-executable synthetic headers and mocked engines."""
import json
import struct
import subprocess
import tempfile
import time
import hashlib
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import venomstrike
from containers import inspect_pe as inspector
from modules import container_manager, sample_repository, speakeasy_scanner
from modules.container_manager import ContainerError, UnsupportedEmulationError
from modules.cape_api import CapeAPIError
from modules.queue_manager import AnalysisQueue
from modules.sample_view import build_view
from modules.scoring_engine import local_score


def header_fixture(clr=None, *, flags=1, native_header=False, machine=0x14c):
    """Minimal PE header + non-executable data section; not runnable code."""
    data = bytearray(0x400)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 0x84, machine, 1, 0, 0, 0, 224, 0x0102)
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
    struct.pack_into('<IIIIIIHHI', data, section+8, 0x200, 0x1000, 0x200,
                     0x200, 0, 0, 0, 0, 0x40000040)
    if clr is not None:
        struct.pack_into('<II', data, op+96+14*8, 0x1000, 72)
        struct.pack_into('<IHHIII', data, 0x200, 72, 2, 5, 0x1080, 32, flags)
        if native_header:
            struct.pack_into('<II', data, 0x240, 0x10c0, 16)
        data[0x280:0x284] = b'BSJB' if clr == 'valid' else b'BAD!'
    return data


class CLRTests(unittest.TestCase):
    def inspect(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp)/'header.bin'
            sample.write_bytes(data)
            return inspector.inspect_pe(sample)

    def test_native_managed_mixed_and_malformed_headers(self):
        for data, expected in (
                (header_fixture(), 'none'),
                (header_fixture('valid'), 'il_only'),
                (header_fixture('valid', flags=0), 'mixed_or_native'),
                (header_fixture('valid', flags=0x11), 'mixed_or_native'),
                (header_fixture('valid', native_header=True), 'mixed_or_native'),
                (header_fixture('invalid'), 'unknown')):
            with self.subTest(expected=expected):
                info = self.inspect(data)
                self.assertEqual(info['clr'], expected)
                self.assertEqual(info['architecture'], 'x86')

    def test_inspector_contract_accepts_old_and_new_but_rejects_bad_clr(self):
        info = self.inspect(header_fixture('valid'))
        for value in (info, {k:v for k,v in info.items() if k != 'clr'}):
            with patch.object(venomstrike, 'run_isolated',
                              return_value=subprocess.CompletedProcess([], 0, json.dumps({'pe':value}), '')):
                parsed = venomstrike.inspect_pe('/unused')
            self.assertEqual(parsed['clr'], value.get('clr','unknown'))
        with patch.object(venomstrike, 'run_isolated',
                          return_value=subprocess.CompletedProcess([], 0, json.dumps({'pe':{**info, 'clr':'bogus'}}), '')):
            with self.assertRaises(ContainerError):
                venomstrike.inspect_pe('/unused')


class EmulationTests(unittest.TestCase):
    def test_compatibility_gate(self):
        for clr in ('none','mixed_or_native','unknown'):
            speakeasy_scanner.check_compatibility({'architecture':'x86','clr':clr})
        for pe in ({'architecture':'x64','clr':'il_only'}, {'architecture':'ARM64','clr':'none'}):
            with self.assertRaises(UnsupportedEmulationError):
                speakeasy_scanner.check_compatibility(pe)

    def test_exact_engine_rejection_not_a_generic_failure(self):
        result = subprocess.CompletedProcess([], 1, b'', b'* Finished emulating error: .NET assemblies are not currently supported')
        with patch.object(container_manager, 'run_isolated', return_value=result):
            with self.assertRaises(UnsupportedEmulationError):
                container_manager.run_emulator('/unused')
        with patch.object(container_manager, 'run_isolated',
                          return_value=subprocess.CompletedProcess([], 1,b'',b'Unsupported API: example')):
            with self.assertRaises(ContainerError) as err:
                container_manager.run_emulator('/unused')
            self.assertNotIsInstance(err.exception, UnsupportedEmulationError)

    def test_partial_and_complete_reports(self):
        for report, status in (
            ({'runs':[{'api_call_count':4,'error':{}}]}, 'reported'),
            ({'runs':[{'error':{'type':'per_run_time_limit'}}]}, 'partial'),
            ({'runs':[{'api_call_count':4}],'errors':[{'type':'unsupported_api'}]}, 'partial'),
            ({'runs':[]},'partial'),
            ({'entry_points':[{'api_calls':[]}]},'reported'),
        ):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp)
                with patch.object(speakeasy_scanner, 'run_emulator', return_value=json.dumps(report).encode()):
                    summary=speakeasy_scanner.scan_speakeasy('/unused',root,lambda p,v:p.write_text(json.dumps(v)))
                self.assertEqual(summary['execution_status'],status)
                self.assertEqual(json.loads((root/'speakeasy.json').read_text()),report)

    def test_stale_report_is_not_presented_as_current_unsupported_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            report=root/'speakeasy.json'
            report.write_text(json.dumps({'runs':[{'api_call_count':5}]}))
            view=build_view({'speakeasy_status':'unsupported'},root,{'emulation':'speakeasy.json'})
            self.assertEqual(view['emulation'],{})
            self.assertNotIn('emulation',view['reports'])
            self.assertTrue(report.is_file())
            view=build_view({'speakeasy_status':'partial'},root,{'emulation':'speakeasy.json'})
            self.assertIn('emulation',view['reports'])
            self.assertEqual(view['emulation']['api_calls'],5)

    def test_unsupported_ui_hides_old_emulation_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            digest = hashlib.sha256(b'harmless fixture').hexdigest()
            folder = repo/digest
            folder.mkdir()
            (folder/'speakeasy.json').write_text(json.dumps({'runs':[{'api_call_count':5}]}))
            (folder/'metadata.json').write_text(json.dumps({
                'sha256':digest,'filename':'fixture.exe','size':16,
                'pe':{'clr':'il_only','format':'PE32','architecture':'x86'},
                'speakeasy_status':'unsupported',
                'speakeasy_error':'Speakeasy does not support .NET assembly emulation.',
            }))
            with patch.object(venomstrike,'malware_info',repo), patch.object(sample_repository,'MALWARE_DIR',repo):
                client = venomstrike.app.test_client()
                url = '/sample/'+digest
                page = client.get(url,base_url='http://127.0.0.1:8080')
                self.assertEqual(page.status_code,200)
                self.assertIn(b'Native Speakeasy emulation is not applicable',page.data)
                self.assertIn(b'.NET (IL-only)',page.data)
                self.assertNotIn(b'Full emulation report',page.data)
                self.assertEqual(client.get(url+'/report/emulation').status_code,404)
            self.assertTrue((folder/'speakeasy.json').is_file())

    def test_queue_records_partial_when_requested_emulator_is_unsupported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = root/'fixture'
            sample.write_bytes(b'harmless')
            digest = hashlib.sha256(sample.read_bytes()).hexdigest()
            def analyze(source, **options):
                return {'sha256':digest,'static_status':'completed',
                        'speakeasy_status':'unsupported','speakeasy_error':'unsupported'}
            queue = AnalysisQueue(root/'Queue',analyze,lambda source:digest)
            try:
                queue.enqueue(sample,'fixture.exe','speakeasy')
                for _ in range(100):
                    row=queue.jobs()[0]
                    if row['status']=='partial':
                        break
                    time.sleep(.02)
                self.assertEqual(row['status'],'partial')
                self.assertEqual(row['error'],'unsupported')
                queue.begin_shutdown_if_idle()
            finally:
                queue.close()

    def test_queue_completes_when_native_emulation_not_applicable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            sample=root/'fixture'
            sample.write_bytes(b'harmless')
            digest=hashlib.sha256(sample.read_bytes()).hexdigest()
            def analyze(source, **options):
                return {'sha256':digest,'static_status':'completed',
                        'speakeasy_status':'not_applicable','emulation_status':'not_applicable'}
            queue=AnalysisQueue(root/'Queue',analyze,lambda source:digest)
            try:
                queue.enqueue(sample,'fixture.exe','emulation')
                for _ in range(100):
                    row=queue.jobs()[0]
                    if row['status']=='completed':
                        break
                    time.sleep(.02)
                self.assertEqual(row['status'],'completed')
                self.assertIsNone(row['error'])
                queue.begin_shutdown_if_idle()
            finally:
                queue.close()

    def test_partial_report_keeps_positive_evidence(self):
        metadata={'speakeasy_status':'partial','speakeasy_summary':{'scoring':
            {'version':1,'observed_api_events':True,'signals':['remote_memory_activity']}}}
        score=local_score(metadata)
        self.assertIn('Emulation API events (partial)',score['coverage'])
        self.assertEqual(score['verdict'],'unknown')
        metadata['speakeasy_status']='unsupported'
        self.assertEqual(local_score(metadata)['verdict'],'unknown')


class PipelineTests(unittest.TestCase):
    def run_pipeline(self, pe, scan_effect, expected, *, use_cape=False, capa_fails=False):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root=Path(tmp)
            repository=root/'Malware_Info'
            repository.mkdir()
            sample=root/'test.bin'
            sample.write_bytes(b'harmless pipeline fixture')
            def mock(obj,name,**kwargs):
                return stack.enter_context(patch.object(obj,name,**kwargs))
            mock(venomstrike,'malware_info',new=repository)
            mock(sample_repository,'MALWARE_DIR',new=repository)
            mock(venomstrike,'check_image_availability',return_value=(True,'fixture'))
            mock(venomstrike,'inspect_pe',return_value=pe)
            mock(venomstrike,'register_hashes')
            from modules.analyzers import capa as capa_adapter
            from modules import analyzer_registry
            # Focus pipeline compatibility tests on existing capa and emulator.
            # New intelligence routing has its own integration tests.
            mock(analyzer_registry,'STRUCTURED_ANALYZERS',new=analyzer_registry.STRUCTURED_ANALYZERS[:1])
            from tests.test_capa import fixture
            def capa_fixture(image, path, command, **kwargs):
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                return subprocess.CompletedProcess([], 1 if capa_fails else 0,
                    json.dumps(fixture(digest)).encode(), b'simulated failure' if capa_fails else b'')
            capa_run = mock(capa_adapter,'run_isolated',side_effect=capa_fixture)
            mock(venomstrike,'scan_clamav',return_value={'status':'undetected'})
            static=mock(venomstrike,'analyze_with_hextopsy',return_value={tool:'COMPLETED' for tool in venomstrike.TOOLS})
            yara=mock(venomstrike,'scan_with_yara_binary',return_value=([],'COMPLETED'))
            mock(venomstrike.session,'authorize')
            cape=mock(venomstrike,'cape_session',side_effect=CapeAPIError('simulated unavailable CAPE'))
            scanner=mock(venomstrike,'scan_speakeasy',side_effect=scan_effect)
            result=venomstrike.analyze_sample(sample,use_speakeasy=True,use_cape=use_cape)
            self.assertEqual(result['static_status'],'partial' if capa_fails else 'completed')
            self.assertEqual(result['capa_status'],'failed' if capa_fails else 'completed')
            capa_run.assert_called_once()
            self.assertEqual(result['speakeasy_status'],expected)
            self.assertEqual(json.loads((repository/result['sha256']/'metadata.json').read_text())['speakeasy_status'],expected)
            static.assert_called_once()
            yara.assert_called_once()
            if pe.get('clr') not in ('none','mixed_or_native') or pe.get('architecture') not in ('x86','x64'):
                scanner.assert_not_called()
            else:
                scanner.assert_called_once()
            self.assertEqual(result['emulation_status'],expected)
            self.assertNotIn('managed_emulation_status',result)
            if use_cape:
                cape.assert_called_once()
            else:
                cape.assert_not_called()

    def test_managed_sample_skips_native_emulation_and_retains_static_analysis(self):
        self.run_pipeline({'architecture':'x86','clr':'il_only'},None,'not_applicable')
        self.run_pipeline({'architecture':'ARM64','clr':'none'},None,'unsupported')

    def test_explicit_engine_rejection_and_failure_are_distinct(self):
        self.run_pipeline({'architecture':'x64','clr':'unknown'},UnsupportedEmulationError('unsupported'),'unsupported')
        self.run_pipeline({'architecture':'x64','clr':'none'},ContainerError('failed'),'failed')

    def test_capa_failure_does_not_stop_cape_or_emulation(self):
        self.run_pipeline({'architecture':'x64','clr':'none'},
                          [{'execution_status':'reported','execution_reason':''}],'reported',use_cape=True,capa_fails=True)

    def test_partial_result_retained_and_cape_still_attempted_when_selected(self):
        self.run_pipeline({'architecture':'x64','clr':'mixed_or_native'},
                          [{'execution_status':'partial','execution_reason':'limit'}],'partial')
        self.run_pipeline({'architecture':'x86','clr':'il_only'},None,'not_applicable',use_cape=True)


if __name__ == '__main__':
    unittest.main()
