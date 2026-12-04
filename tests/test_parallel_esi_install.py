"""Optional maintenance must qualify the actual Webuzo apply pipeline."""
import copy
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SOURCE/'src'), str(SOURCE/'shared')]
import parallel_esi_install as installer
import parallel_esi_state as adapter


class PreparationProjection(unittest.TestCase):
    def compare(self, custom):
        sid = 'a'*32
        config = dict(sites={sid: dict(id=sid, profile='ultracache', enabled=True,
            domain='example.test', names=['example.test'], error='', token='b'*64,
            recv_vcl='', backend_vcl='', aggressive=False)})
        if custom:
            config['sites'][sid].update(aggressive=True,
                recv_vcl='# local\nset req.http.X-User-Example = "local";',
                backend_vcl=' set beresp.ttl = 90s; ')
            config['profile_rules'] = {'ultracache': dict(
                recv_vcl='set req.http.X-User-Example = "central"; # comment',
                backend_vcl='\nset beresp.grace = 10s;\n')}
        before = copy.deepcopy(config)
        fixture = installer.selected_configuration(config, sid if custom else None)
        with tempfile.TemporaryDirectory() as folder:
            cookie = Path(folder)/'module'; cookie.write_bytes(b'synthetic-native-identity')
            module = dict(installed=True, available=True, module=str(cookie),
                buildIdentity='b'*64, moduleSha256='c'*64, runtime={'synthetic': True})
            with patch.object(installer.parallel_esi, 'inspect', return_value=module), \
                 patch.object(installer.parallel_esi_storage, 'runtime_module', side_effect=lambda value, *a, **k: value), \
                 patch.object(installer.parallel_esi, 'witness', return_value=None), \
                 patch.object(adapter.state, 'trusted'):
                actual = adapter.candidate(config['sites'], config, cookie_module=cookie)['states'][sid]['fingerprint']
                self.assertEqual(installer.configuration_fingerprint(SOURCE, module, cookie, fixture), actual)
        self.assertEqual(config, before)
        self.assertEqual(fixture['sites'][sid]['domain'], 'example.test')

    def test_default_matches_actual_apply(self):
        self.compare(False)

    def test_custom_vcl_and_aggressive_match_actual_apply(self):
        self.compare(True)

    def test_dependencies_cannot_replace_the_engine_or_sdk(self):
        calls = []
        def command(*args, **kwargs):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0,
                stdout=b'Inst varnish [9.1.0] (9.2.0 example [amd64])\n')
        with patch.object(installer.subprocess, 'run', return_value=SimpleNamespace(returncode=1, stdout='')):
            with self.assertRaisesRegex(ValueError, 'replace the native engine or SDK'):
                installer.install_dependencies(command, '9.1.0-1')
        self.assertEqual(len(calls), 1)
        self.assertIn('varnish=9.1.0-1', calls[0])

    def test_pending_transaction_stops_before_native_build_or_download(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); (root/'transaction.json').write_text('{}')
            with patch.object(installer.os, 'geteuid', return_value=0), \
                 patch.object(installer.state, 'ROOT', root), \
                 patch.object(installer.native, 'open_native', return_value=0), \
                 patch.object(installer.os, 'close'), \
                 patch.object(installer.parallel_esi, 'runtime_identity') as runtime, \
                 patch.object(installer, 'sources') as download:
                with self.assertRaisesRegex(ValueError, 'pending addon maintenance'):
                    installer.prepare(root)
            runtime.assert_not_called(); download.assert_not_called()


if __name__ == '__main__':
    unittest.main()
