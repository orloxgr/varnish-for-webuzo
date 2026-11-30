"""Compile and activate the policy when the last site is disabled."""
import copy
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_profiles as http


@unittest.skipUnless(shutil.which('varnishtest'), 'Native Varnish required')
class DisabledSites(unittest.TestCase):
    def program(self, sites):
        source = http.policy.render(sites, 'e' * 64, 'f' * 64)
        for scheme in ('http', 'https'):
            source = source.replace(
                '.path = "/run/varnish-for-webuzo-origin-' + scheme + '.sock";',
                '.host = "127.0.0.1"; .port = "${s1_port}";')
        module = os.environ.get('SCP_TEST_COOKIE_MODULE')
        if module:
            source = source.replace('import cookie_handoff;',
                                    'import cookie_handoff from "' + module + '";')
        return source

    def run_native(self, script):
        with tempfile.TemporaryDirectory(prefix='wvw-disabled-sites-') as folder:
            path = Path(folder) / 'lifecycle.vtc'
            path.write_text(script, encoding='utf-8')
            result = subprocess.run(['varnishtest', '-t', '45', str(path)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_no_enabled_or_eligible_sites_compile(self):
        disabled = dict(http.site(), enabled=False)
        invalid = dict(http.site('c', 'invalid.test', token='d'), error='Unavailable root')
        inactive = self.program({s['id']: s for s in (disabled, invalid)})
        self.assertNotIn('sub scp_protocol_cookie_remainder', inactive)
        self.run_native('varnishtest "Disabled and unavailable sites"\n'
            'server s1 {} -start\n'
            'varnish v1 -vcl {\n' + inactive + '\n} -start\n'
            'client c1 { txreq -hdr "Host: unknown.test"\nrxresp\n'
            'expect resp.status == 421\n} -run\n')

    def test_last_site_can_be_disabled_refreshed_and_reenabled(self):
        for profile in http.profiles.NAMES:
            with self.subTest(profile=profile):
                enabled = http.site(profile=profile)
                disabled = dict(enabled, enabled=False)
                previous = {'sites': {disabled['id']: disabled}}
                # A fresh panel inventory must preserve the saved OFF value.
                with patch.object(http.native, 'collect', return_value={enabled['id']: copy.deepcopy(enabled)}):
                    refreshed = http.engine.inventory(previous)
                self.assertFalse(refreshed[enabled['id']]['enabled'])
                on = self.program({enabled['id']: enabled})
                off = self.program(refreshed)
                self.run_native('varnishtest "Last site ON OFF refresh ON"\n'
                    'server s1 {\n' + '\n'.join([
                        http.origin('/page', 'public'),
                        http.origin('/page', 'direct'),
                        http.origin('/after-enable', 'public-again')]).removeprefix('accept\n') + '\n} -start\n'
                    'varnish v1 -vcl {\n' + on + '\n} -start\n'
                    'client c1 {\n' + http.get('/page', 'public', cache='MISS') + '\n' +
                    http.get('/page', 'public', cache='HIT') + '\n} -run\n'
                    'varnish v1 -vcl {\n' + off + '\n}\n'
                    'client c2 {\n' + http.get('/page', 'direct', cache='PASS') + '\n'
                    'expect resp.http.X-Webuzo-Varnish-Reason == "site-disabled"\n} -run\n'
                    'varnish v1 -vcl {\n' + on + '\n}\n'
                    'client c3 {\n' + http.get('/after-enable', 'public-again', cache='MISS') + '\n' +
                    http.get('/after-enable', 'public-again', cache='HIT') + '\n} -run\n'
                    'server s1 -wait\n')


if __name__ == '__main__':
    unittest.main()
