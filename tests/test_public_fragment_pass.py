"""Real public endpoint approval on PASS; URL recognition grants no storage."""
import shutil
import unittest
import json
from test_cookie_delivery import proxy
from test_source_retention_runtime import SourceRetentionRuntime


@unittest.skipUnless(shutil.which('varnishd'), 'Native Varnish required; skipped is not qualification')
class PublicFragmentPass(unittest.TestCase):
    declare = SourceRetentionRuntime.declare

    def exercise(self, path, approved):
        calls = []

        def origin(url, headers):
            calls.append(dict(headers))
            return '<html>public endpoint</html>', [('X-UltraCache-ESI-Scope', 'public'),
                ('X-UltraCache-ESI-Fragment', 'synthetic'), ('X-UltraCache-ESI-TTL', '120'),
                ('X-UltraCache-Cacheable', '1'), ('Cache-Control', 'public, max-age=120')]

        def observe(source):
            # Place the real request in PASS before query scratch is created;
            # this isolates marker recognition from other route predicates.
            recv = ' call scp_fragment_recv;'
            self.assertEqual(source.count(recv), 1)
            source = source.replace(recv, '  if (req.method == "GET" && req.url == ' + json.dumps(path) + ') { return (pass); }\n' + recv, 1)
            marker = 'set beresp.http.X-SCP-Public-Fragment = "1";'
            self.assertEqual(source.count(marker), 1)
            return source.replace(marker, marker + '\nset beresp.http.X-Fixture-Public-Marker = "1";', 1)

        with proxy('ultracache', origin, transform=observe) as get:
            self.declare(get, fragment_caching=False)
            for _ in range(2):
                result = get(path)
                self.assertEqual((result[0], result[2]), (200, '<html>public endpoint</html>'))
                self.assertEqual(dict(result[1]).get('X-Fixture-Public-Marker'), '1' if approved else None)
                self.assertEqual(dict(result[1]).get('X-Cache'), 'PASS')
            self.assertEqual(len(calls), 2, 'OFF must not admit an object merely because source bytes are public')
            self.assertTrue(all(not headers.get('X-SCP-Query') for headers in calls))

    def test_early_pass_accepts_actual_parameter_after_an_empty_query_field(self):
        self.exercise('/index.php?&ultracache_esi=synthetic', True)

    def test_early_pass_does_not_find_a_parameter_inside_another_value(self):
        self.exercise('/index.php?other=?ultracache_esi=synthetic', False)
