"""Two focused native cases; mock producers do not establish WordPress proof."""
import json
import os
from pathlib import Path
import shutil
import unittest

import test_public_seed_runtime as seed
from test_cookie_delivery import proxy


class FailedSeed(seed.SeedApplication):
    def __init__(self):
        super().__init__(zero=True, pure=True)
        self.fail_fast = False
        self.failure_status = 503
        self.failure_code = 'renderer-failed'

    def __call__(self, path, headers):
        raw, response = super().__call__(path, headers)
        if self.fail_fast and 'ultracache_fragment_delivery=' in path:
            value = json.loads(raw)
            value['renderedPublicFragments'] = [r for r in value['renderedPublicFragments'] if r['url'] != seed.FAST]
            value['failedPublicFragments'] = [dict(url=seed.FAST, occurrences=1,
                                                  status=self.failure_status, code=self.failure_code)]
            raw = json.dumps(value)
        return raw, response


@unittest.skipUnless(shutil.which('varnishd') and os.environ.get('SCP_TEST_COOKIE_MODULE'),
                     'Matching isolated native module required; skip is not acceptance')
class PublicSeedFailures(unittest.TestCase):
    declare = seed.PublicSeedRuntime.declare
    ban_host = seed.PublicSeedRuntime.ban_host

    def record(self, name, value):
        folder = os.environ.get('OWNED_ASSESSMENT_OUTPUT')
        if folder:
            Path(folder, name+'.json').write_text(json.dumps(value, indent=2))

    def test_terminal_renderer_failure_is_contained_without_same_request_rerender(self):
        app = FailedSeed()
        with proxy('ultracache', app, management=True) as get:
            self.declare(get, caching=False)
            first = get('/seed-terminal-failure')
            self.assertEqual((first[0], first[2]), (200, '<html>[fast-1][slow-1]</html>'))
            app.fail_fast = True
            failed = get('/seed-terminal-failure')
            component = ('<span role=alert data-ultracache-fragment-http-error=503 '
                         'data-ultracache-fragment-error-code=renderer-failed>'
                         'Page component unavailable (HTTP 503).</span>')
            self.assertEqual((failed[0], failed[2]), (200, '<html>['+component+'][slow-2]</html>'))
            self.assertEqual(app.children, {seed.FAST: 2, seed.SLOW: 2})
            self.assertEqual((len(app.calls), len(app.batches), app.normal), (1, 1, []))
            # Failure retention belongs only to that TOP. A later real request
            # can retry a repaired provider without reusing the failed output.
            app.fail_fast = False
            repaired = get('/seed-terminal-failure')
            self.assertEqual((repaired[0], repaired[2]), (200, '<html>[fast-3][slow-3]</html>'))
            self.assertEqual((len(app.calls), len(app.batches), app.normal), (1, 2, []))
            self.record('terminal-public-row', dict(passed=True, first=first[2], failure=failed[2],
                laterRequest=repaired[2], sourceCalls=len(app.calls), batches=len(app.batches),
                callbackCounts=app.children, ordinaryChildRequests=app.normal))

    def test_real_purge_discards_old_failed_row_and_reselects_current_source(self):
        app = FailedSeed()
        with proxy('ultracache', app, management=True) as get:
            self.declare(get, caching=False)
            first = get('/seed-failure-purge')
            self.assertEqual((first[0], first[2]), (200, '<html>[fast-1][slow-1]</html>'))
            app.failure_status = 409; app.failure_code = 'state-conflict'; app.fail_fast = True
            actual_purges = []
            def purge():
                self.ban_host(get)
                actual_purges.append(True)
            app.on_batch = purge
            fresh = get('/seed-failure-purge')
            self.assertEqual((fresh[0], fresh[2]), (200, '<html>[fast-3][slow-3]</html>'))
            self.assertEqual(actual_purges, [True])
            self.assertEqual((len(app.calls), len(app.batches), app.normal), (2, 1, []))
            self.assertNotIn('fragment-error-code', fresh[2])
            self.assertNotIn('fast-2', fresh[2]); self.assertNotIn('slow-2', fresh[2])
            self.record('failed-public-row-purge', dict(passed=True, sourceCalls=len(app.calls),
                batches=len(app.batches), actualPurges=len(actual_purges), body=fresh[2],
                callbackCounts=app.children, ordinaryChildRequests=app.normal))


if __name__ == '__main__':
    unittest.main()
