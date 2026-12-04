"""Actual native owner with one controlled allocation failure at its boundary.

The alternative test DSO changes only that strdup result to NULL. It is not a
product fault switch and cannot qualify an ordinary production binary by itself.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch

import test_public_seed_runtime as seed
from test_cookie_delivery import proxy


@unittest.skipUnless(shutil.which('varnishd') and os.environ.get('SCP_TEST_COOKIE_ALLOCATION_MODULE'),
                     'Isolated allocation-boundary DSO required; skip is not acceptance')
class PublicSeedRouteFailure(unittest.TestCase):
    declare = seed.PublicSeedRuntime.declare

    def test_current_route_allocation_failure_stops_without_another_source_render(self):
        app = seed.SeedApplication(zero=True, pure=True)
        module = os.environ['SCP_TEST_COOKIE_ALLOCATION_MODULE']
        with patch.dict(os.environ, SCP_TEST_COOKIE_MODULE=module), proxy('ultracache', app) as get:
            self.declare(get, caching=False)
            first = get('/seed-route-allocation')
            self.assertEqual((first[0], first[2]), (200, '<html>[fast-1][slow-1]</html>'))
            failed = get('/seed-route-allocation')
            self.assertEqual(failed[0], 503)
            self.assertIn('Delivery continuation failed', failed[2])
            self.assertEqual(app.children, {seed.FAST: 1, seed.SLOW: 1})
            self.assertEqual((len(app.calls), app.batches, app.normal), (1, [], []))
            trace = subprocess.check_output(['varnishlog', '-n', str(get.instance), '-d', '-g', 'vxid',
                '-q', 'VCL_Log ~ "public seed batch rejected"', '-i', 'VCL_Log'], text=True)
            # Returning synth must not re-enter the same failing allocation.
            self.assertEqual(trace.count('public seed batch rejected: route-allocation'), 1)
            self.assertNotIn('public seed state conflict', trace)
            folder = os.environ.get('OWNED_ASSESSMENT_OUTPUT')
            if folder:
                Path(folder, 'route-allocation.json').write_text(json.dumps(dict(passed=True,
                    status=failed[0], sourceCalls=len(app.calls), ordinaryChildRequests=app.normal,
                    batchRequests=app.batches, allocationFailureReports=1, scope='Controlled allocation boundary'), indent=2))


if __name__ == '__main__':
    unittest.main()
