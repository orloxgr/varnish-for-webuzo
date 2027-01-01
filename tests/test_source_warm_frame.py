"""Authenticated Warm source/ordinary private frame parity; synthetic producer only."""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import unittest
from test_cookie_delivery import proxy, cookies
from test_paired_warm import PairedProducer, PairedWarm
from test_guest_warm_projection import proof
from test_source_retention_runtime import SourceRetentionRuntime
from test_source_composition_runtime import SourceComposition, JS_POLICY
from test_source_manifest import declaration
from test_delivery_continuation import PRIVATE, ADAPTIVE
from test_script_projection_adoption import projection_for
from test_mutation_backend import receipt
from test_public_selection_runtime import control
from test_projected_variant_lookup import NAMES


@unittest.skipUnless(shutil.which('varnishd'), 'Native Varnish required; skipping does not qualify behavior')
class SourceWarmFrame(unittest.TestCase):
    declare = SourceRetentionRuntime.declare
    frame = SourceComposition.frame
    policy = PairedWarm.policy

    @contextlib.contextmanager
    def observed(self, app):
        with proxy('ultracache', app, policies=self.policy(), daemon_parameters=('vsl_mask=+Debug',)) as get:
            try: yield get
            finally:
                output = os.environ.get('OWNED_ASSESSMENT_OUTPUT')
                if output:
                    result = subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','request'], capture_output=True, text=True)
                    Path(output, self._testMethodName+'.vsl').write_text(result.stdout+result.stderr)
                    Path(output, self._testMethodName+'.requests.json').write_text(json.dumps(app.requests, indent=2))

    def exercise(self, enabled, malformed=False, expired=False):
        test = self; holder = {}; contexts = []
        class Producer(PairedProducer):
            def __init__(self): super().__init__(); self.requests = []
            def __call__(self, path, headers):
                phase = headers.get('X-UltraCache-Delivery-Phase'); role = headers.get('X-UltraCache-Delivery-Public-Source-Role')
                requested = headers.get('X-UltraCache-Delivery-Source-Frame-Version')
                self.requests.append(dict(phase=phase, role=role, frameRequested=requested))
                # The actual application's frame decoder accepts an independent
                # pure parent, or genuine inline+retention. A Warm resolver is
                # neither and cannot acquire that contract by copying a flag.
                if role == 'resolver-v1' and requested == '1' and not (
                    headers.get('X-UltraCache-Delivery-Inline-Selection-Version') in ('1','2') and
                    headers.get('X-UltraCache-Delivery-Source-Retention-Version') == '1'):
                    return 403, '', [('Cache-Control','private, no-store')]
                raw, fields = super().__call__(path, headers)
                if role == 'parent-v1' and requested == '1':
                    value = json.loads(raw); source = value['selectedPublic']
                    metadata = declaration(((PRIVATE, 'mock', 2), (ADAPTIVE, 'mock', 1)))
                    metadata.update(sourceGeneration=source['publicParent']['generation'],
                        manifestIdentity=hashlib.sha256(source['manifest'].encode()).hexdigest())
                    if malformed: metadata['manifestIdentity'] = 'f'*64
                    if expired: source['publicParent']['freshRemaining'] = 1
                    source['sourceManifest'] = metadata; raw = json.dumps(value)
                if expired and headers.get('X-UltraCache-Delivery-Guest-Publication-Version') == '1':
                    # The real pure source reply has already been accepted.
                    # Expire its actual budget while this existing guest owner
                    # completes, before the existing parent snapshot is filled.
                    time.sleep(1.2)
                if phase == 'prepare' and requested == '1':
                    result = test.frame(holder['get'], headers)
                    test.assertEqual(result[0], 200, result)
                    context = json.loads(result[2]); contexts.append(context)
                    value = json.loads(raw)
                    value['scriptSourceFormat'] = 'complete-private-script-source-v1'
                    value['scriptProjection'] = projection_for(context['sourceFrame'], value['renderedFragments'])
                    raw = json.dumps(value)
                    owner = json.loads(base64.b64decode(headers['X-UltraCache-Mutation-Context']))
                    fields.append(('X-UltraCache-Mutation-Receipt', receipt(owner, 'none', ())))
                return raw, fields
        app = Producer()
        with self.observed(app) as get:
            holder['get'] = get; self.declare(get, fragment_caching=True)
            extra = dict(self.declaration_headers)
            if enabled: extra['X-UltraCache-Public-Selection-JavaScript-Policy'] = '1.'+JS_POLICY
            status, caps, _ = control(get, enabled=True, names=','.join(NAMES), extra=extra)
            self.assertEqual(status, 200)
            path = '/initial-warm-frame'
            signed = proof(path, caps)
            # A browser copy of a backend feature never supplies registration.
            supplied = {} if enabled else {'X-UltraCache-Delivery-Source-Frame-Version':'1'}
            warmed = get(path, 'cmplz_id=one', {**signed, **supplied})
            self.assertEqual(warmed[0], 503 if expired else 200, warmed)
            self.assertEqual(cookies(warmed[1]), [])
            parents = [r for r in app.requests if r['role'] == 'parent-v1']
            self.assertTrue(all(r['frameRequested'] is None for r in app.requests if r['role']=='resolver-v1'))
            self.assertEqual(len(parents), 1, app.requests)
            self.assertEqual(parents[0]['frameRequested'], '1' if enabled else None, app.requests)
            if expired:
                # The existing source-binding check refuses this expired Warm
                # before its parent fill. Do not repair it with a new lifetime.
                self.assertNotIn('<esi:', warmed[2])
                self.assertNotIn('X-UltraCache-Warm-Guest', dict(warmed[1]))
                self.assertEqual(len([r for r in app.requests if r['phase']=='prepare']), 0)
                self.assertEqual(len(contexts), 0)
                return
            for visitor in ('A','B'):
                result = get(path, 'cmplz_id=one; actual_session='+visitor, {'X-Test-Visitor':visitor})
                self.assertEqual(result[0], 200, result)
                self.assertEqual(result[2].count('private:'+visitor), 2)
                self.assertEqual(result[2].count('nonce:'+visitor), 1)
                if enabled and not malformed:
                    self.assertIn('[<b>private:'+visitor+'</b>!!]', result[2])
                    self.assertEqual(dict(result[1]).get('X-UltraCache-Private-Cache'), 'FILL')
            prepared = [r for r in app.requests if r['phase'] == 'prepare']
            self.assertEqual(len(prepared), 2, app.requests)
            self.assertEqual([r['frameRequested'] for r in prepared], ['1','1'] if enabled and not malformed else [None,None])
            self.assertEqual(len(contexts), 2 if enabled and not malformed else 0)
            self.assertEqual(len([r for r in app.requests if r['role']=='parent-v1']), 1,
                'Frame parity cannot be repaired by refetching source or rerendering Warm.')

    def test_registered_source_format_survives_authenticated_warm_and_ordinary_private_visits(self):
        self.exercise(True)

    def test_unregistered_warm_keeps_legacy_and_backend_header_copy_does_not_opt_in(self):
        self.exercise(False)

    def test_bad_optional_manifest_cannot_grant_a_private_source_frame(self):
        self.exercise(True, malformed=True)

    def test_warm_parent_cannot_renew_source_budget_after_guest_completion(self):
        self.exercise(True, expired=True)
