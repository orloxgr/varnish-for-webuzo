"""Actual native object fills, with a synthetic authenticated provider/finalizer.
Not WordPress SQL/lifecycle proof or projected whole-page HIT qualification.
"""
import base64
import copy
import hashlib
import gzip
import http.client
import hmac
import json
import os
import time
import unittest
from pathlib import Path
from test_cookie_delivery import cookies
from test_source_composition_runtime import SourceApplication, SourceComposition, JS_POLICY
from test_source_retention_runtime import SourceRetentionRuntime
from test_script_projection_adoption import projection_for
from test_reuse_cookie_inputs import declaration, seal_recipe, lp
from test_reuse_authority import NativeReuseAuthority
from test_private_fragment_ttl import exchange
from test_delivery_continuation import PRIVATE
from test_public_selection_runtime import control

TOKEN = 'b'*64  # The Webuzo adapter's synthetic site credential.
KEY = hmac.digest(TOKEN.encode(), b'ultracache-delivery-reuse-key-v1', 'sha256')
BASE = ('siteId','canonicalHost','scope','epoch','nativePolicy','wordpressPolicy','reusePolicy')
INPUTS = declaration(['actual_session'])


def input_mac(context, visitor):
    frame = (lp('ultracache-cookie-inputs-v1') + (1000).to_bytes(4, 'big') + (1).to_bytes(4, 'big')
             + lp('actual_session') + (0).to_bytes(4, 'big') + (1).to_bytes(4, 'big')
             + lp('actual_session') + (1).to_bytes(4, 'big') + lp('actual_session') + lp(visitor))
    return hmac.new(KEY, lp('ultracache-private-identity-binding-v1')
                    + b''.join(lp(context[k]) for k in BASE) + lp(frame), 'sha256').hexdigest()


class SourceBodyRuntime(unittest.TestCase):
    observed = SourceRetentionRuntime.observed
    declare = SourceRetentionRuntime.declare
    frame = SourceComposition.frame
    call = NativeReuseAuthority.call

    def exercise(self, corrupt=False, pending=False, compressed=False, empty=False, wrong_length=False):
        holder, prepared, lookups, renders, finalizers = {}, {}, [], [], []
        recipe = seal_recipe(dict(inputs=INPUTS, fragments=[dict(url=PRIVATE, provider='mock', occurrences=2)]))
        test = self

        class Producer(SourceApplication):
            def __call__(self, path, headers):
                phase = headers.get('X-UltraCache-Delivery-Phase')
                if phase == 'reuse-finalize':
                    signed = json.loads(base64.b64decode(headers['X-UltraCache-Delivery-Reuse-Context']))
                    old, visitor, owning = prepared[signed['requestId']]
                    finalizers.append(signed)
                    test.assertIsNone(headers.get('Cookie'))
                    test.assertIsNone(headers.get('X-UltraCache-Mutation-Context'))
                    tag = hashlib.sha256(('mock-owner-'+visitor).encode()).hexdigest()
                    before = test.call(holder['get'], 'private-authority-context', tag=tag)
                    current = test.call(holder['get'], 'private-generation-publish', before, tag=tag,
                        extra={'X-UltraCache-Private-Generation': hashlib.sha256(('mock-state-'+visitor).encode()).hexdigest()})
                    if pending:
                        test.call(holder['get'], 'private-mutation-begin', current, tag=tag,
                            extra={'X-UltraCache-Private-Transaction':'9'*64})
                    c = dict(signed['context'], scopeRevision=current['scopeRevision'])
                    row = next(r for r in old['renderedFragments'] if r['url'] == PRIVATE)
                    deadline = int(time.time())+30
                    admitted = dict(descriptor=recipe['fragments'][0]['descriptor'], url=PRIVATE,
                        cache=row['cache'], bodyValidUntil=deadline,
                        identity=dict(identityState='personal', identityInputs=INPUTS, identityBinding=input_mac(c, visitor),
                                      owner=tag, tags=[tag], validUntil=deadline+1),
                        authority=[dict(tag=tag, revision=current['contentRevision'], generation=current['generation'])],
                        bodySha256='0'*64 if corrupt else hashlib.sha256(row['html'].encode()).hexdigest(),
                        byteLength=len(row['html'].encode())+int(wrong_length))
                    value = dict(schemaVersion=1, requestId=signed['deliveryRequestId'], originalUrl=path,
                        sourceBodyAdmission=dict(version=1, context=owning,
                            reuse=dict(version=1, context=c, recipe=recipe,
                                admission=dict(binding=signed['binding'], validUntil=deadline, fragments=[admitted]))))
                    return json.dumps(value), [('Content-Type','application/vnd.ultracache.reuse+json'),
                        ('Cache-Control','private, no-store'), ('X-UltraCache-Delivery-Reuse-Outcome','finalized'),
                        ('X-UltraCache-Delivery-Reuse-Fresh-Remaining','30')]
                raw, fields = super().__call__(path, headers)
                if phase != 'prepare': return raw, fields
                response = test.frame(holder['get'], headers)
                test.assertEqual(response[0], 200, response)
                context = json.loads(response[2])
                test.assertEqual(context.get('sourceBodyAdmissionVersion'), 1, context)
                owning = context['sourceBodyAdmissionContext']
                base = context['sourceBodyAdmissionBaseRepresentation']
                test.assertRegex(base, '^[0-9a-f]{64}$')
                frame = b''.join(lp(v) for v in ('ultracache-source-body-admission-v1',
                    'complete-private-script-source-v1', JS_POLICY, owning['publicSourceContext'], base))
                test.assertEqual(hashlib.sha256(frame).hexdigest(), owning['representation'])
                value = json.loads(raw)
                visitor = headers['X-Test-Visitor']
                row = next(r for r in value['renderedFragments'] if r['url'] == PRIVATE)
                tag = hashlib.sha256(('mock-owner-'+visitor).encode()).hexdigest()
                key = hashlib.sha256(('complete-source|'+JS_POLICY+'|'+visitor).encode()).hexdigest()
                hit = exchange(holder['get'], 'UC-PRIVATE-GET', PRIVATE, key, TOKEN)
                lookups.append((visitor, hit[0]))
                if hit[0] == 200:
                    test.assertEqual(cookies(hit[1]), [])
                    row['html'] = hit[2]
                else:
                    test.assertEqual(hit[0], 404, hit)
                    renders.append(visitor)
                    if empty: row['html'] = ''
                row['cache'] = dict(key=key, ttl=60, tags='uc-owner-'+tag)
                value['scriptSourceFormat'] = 'complete-private-script-source-v1'
                value['scriptProjection'] = projection_for(context['sourceFrame'], value['renderedFragments'])
                signed = json.loads(base64.b64decode(headers['X-UltraCache-Mutation-Context']))
                value['sourceBodyAdmission'] = dict(version=1, context=owning,
                    candidate=dict(version=1, requestId=signed['requestId'], challenge=signed['challenge'],
                                   recipe=recipe, inputEvidence=input_mac(context, visitor)))
                prepared[signed['requestId']] = copy.deepcopy(value), visitor, owning
                fields.append(('Set-Cookie','per-prepare='+visitor+'; Path=/; HttpOnly'))
                return json.dumps(value), fields

        app = Producer(lambda h, raw: None)
        with self.observed(app, daemon_parameters=('vsl_mask=+Debug',)) as get:
            holder['get'] = get
            self.declare(get, fragment_caching=True)
            extra = dict(self.declaration_headers, **{'X-UltraCache-Public-Selection-JavaScript-Policy':'1.'+JS_POLICY})
            self.assertEqual(control(get, enabled=True, names='', extra=extra)[0], 200)
            self.assertEqual(get('/source-root')[0], 200)
            invalid = corrupt or wrong_length
            visits = ('A',) if pending else ('A', 'A') if invalid else ('A', 'B', 'A')
            for visitor in visits:
                if compressed:
                    client = http.client.HTTPConnection(*get.endpoint, timeout=15)
                    try:
                        headers = dict(get.request_headers, Cookie='actual_session='+visitor,
                                       **{'X-Test-Visitor':visitor, 'Accept-Encoding':'gzip'})
                        client.request('GET', '/source-root', headers=headers)
                        response = client.getresponse(); fields = response.getheaders(); encoded = response.read()
                        self.assertEqual(dict(fields).get('Content-Encoding'), 'gzip')
                        self.assertEqual(int(dict(fields)['Content-Length']), len(encoded))
                        result = response.status, fields, gzip.decompress(encoded).decode()
                    finally: client.close()
                else:
                    result = get('/source-root', 'actual_session='+visitor, extra={'X-Test-Visitor':visitor})
                output = os.environ.get('OWNED_ASSESSMENT_OUTPUT')
                if output:
                    Path(output, self._testMethodName+'.producer.json').write_text(json.dumps(
                        dict(prepared=prepared, lookups=lookups, renders=renders, finalizers=finalizers, result=result), indent=2))
                self.assertEqual(result[0], 200, result)
                if empty:
                    self.assertEqual(result[2], '<html>parent[][][<b>nonce:'+visitor+'</b>!!]actual-public-child</html>')
                else:
                    self.assertIn('[<b>private:'+visitor+'</b>!!]', result[2])
                    self.assertIn('[private:'+visitor+'][nonce:'+visitor+']', result[2])
                self.assertEqual(cookies(result[1]).count('per-prepare='+visitor+'; Path=/; HttpOnly'), 1)
            self.assertEqual(len(finalizers), len(visits))
            self.assertEqual(lookups, [('A',404)] if pending else [('A',404),('A',404)] if invalid else [('A',404),('B',404),('A',200)])
            self.assertEqual(renders, ['A'] if pending else ['A','A'] if invalid else ['A','B'])
            self.assertEqual(len(app.public_calls), len(visits), 'Each real public occurrence runs once per fresh source')
            if pending:
                key = hashlib.sha256(('complete-source|'+JS_POLICY+'|A').encode()).hexdigest()
                self.assertEqual(exchange(get, 'UC-PRIVATE-GET', PRIVATE, key, TOKEN)[0], 404)

    def test_complete_source_subset_is_stored_in_native_owner_and_reused_without_provider(self):
        self.exercise()

    def test_wrong_original_body_hash_declines_only_admission_and_keeps_projected_response(self):
        self.exercise(corrupt=True)

    def test_active_writer_prevents_native_body_storage_without_repeating_provider(self):
        self.exercise(pending=True)

    def test_native_gzip_survives_body_fills_and_reuses_original_private_source(self):
        self.exercise(compressed=True)

    def test_genuine_empty_original_body_is_cached_without_fabricated_output(self):
        self.exercise(empty=True)

    def test_wrong_original_byte_length_declines_cache_without_changing_original_response(self):
        self.exercise(wrong_length=True)
