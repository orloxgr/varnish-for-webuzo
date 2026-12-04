"""Production native source caller; synthetic application, not WordPress/JS proof."""
import base64
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path

from test_source_retention_runtime import RetentionApplication, SourceRetentionRuntime
from test_delivery_continuation import BODY, PRIVATE, ADAPTIVE
from test_source_manifest import declaration
from test_mutation_backend import receipt
from test_public_selection_runtime import control

JS_POLICY = 'e' * 64
PUBLIC_CHILD = '/index.php?ultracache_esi=source-public'


class SourceApplication(RetentionApplication):
    def __init__(self, callback, corrupt=False):
        super().__init__()
        self.callback = callback
        self.corrupt = corrupt
        self.public_calls = []

    def __call__(self, path, headers):
        if path == PUBLIC_CHILD:
            self.public_calls.append(dict(headers))
            return 'actual-public-child', [('Cache-Control', 'private, no-store'),
                ('X-UltraCache-ESI-Scope', 'public'), ('X-UltraCache-ESI-Fragment', 'synthetic'),
                ('X-UltraCache-ESI-TTL', '0'), ('X-UltraCache-Cacheable', '0'),
                ('Set-Cookie', 'occurrence=actual; Path=/; HttpOnly')]
        raw, fields = super().__call__(path, headers)
        phase = headers.get('X-UltraCache-Delivery-Phase')
        if phase == 'public-select':
            value = json.loads(raw)
            parts = value.get('inlineSelection') or value.get('personalSelection')
            source = parts['sourcePublic']
            body = BODY.replace('</html>', '<esi:include src="' + PUBLIC_CHILD + '"/></html>')
            parent = dict(source['publicParent'], bodyBase64=base64.b64encode(body.encode()).decode(),
                          generation=hashlib.sha256(body.encode()).hexdigest())
            source['publicParent'] = parent
            parts['guestPublic']['sourceGeneration'] = parent['generation']
            if 'selectedPublic' in parts:
                parts['selectedPublic']['publicParent'] = dict(parent)
            metadata = declaration(((PRIVATE, 'mock', 2), (ADAPTIVE, 'mock', 1)))
            metadata.update(sourceGeneration=parent['generation'],
                            manifestIdentity=hashlib.sha256(source['manifest'].encode()).hexdigest())
            if self.corrupt:
                metadata['rowsDigest'] = '0' * 64
            source['sourceManifest'] = metadata
            raw = json.dumps(value)
        if phase == 'prepare':
            self.callback(headers, raw)
            context = json.loads(base64.b64decode(headers['X-UltraCache-Mutation-Context']))
            fields.append(('X-UltraCache-Mutation-Receipt', receipt(context, 'none', ())))
        return raw, fields


class SourceComposition(SourceRetentionRuntime):
    def frame(self, get, headers, extra=None):
        context = json.loads(base64.b64decode(headers['X-UltraCache-Mutation-Context']))
        values = {'X-UltraCache-Private-Request-Id': context['requestId'],
            'X-UltraCache-Private-Challenge': context['challenge'],
            'X-UltraCache-Private-Epoch': context['epoch'],
            'X-UltraCache-Private-Incarnation': context['incarnation'],
            'X-UltraCache-Delivery-Request': headers['X-UltraCache-Delivery-Request'],
            'X-UltraCache-Delivery-Original-URL': headers['X-UltraCache-Delivery-Original-URL'],
            'X-UltraCache-Delivery-Source-Frame-Version': '1'}
        values.update(extra or {})
        return control(get, 'delivery-source-context', extra=values)

    def exercise(self, compressed=False, corrupt=False, purge=False, stored_gzip=False):
        holder, observed = {}, []

        def prepared(headers, raw):
            observed.append(dict(headers))
            result = self.frame(holder['get'], headers)
            self.assertEqual(result[0], 409 if corrupt else 200, result)
            if not corrupt:
                data = json.loads(result[2])
                context = json.loads(base64.b64decode(headers['X-UltraCache-Mutation-Context']))
                self.assertEqual(data['reason'], 'source-frame-ready')
                self.assertEqual(data['scopeState'], 'ready')
                self.assertEqual(data['canonicalHost'], 'example.test')
                self.assertEqual(data['originalUrl'], '/source-root')
                for key in ('epoch', 'incarnation', 'nativePolicy', 'wordpressPolicy', 'reusePolicy', 'requestId', 'challenge'):
                    self.assertEqual(data[key], context[key])
                for key in ('recipeDigest', 'provisional', 'cachedFragments'):
                    self.assertNotIn(key, data)
                frame = data['sourceFrame']
                self.assertEqual(frame['javascriptPolicy'], JS_POLICY)
                self.assertEqual(len(frame['publicUnits']), 2)
                self.assertEqual(len(frame['privateBoundaries']), 3)
                self.assertEqual(len({x['boundaryLease'] for x in frame['privateBoundaries']}), 3)
                if stored_gzip:
                    root = next(x for x in frame['publicUnits'] if x['occurrenceRef'] == frame['rootOccurrenceRef'])
                    self.assertTrue(any(x['length'] == 0 for x in root['extents']), root)
                for unit in frame['publicUnits']:
                    body = base64.b64decode(unit['bodyBase64'], validate=True)
                    self.assertEqual(len(body), unit['byteLength'])
                    self.assertEqual(hashlib.sha256(body).hexdigest(), unit['bodySha256'])
                output = os.environ.get('OWNED_ASSESSMENT_OUTPUT')
                if output:
                    Path(output, 'production-source-frame.json').write_text(json.dumps(data, indent=2))
                    Path(output, 'production-prepared-rows.json').write_text(json.dumps(json.loads(raw)['renderedFragments'], indent=2))
            if purge:
                result = control(holder['get'], 'host-ban', scope=None, extra={
                    'X-UltraCache-Object-Expression': 'obj.http.X-Cache-Object-Host == "example.test" && obj.http.X-Cache-Object-URL ~ ".*"'})
                self.assertEqual(result[0], 200, result)
                self.assertEqual(self.frame(holder['get'], headers)[0], 409)

        def native_storage(source):
            if not stored_gzip:
                return source
            # Isolated storage representation only; production acquisition,
            # control, serializer and COPY callers remain uninstrumented.
            needle = 'sub vcl_backend_response {'
            self.assertEqual(source.count(needle), 1)
            source = source.replace(needle, needle + '\n if (bereq.http.X-UltraCache-Delivery-Phase == "parent-snapshot" && beresp.http.X-SCP-Public-Fill) { set beresp.do_gzip = true; }', 1)
            self.assertIn('uc_request_snapshot esi"', source)
            return source.replace('uc_request_snapshot esi"', 'uc_request_snapshot esi_gzip"')

        app = SourceApplication(prepared, corrupt)
        with self.observed(app, transform=native_storage) as get:
            holder['get'] = get
            self.declare(get, fragment_caching=False)
            extra = dict(self.declaration_headers)
            extra['X-UltraCache-Public-Selection-JavaScript-Policy'] = '1.' + JS_POLICY
            self.assertEqual(control(get, enabled=True, names='', extra=extra)[0], 200)
            self.assertEqual(get('/source-root')[0], 200)
            connection = http.client.HTTPConnection(*get.endpoint, timeout=15)
            try:
                headers = dict(get.request_headers, Cookie='actual_session=A')
                headers.update({'X-Test-Visitor': 'A', 'Accept-Encoding': 'gzip' if compressed else 'identity'})
                connection.request('GET', '/source-root', headers=headers)
                response = connection.getresponse()
                result = response.status, response.getheaders(), response.read()
            finally:
                connection.close()
            self.assertEqual(result[0], 503 if purge else 200, result)
            fields = dict(result[1])
            if purge:
                self.assertNotIn(b'[private:A]', result[2])
            else:
                body = gzip.decompress(result[2]) if compressed else result[2]
                self.assertEqual(body, b'<html>parent[private:A][private:A][nonce:A]actual-public-child</html>')
                self.assertEqual(fields.get('Content-Encoding'), 'gzip' if compressed else None)
                if not corrupt:
                    self.assertEqual(int(fields['Content-Length']), len(result[2]))
                    self.assertEqual(fields['Cache-Control'], 'private, no-store')
                    self.assertEqual(fields['Surrogate-Control'], 'no-store')
            self.assertEqual(len(app.public_calls), 1)
            self.assertEqual([x.get('X-UltraCache-Delivery-Phase') for x in app.actual], ['public-select', 'prepare'])
            self.assertEqual(len(observed), 1)
            self.assertEqual(self.frame(get, observed[0])[0], 409)

    def test_fresh_prepare_identity_uses_production_frame_and_original_copy_once(self):
        self.exercise()

    def test_fresh_prepare_gzip_uses_production_frame_and_native_encoding_once(self):
        self.exercise(compressed=True)

    def test_bad_optional_metadata_preserves_original_response_without_source_acquisition(self):
        self.exercise(corrupt=True)

    def test_real_purge_revokes_production_frame_and_copy_without_rerender(self):
        self.exercise(purge=True)

    def test_native_stored_gzip_frame_keeps_zero_decoded_extents_with_identity_output(self):
        self.exercise(stored_gzip=True)

    def test_native_stored_gzip_frame_keeps_zero_decoded_extents_with_gzip_output(self):
        self.exercise(compressed=True, stored_gzip=True)
