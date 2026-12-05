"""Actual production native adoption with a synthetic signed plan producer.
Not WordPress script printing, browser execution or projected-cache proof.
"""
import base64
import copy
import gzip
import hashlib
import http.client
import json

from test_source_composition_runtime import SourceComposition, SourceApplication, JS_POLICY
from test_script_projection import canonical
from test_public_selection_runtime import control


def native_original(frame, rows):
    public = {u['occurrenceRef']: u for u in frame['publicUnits']}
    private = {u['occurrenceRef']: u for u in frame['privateBoundaries']}
    bodies = {r['url']: r['html'].encode() for r in rows}
    spans, actual = [], []

    def append(unit, body, offset, length):
        if not length: return
        data = body[offset:offset + length]
        spans.append(dict(unit=unit['unitRef'], occurrence=unit['occurrenceRef'], generation=unit['generation'],
            scope=unit['scope'], offset=offset, length=length, bodySha256=hashlib.sha256(body).hexdigest(),
            sha256=hashlib.sha256(data).hexdigest()))
        actual.append(data)

    def walk(ref):
        if ref in private:
            unit = private[ref]; body = bodies[unit['url']]
            append(unit, body, 0, len(body)); return
        unit = public[ref]; body = base64.b64decode(unit['bodyBase64'])
        actions = [(e['offset'], 1, i, e) for i, e in enumerate(unit['extents']) if e['output'] and e['length']]
        actions += [(e['offset'], 0, e['order'], e) for e in unit['events']]
        for offset, kind, order, value in sorted(actions):
            if kind: append(unit, body, value['offset'], value['length'])
            else: walk(value['occurrenceRef'])
    walk(frame['rootOccurrenceRef'])
    return spans, actual


def projection_for(frame, rows):
    spans, bodies = native_original(frame, rows)
    chosen = next(i for i, span in enumerate(spans) if span['scope'] == 'private')
    original = b''.join(bodies)
    derived_body = b'<b>' + bodies[chosen] + b'</b>!!'
    body_hash = hashlib.sha256(derived_body).hexdigest()
    ref = 'synthetic-private-derived'
    derived = dict(unit=ref, scope='private', generation=body_hash, bodySha256=body_hash,
        byteLength=len(derived_body), bodyBase64=base64.b64encode(derived_body).decode(),
        origin=dict(sha256=spans[chosen]['sha256'], spans=[copy.deepcopy(spans[chosen])]))
    spans[chosen] = dict(unit=ref, occurrence=ref, generation=body_hash, scope='private', offset=0,
        length=len(derived_body), bodySha256=body_hash, sha256=body_hash)
    bodies[chosen] = derived_body
    result = {key: frame[key] for key in ('frameId', 'publicSourceContext', 'entryMode', 'javascriptPolicy', 'applicationScope', 'manifestIdentity')}
    result.update(version=1, sourceSha256=hashlib.sha256(original).hexdigest(),
        sha256=hashlib.sha256(b''.join(bodies)).hexdigest(), segments=spans, derivedUnits=[derived])
    result['planDigest'] = hashlib.sha256(canonical(result)).hexdigest()
    return result


class ScriptProjectionAdoption(SourceComposition):
    def exercise_adoption(self, mode, compressed=False):
        holder, observed = {}, []

        def prepared(headers, raw):
            observed.append(dict(headers))
            compact = headers.get('X-UltraCache-Backend-Features')
            if compact:
                self.assertEqual(compact[:2], '1.')
                self.assertTrue(int(compact[2:], 16) & 0x00200000)
            else:
                self.assertEqual(headers.get('X-UltraCache-Delivery-Source-Frame-Version'), '1')
            response = self.frame(holder['get'], headers)
            self.assertEqual(response[0], 200, response)
            context = json.loads(response[2])
            self.assertEqual(context['scriptProjectionVersion'], 1)
            frame = context['sourceFrame']
            value = json.loads(raw)
            plan = projection_for(frame, value['renderedFragments'])
            if mode.endswith('invalid'): plan['planDigest'] = 'f' * 64
            if mode == 'complete-unbound':
                plan['frameId'] = 'f' * 64
                plan['planDigest'] = hashlib.sha256(canonical(plan)).hexdigest()
            if mode.startswith('complete'): value['scriptSourceFormat'] = 'complete-private-script-source-v1'
            if not mode.endswith('absent'): value['scriptProjection'] = plan
            if mode == 'complete-document':
                value.pop('renderedFragments'); value.pop('publicParent', None)
                value['privateDocument'] = dict(status=200, contentType='text/html',
                    bodyBase64=base64.b64encode(b'<script>unbound-document</script>').decode())
            return json.dumps(value)

        class Producer(SourceApplication):
            def __call__(self, path, headers):
                body, fields = super().__call__(path, headers)
                if headers.get('X-UltraCache-Delivery-Phase') == 'prepare': body = prepared(headers, body)
                return body, fields

        app = Producer(lambda headers, raw: None)
        with self.observed(app) as get:
            holder['get'] = get
            self.declare(get, fragment_caching=False)
            extra = dict(self.declaration_headers)
            extra['X-UltraCache-Public-Selection-JavaScript-Policy'] = '1.' + JS_POLICY
            self.assertEqual(control(get, enabled=True, names='', extra=extra)[0], 200)
            self.assertEqual(get('/source-root')[0], 200)
            client = http.client.HTTPConnection(*get.endpoint, timeout=15)
            try:
                headers = dict(get.request_headers, Cookie='actual_session=A')
                headers.update({'X-Test-Visitor': 'A', 'Accept-Encoding': 'gzip' if compressed else 'identity'})
                client.request('GET', '/source-root', headers=headers)
                response = client.getresponse(); result = response.status, response.getheaders(), response.read()
            finally: client.close()
            refused = mode in ('complete-invalid', 'complete-absent', 'complete-unbound', 'complete-document')
            self.assertEqual(result[0], 503 if refused else 200, result)
            if refused:
                self.assertNotIn(b'[private:A]', result[2]); self.assertNotIn(b'unbound-document', result[2])
            else:
                body = gzip.decompress(result[2]) if compressed else result[2]
                first = b'[<b>private:A</b>!!]' if mode == 'complete-valid' else b'[private:A]'
                self.assertEqual(body, b'<html>parent' + first + b'[private:A][nonce:A]actual-public-child</html>')
                fields = dict(result[1]); self.assertEqual(fields['Cache-Control'], 'private, no-store')
                self.assertEqual(int(fields['Content-Length']), len(result[2]))
            self.assertEqual(len(app.public_calls), 1)
            self.assertEqual([x.get('X-UltraCache-Delivery-Phase') for x in app.actual], ['public-select', 'prepare'])
            self.assertEqual(len(observed), 1)
            self.assertEqual(self.frame(get, observed[0])[0], 409)

    def test_complete_plan_is_adopted_through_actual_prepare_envelope(self): self.exercise_adoption('complete-valid')
    def test_complete_plan_is_adopted_with_native_gzip(self): self.exercise_adoption('complete-valid', True)
    def test_legacy_invalid_optional_plan_keeps_original_once(self): self.exercise_adoption('legacy-invalid')
    def test_complete_invalid_plan_refuses_without_original_or_rerender(self): self.exercise_adoption('complete-invalid')
    def test_complete_missing_plan_refuses_without_original_or_rerender(self): self.exercise_adoption('complete-absent')
    def test_complete_unbound_plan_refuses_without_original_or_rerender(self): self.exercise_adoption('complete-unbound')
    def test_complete_document_cannot_bypass_projection_required_rows(self): self.exercise_adoption('complete-document')
