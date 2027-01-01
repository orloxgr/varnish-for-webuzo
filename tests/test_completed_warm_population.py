"""Actual imported parent + authenticated Warm; declared producer, not WP proof."""
import base64
import copy
import hashlib
import json
import shutil
import subprocess
import unittest

from test_cookie_delivery import proxy, cookies
from test_cms_cookie_choices import cache
import test_completed_publication_runtime as completed_runtime
from test_guest_warm_projection import proof, DELIVERY
from test_public_selection_runtime import control


class CompletedProducer:
    def __init__(self):
        self.source = None
        self.calls = []
        self.wrong_generation = False
        self.before_guest = None
        self.decline_guest = False

    def __call__(self, path, headers):
        self.calls.append(dict(headers))
        role = headers.get('X-UltraCache-Delivery-Public-Source-Role')
        value = dict(schemaVersion=1, requestId=headers['X-UltraCache-Delivery-Request'],
                     originalUrl=headers['X-UltraCache-Delivery-Original-URL'])
        fields = [('Content-Type', 'application/vnd.ultracache.delivery+json'),
                  ('Cache-Control', 'private, no-store'),
                  ('X-UltraCache-Delivery-Public-Selection-Version', '1')]
        if role == 'resolver-v1':
            value['resolvedPublic'] = self.source['resolvedPublic']
            fields += [('X-UltraCache-Delivery-Public-Source-Version', '1'),
                       ('X-UltraCache-Delivery-Public-Source-Outcome', 'resolved')]
        elif role == 'parent-v1':
            value['selectedPublic'] = copy.deepcopy(self.source)
            if self.wrong_generation:
                # Another real source generation, internally consistent but not
                # the completed import this one-shot population was bound to.
                body = b'<html>superseding source</html>'
                value['selectedPublic']['publicParent'].update(
                    generation=hashlib.sha256(body).hexdigest(), bodyBase64=base64.b64encode(body).decode())
                value['selectedPublic']['occurrences'] = 0
                value['selectedPublic']['headers'] = [h.replace('Count: 4', 'Count: 0')
                    for h in value['selectedPublic']['headers']]
            fields += [('X-UltraCache-Delivery-Public-Source-Version', '1'),
                       ('X-UltraCache-Delivery-Public-Source-Outcome', 'captured')]
        elif headers.get('X-UltraCache-Delivery-Guest-Publication-Version') == '1':
            if self.before_guest:
                self.before_guest()
            if self.decline_guest:
                value['selectedPublic'] = self.source
            else:
                body = b'<html>actual complete guest from completed source</html>'
                value['guestPublic'] = dict(
                    policyDigest=headers['X-UltraCache-Delivery-Policy'],
                    wordpressPolicyDigest=headers['X-UltraCache-Delivery-WordPress-Policy'],
                    guestPolicyDigest=headers['X-UltraCache-Delivery-Guest-Publication-Policy'],
                    registryEpoch=headers['X-UltraCache-VCL-Public-Selection-Epoch'], scope='/',
                    manifest='guest.'+hashlib.sha256(body).hexdigest(),
                    sourceManifest=self.source['manifest'],
                    sourceGeneration=self.source['publicParent']['generation'], resolvedOccurrences=4,
                    resolvedPublic=self.source['resolvedPublic'], cookieDelivery='none',
                    publicParent=dict(generation=hashlib.sha256(body).hexdigest(),
                        bodyBase64=base64.b64encode(body).decode(), freshRemaining=30),
                    headers=['Content-Type: text/html; charset=UTF-8', 'Vary: Cookie'])
                fields += [('X-UltraCache-Delivery-Guest-Publication-Version', '1')]
        else:
            raise AssertionError('Population must not start a personal/page-template render')
        return json.dumps(value), fields


@unittest.skipUnless(shutil.which('varnishd'), 'Native Varnish required; skips are not qualification')
class CompletedWarmPopulation(unittest.TestCase):
    request = completed_runtime.CompletedPublicationRuntime.request
    reserve = completed_runtime.CompletedPublicationRuntime.reserve
    payload = completed_runtime.CompletedPublicationRuntime.payload

    def prepare(self, get, app, path='/'):
        completed_runtime.CompletedPublicationRuntime.declare(self, get)
        caps = {k:v for k,v in control(get)[1].items()}
        headers, reservation, projection = self.reserve(get, extra={completed_runtime.PREFIX+'URL':path})
        html = ('<html>'+''.join('<esi:include src="/private-part?slot=%d"/>'%i for i in range(4))+'</html>').encode()
        value = self.payload(reservation, projection, html, url=path)
        selected = value['selectedPublic']; selected['occurrences'] = 4
        selected['headers'] = [h.replace('Count: 0', 'Count: 4') for h in selected['headers']]
        selected['headers'] += ['Surrogate-Control: ESI/1.0', 'X-UltraCache-ESI-Shared-Parent: 1']
        app.source = selected
        status, receipt = self.request(get, 'commit', headers, json.dumps(value))
        self.assertEqual((status, receipt['status']), (200, 'stored'))
        self.assertTrue(receipt['storedNow']); self.assertEqual(app.calls, [])
        return caps, html.decode()

    def test_hot_import_missing_guest_then_actual_guest_hits_and_repeated_warm_without_producer(self):
        app = CompletedProducer()
        with proxy('ultracache', app) as get:
            caps, html = self.prepare(get, app)
            signed = proof('/', caps, accept='text/html')
            warmed = get('/', extra=signed)
            self.assertEqual(warmed[0], 200, warmed)
            self.assertEqual(dict(warmed[1]).get(DELIVERY), 'public-parent-only')
            self.assertEqual(dict(warmed[1]).get('X-UltraCache-Warm-Guest'), 'populated')
            self.assertEqual(warmed[2], html); self.assertEqual(cookies(warmed[1]), [])
            self.assertEqual([h.get('X-UltraCache-Delivery-Public-Source-Role') for h in app.calls],
                             ['resolver-v1', 'parent-v1', None])
            calls = len(app.calls)
            for label in ('first', 'second'):
                result = get('/', extra={'Accept':'text/html', 'X-Test-Visitor':label})
                self.assertEqual((result[0], cache(result[1])), (200, 'HIT'))
                self.assertEqual(dict(result[1]).get('X-UltraCache-Guest-Publication'), '1')
                self.assertNotIn('<esi:', result[2]); self.assertEqual(cookies(result[1]), [])
                vsl = subprocess.check_output(['varnishlog', '-n', str(get.instance), '-d', '-g', 'request',
                    '-q', 'ReqHeader:X-Test-Visitor eq "'+label+'"', '-i', 'Begin,Link'], text=True)
                self.assertNotIn('public-inventory', vsl); self.assertNotIn(' reuse', vsl)
                self.assertNotIn('bereq', vsl)
            again = get('/', extra=signed)
            self.assertEqual((again[0], cache(again[1]), again[2]), (200, 'HIT', html))
            self.assertNotIn('X-UltraCache-Warm-Guest', dict(again[1]))
            self.assertEqual(len(app.calls), calls)

    def test_different_source_generation_cannot_compile_or_publish_guest(self):
        app = CompletedProducer(); app.wrong_generation = True
        with proxy('ultracache', app) as get:
            caps, _ = self.prepare(get, app)
            result = get('/', extra=proof('/', caps, accept='text/html'))
            self.assertEqual(result[0], 503)
            self.assertNotIn('X-UltraCache-Warm-Guest', dict(result[1]))
            self.assertEqual([h.get('X-UltraCache-Delivery-Public-Source-Role') for h in app.calls],
                             ['resolver-v1', 'parent-v1'])

    def test_purge_during_compilation_retires_the_import_before_guest_storage(self):
        app = CompletedProducer()
        with proxy('ultracache', app) as get:
            caps, _ = self.prepare(get, app)
            app.before_guest = lambda: self.assertEqual(control(get, operation='exact-purge', path='/')[0], 200)
            result = get('/', extra=proof('/', caps, accept='text/html'))
            self.assertEqual(result[0], 503)
            self.assertNotIn('X-UltraCache-Warm-Guest', dict(result[1]))

    def test_declined_guest_retains_correct_parent_without_claiming_guest_population(self):
        app = CompletedProducer(); app.decline_guest = True
        with proxy('ultracache', app) as get:
            caps, html = self.prepare(get, app)
            result = get('/', extra=proof('/', caps, accept='text/html'))
            self.assertEqual((result[0], result[2]), (200, html))
            self.assertNotIn('X-UltraCache-Warm-Guest', dict(result[1]))
            self.assertEqual(cookies(result[1]), [])

    def test_new_more_specific_scope_retires_ancestor_population_before_guest_storage(self):
        app = CompletedProducer(); path='/area/page/'
        with proxy('ultracache', app) as get:
            caps, _ = self.prepare(get, app, path)
            app.before_guest = lambda: self.assertEqual(control(get, enabled=True, names='', scope='/area/')[0], 200)
            result = get(path, extra=proof(path, caps, accept='text/html'))
            self.assertEqual(result[0], 503)
            self.assertNotIn('X-UltraCache-Warm-Guest', dict(result[1]))


if __name__ == '__main__':
    unittest.main()
