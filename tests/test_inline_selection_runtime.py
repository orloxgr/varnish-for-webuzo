"""One original application execution through native HTTP; declared mock only."""
import base64
import copy
import hashlib
import json
import shutil
import unittest

from test_cookie_delivery import proxy, cookies
from test_cold_public_selection import Application
from test_cms_cookie_choices import cache
from test_guest_publication import GUEST_POLICY
from test_public_selection_runtime import control
from test_inline_selection import projection
from test_reuse_cookie_inputs import seal_recipe
from test_guest_projected_variant import ProjectedGuests
from test_projected_variant_lookup import NAMES, VARIANT_CHOICES


class InlineApplication(Application):
    def __init__(self, mode='finished'):
        super().__init__(private=True)
        self.mode = mode
        self.wire = []

    def __call__(self, path, headers):
        self.wire.append(dict(headers))
        result = super().__call__(path, headers)
        if headers.get('X-UltraCache-Delivery-Inline-Selection-Version') != '1':
            return result
        value = json.loads(result[0]); selected = value.pop('selectedPublic')
        selected['resolvedPublic'] = projection()
        if self.mode == 'preparing':
            selected['publicParent']['freshRemaining'] = 0
            value['inlineSelection'] = dict(selectedPublic=selected)
        elif self.mode == 'private':
            value['inlineSelection'] = dict(privateDocument=dict(status=200, contentType='text/html',
                bodyBase64=base64.b64encode(('private:'+headers.get('X-Test-Visitor', 'original')).encode()).decode()))
        else:
            source = copy.deepcopy(selected)
            source.pop('cookieUpdates'); source.pop('renderedFragments')
            source['publicSource'] = dict(version=1, role='parent-v1')
            body = b'<html>complete public guest</html>'
            recipe = seal_recipe(dict(inputs=dict(cookieNames=['actual_session'], cookiePrefixes=[],
                phpMaxInputVars=1000), fragments=[dict(url=f['url'], provider='mock', occurrences=f['occurrences'])
                for f in selected['renderedFragments']]))
            guest = dict(policyDigest=selected['policyDigest'], wordpressPolicyDigest=selected['wordpressPolicyDigest'],
                guestPolicyDigest=GUEST_POLICY, registryEpoch=headers['X-UltraCache-VCL-Public-Selection-Epoch'], scope='/',
                manifest='guest.'+hashlib.sha256(body).hexdigest(), sourceManifest=source['manifest'],
                sourceGeneration=source['publicParent']['generation'], resolvedPublic=projection(), resolvedOccurrences=3,
                publicParent=dict(bodyBase64=base64.b64encode(body).decode(), generation=hashlib.sha256(body).hexdigest(),
                    freshRemaining=120), headers=['Content-Type: text/html'], cookieDelivery='none',
                guestInputs=dict(version=1, privateOccurrences=3, recipe=recipe))
            value['inlineSelection'] = dict(sourcePublic=source, guestPublic=guest)
        return json.dumps(value), [('Content-Type', 'application/vnd.ultracache.delivery+json'),
            ('Cache-Control', 'private, no-store'), ('X-UltraCache-Delivery-Public-Selection-Version', '1'),
            ('X-UltraCache-Delivery-Inline-Selection-Version', '1'),
            ('Set-Cookie', 'original_issuer=first; Path=/; HttpOnly'), ('Set-Cookie', 'original_issuer=final; Path=/; HttpOnly')]


@unittest.skipUnless(shutil.which('varnishd'), 'Native Varnish required; skip is not acceptance')
class InlineSelectionRuntime(unittest.TestCase):
    def declare(self, get, names=''):
        response = control(get, enabled=True, names=names, extra={
            'X-UltraCache-Public-Selection-Public-Source-Version': '1',
            'X-UltraCache-Public-Selection-Public-Source-Projection-Version': '1',
            'X-UltraCache-Public-Selection-Guest-Version': '1',
            'X-UltraCache-Public-Selection-Guest-Policy': GUEST_POLICY,
            'X-UltraCache-Public-Selection-Inline-Version': '1'})
        self.assertEqual(response[0], 200)
        self.assertEqual(dict(response[1]).get('X-UltraCache-VCL-Public-Selection-Inline-Version'), '1')

    def test_first_guest_uses_one_origin_execution_and_keeps_real_issuer_fields_off_later_hit(self):
        app = InlineApplication()
        with proxy('ultracache', app) as get:
            self.declare(get)
            first = get('/inline-first')
            self.assertEqual((first[0], cache(first[1]), first[2]), (200, 'MISS', '<html>complete public guest</html>'))
            self.assertEqual(dict(first[1]).get('X-UltraCache-Guest-Publication'), '1')
            self.assertEqual(cookies(first[1]), ['original_issuer=first; Path=/; HttpOnly', 'original_issuer=final; Path=/; HttpOnly'])
            self.assertEqual(len(app.calls), 1)
            self.assertEqual(app.wire[0].get('X-UltraCache-Delivery-Public-Source-Role'), 'resolver-v1')
            self.assertEqual(app.wire[0].get('X-UltraCache-Delivery-Guest-Publication-Version'), '1')
            self.assertIsNone(app.wire[0].get('Cookie'))
            get.stop_origin()
            second = get('/inline-first')
            self.assertEqual((second[0], cache(second[1]), second[2]), (200, 'HIT', first[2]))
            self.assertEqual(cookies(second[1]), [])
            self.assertEqual(len(app.calls), 1)

    def test_preparing_parent_is_composed_once_and_stays_private_even_in_aggressive_mode(self):
        app = InlineApplication('preparing')
        with proxy('ultracache', app, site_settings={'aggressive': True}) as get:
            self.declare(get)
            first = get('/inline-preparing', extra={'X-Test-Visitor': 'owner-A'})
            self.assertEqual(first[0], 200)
            self.assertIn('private:owner-A', first[2]); self.assertIn('nonce:owner-A', first[2])
            self.assertNotIn('<esi:', first[2])
            self.assertEqual(dict(first[1]).get('Cache-Control'), 'private, no-store')
            self.assertEqual(dict(first[1]).get('X-UltraCache-Cacheable'), '0')
            self.assertNotIn('X-UltraCache-Guest-Publication', dict(first[1]))
            self.assertEqual(len(app.calls), 1)
            second = get('/inline-preparing', extra={'X-Test-Visitor': 'owner-B'})
            self.assertEqual(second[0], 200); self.assertIn('private:owner-B', second[2])
            self.assertNotIn('owner-A', second[2]); self.assertNotEqual(cache(second[1]), 'HIT')
            self.assertEqual(len(app.calls), 2)

    def test_original_private_document_finishes_without_another_origin_execution(self):
        app = InlineApplication('private')
        with proxy('ultracache', app) as get:
            self.declare(get)
            first = get('/inline-private', extra={'X-Test-Visitor': 'owner-A'})
            second = get('/inline-private', extra={'X-Test-Visitor': 'owner-B'})
            self.assertEqual((first[0], first[2], second[0], second[2]), (200, 'private:owner-A', 200, 'private:owner-B'))
            self.assertEqual(len(app.calls), 2)
            self.assertEqual(dict(first[1]).get('Cache-Control'), 'private, no-store')
            self.assertNotIn('X-UltraCache-Guest-Publication', dict(second[1]))
            self.assertNotEqual(cache(second[1]), 'HIT')
            self.assertEqual(cookies(first[1]), ['original_issuer=first; Path=/; HttpOnly', 'original_issuer=final; Path=/; HttpOnly'])

    def test_changed_issuer_tuple_retains_the_existing_three_stage_pipeline(self):
        class ChangedTuple(ProjectedGuests):
            def resolve(self, raw):
                if 'cmplz_id=' not in (raw or ''):
                    raw = (raw or '')+'; cmplz_id=issuer-default'
                return super().resolve(raw)

            def __call__(self, path, headers):
                # The new PHP resolver declines inline on changed projection,
                # returning the existing typed resolvedPublic response.
                if headers.get('X-UltraCache-Delivery-Inline-Selection-Version') == '1':
                    headers = dict(headers)
                    headers.pop('X-UltraCache-Delivery-Guest-Publication-Version', None)
                return super().__call__(path, headers)

        app = ChangedTuple()
        with proxy('ultracache', app, policies=VARIANT_CHOICES) as get:
            self.declare(get, ','.join(NAMES))
            first = get('/inline-resolved')
            self.assertEqual((first[0], cache(first[1])), (200, 'MISS'))
            self.assertEqual([h.get('X-UltraCache-Delivery-Public-Source-Role') for _, h in app.calls],
                             ['resolver-v1', 'parent-v1', None])
            self.assertEqual(app.calls[0][1].get('X-UltraCache-Delivery-Inline-Selection-Version'), '1')
            self.assertIsNone(app.calls[1][1].get('X-UltraCache-Delivery-Inline-Selection-Version'))
            self.assertEqual(app.calls[1][1].get('Cookie'), 'cmplz_id=issuer-default')
            get.stop_origin()
            second = get('/inline-resolved')
            self.assertEqual((second[0], cache(second[1]), second[2]), (200, 'HIT', first[2]))
            self.assertEqual(len(app.calls), 3)


if __name__ == '__main__':
    unittest.main()
