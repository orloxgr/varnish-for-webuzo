"""Original-Cookie inline v2 uses one mock application execution per cold owner."""
import copy
import json
import shutil
import unittest

from test_inline_selection_runtime import InlineApplication
from test_inline_selection import projection
from test_delivery_continuation import envelope
from test_cookie_delivery import proxy, cookies
from test_public_selection_runtime import control
from test_guest_publication import GUEST_POLICY
from test_reuse_cookie_inputs import seal_recipe


class CookieApplication(InlineApplication):
    def __init__(self, guest='equal'):
        super().__init__(); self.guest = guest; self.original = []

    def __call__(self, path, headers):
        self.original.append(dict(headers))
        assert headers.get('X-UltraCache-Delivery-Inline-Selection-Version') == '2'
        assert headers.get('Cookie', '').startswith('tracking=')
        legacy = dict(headers); legacy['X-UltraCache-Delivery-Inline-Selection-Version'] = '1'
        raw, fields = super().__call__(path, legacy)
        value = json.loads(raw); inline = value.pop('inlineSelection')
        selected = copy.deepcopy(inline['sourcePublic']); selected.pop('publicSource')
        selected.update(cookieUpdates=[], renderedFragments=json.loads(
            envelope(headers, headers.get('X-Test-Visitor', 'guest')))['renderedFragments'])
        selected['resolvedPublic'] = projection()
        actual = dict(selectedPublic=selected)
        if self.guest != 'absent':
            guest = inline['guestPublic']
            if self.guest == 'different':
                guest['guestInputs']['recipe'] = seal_recipe(dict(
                    inputs=dict(cookieNames=['tracking'], cookiePrefixes=[], phpMaxInputVars=1000),
                    fragments=[dict(url=f['url'], provider='mock', occurrences=f['occurrences'])
                               for f in selected['renderedFragments']]))
            actual['guestPublic'] = guest
        value['personalSelection'] = actual
        return json.dumps(value), [(key, '2' if key == 'X-UltraCache-Delivery-Inline-Selection-Version' else val)
                                   for key, val in fields]


@unittest.skipUnless(shutil.which('varnishd'), 'Native Varnish required; skip is not acceptance')
class InlineCookieRuntime(unittest.TestCase):
    def declare(self, get):
        response = control(get, enabled=True, names='', extra={
            'X-UltraCache-Public-Selection-Public-Source-Version': '1',
            'X-UltraCache-Public-Selection-Public-Source-Projection-Version': '1',
            'X-UltraCache-Public-Selection-Guest-Version': '1',
            'X-UltraCache-Public-Selection-Guest-Policy': GUEST_POLICY,
            'X-UltraCache-Public-Selection-Inline-Version': '1',
            'X-UltraCache-Public-Selection-Inline-Cookie-Version': '1'})
        self.assertEqual(response[0], 200)
        self.assertEqual(response[1].get('X-UltraCache-VCL-Public-Selection-Inline-Cookie-Version'), '1')

    def test_shared_cookie_is_preserved_on_first_render_then_another_visitor_hits(self):
        app = CookieApplication()
        with proxy('ultracache', app) as get:
            self.declare(get)
            first = get('/inline-cookie-hit', 'tracking=A')
            second = get('/inline-cookie-hit', 'tracking=B')
            self.assertEqual((first[0], second[0], first[2], second[2]),
                (200, 200, '<html>complete public guest</html>', '<html>complete public guest</html>'))
            self.assertEqual(len(app.calls), 1)
            self.assertEqual(app.original[0]['Cookie'], 'tracking=A')
            self.assertEqual(dict(second[1]).get('X-Cache'), 'HIT')
            self.assertEqual(len(cookies(first[1])), 2); self.assertEqual(cookies(second[1]), [])

    def test_absent_or_different_guest_keeps_actual_owner_without_another_render(self):
        for mode in ('absent', 'different'):
            with self.subTest(guest=mode):
                app = CookieApplication(mode)
                with proxy('ultracache', app) as get:
                    self.declare(get)
                    for visitor in ('A', 'B'):
                        response = get('/inline-cookie-private', 'tracking='+visitor,
                                       {'X-Test-Visitor': visitor})
                        self.assertEqual(response[0], 200)
                        self.assertIn('private:'+visitor, response[2])
                        self.assertEqual(dict(response[1]).get('Cache-Control'), 'private, no-store')
                        self.assertNotEqual(dict(response[1]).get('X-Cache'), 'HIT')
                    self.assertEqual(len(app.calls), 2)
                    self.assertEqual([h['Cookie'] for h in app.original], ['tracking=A', 'tracking=B'])
