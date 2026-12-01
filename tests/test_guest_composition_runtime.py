"""Independent public children under a typed native guest parent; mock origin."""
import base64
import hashlib
import json
import shutil
import time
import unittest

from test_inline_selection_runtime import InlineApplication, InlineSelectionRuntime
from test_cookie_delivery import proxy, cookies
from test_cms_cookie_choices import cache
from test_public_selection_runtime import control
from test_guest_publication import GUEST_POLICY
from test_public_fragment_ttl import fields
from test_guest_composition import CHILD

FAST = CHILD
SLOW = CHILD.replace('cHVibGlj.', 'c2xvdw.')


class CompositionApplication(InlineApplication):
    def __init__(self):
        super().__init__()
        self.children = {FAST:0,SLOW:0}

    def __call__(self,path,headers):
        if path in self.children:
            assert headers.get('Cookie') is None
            assert headers.get('Authorization') is None
            assert headers.get('X-UltraCache-Delivery-Phase') is None
            self.children[path] += 1
            return ('fast-' if path == FAST else 'slow-')+str(self.children[path]), fields(3 if path == FAST else 120)
        raw, response = super().__call__(path,headers)
        payload = json.loads(raw)
        guest = payload['inlineSelection'].pop('guestPublic')
        assert headers.get('X-UltraCache-VCL-Guest-Public-ESI-Version') == '1'
        body = ('<html>[<esi:include src="'+FAST+'" />][<esi:include src="'+SLOW+'" />]</html>').encode()
        guest['publicParent'].update(bodyBase64=base64.b64encode(body).decode(),generation=hashlib.sha256(body).hexdigest())
        guest['publicIncludes'] = [dict(url=FAST,occurrences=1),dict(url=SLOW,occurrences=1)]
        guest['resolvedOccurrences'] += 2
        guest['headers'].append('Cache-Control: private, no-store')
        payload['inlineSelection']['guestComposition'] = guest
        return json.dumps(payload), response


@unittest.skipUnless(shutil.which('varnishd'),'Native Varnish required; skip is not acceptance')
class GuestCompositionRuntime(unittest.TestCase):
    def declare(self,get):
        response=control(get,enabled=True,names='',extra={
            'X-UltraCache-Public-Selection-Public-Source-Version':'1',
            'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1',
            'X-UltraCache-Public-Selection-Inline-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY,
            'X-UltraCache-Public-Selection-Guest-Public-ESI-Version':'1'})
        self.assertEqual(response[0],200)
        self.assertEqual(dict(response[1]).get('X-UltraCache-VCL-Guest-Public-ESI-Version'),'1')

    def test_guest_parent_survives_short_child_expiry_even_with_aggressive_caching(self):
        app=CompositionApplication()
        with proxy('ultracache',app,site_settings={'aggressive':True,'aggressive_ttl':60}) as get:
            self.declare(get)
            first=get('/composition-parent')
            self.assertEqual((first[0],cache(first[1]),first[2]),(200,'MISS','<html>[fast-1][slow-1]</html>'))
            self.assertEqual(dict(first[1]).get('X-UltraCache-Guest-Composition'),'1')
            self.assertEqual(dict(first[1]).get('Cache-Control'),'private, no-store')
            self.assertEqual(cookies(first[1]),['original_issuer=first; Path=/; HttpOnly','original_issuer=final; Path=/; HttpOnly'])
            second=get('/composition-parent')
            self.assertEqual((cache(second[1]),second[2]),('HIT',first[2]))
            self.assertEqual(cookies(second[1]),[])
            time.sleep(4.1)
            third=get('/composition-parent')
            self.assertEqual((cache(third[1]),third[2]),('HIT','<html>[fast-2][slow-1]</html>'))
            self.assertEqual(len(app.calls),1,'No parent application execution at child expiry')
            self.assertEqual(app.children,{FAST:2,SLOW:1})

    def test_shared_guest_reuses_parent_without_replaying_original_issuer_cookies(self):
        app=CompositionApplication()
        with proxy('ultracache',app) as get:
            self.declare(get)
            first=get('/composition-shared')
            self.assertEqual(first[0],200)
            shared=get('/composition-shared','tracking=visitor-B')
            self.assertEqual((shared[0],cache(shared[1]),shared[2]),(200,'HIT',first[2]))
            self.assertEqual(len(app.calls),1)
            self.assertEqual(cookies(shared[1]),[])
            self.assertEqual(dict(shared[1]).get('Cache-Control'),'private, no-store')

    def test_selected_parent_expiry_is_not_extended_by_aggressive_site_ttl(self):
        class ShortParent(CompositionApplication):
            def __call__(self,path,headers):
                result=super().__call__(path,headers)
                if path in self.children:return result
                value=json.loads(result[0])
                value['inlineSelection']['guestComposition']['publicParent']['freshRemaining']=2
                return json.dumps(value),result[1]
        app=ShortParent()
        with proxy('ultracache',app,site_settings={'aggressive':True,'aggressive_ttl':60}) as get:
            self.declare(get)
            self.assertEqual(get('/short-parent')[0],200)
            self.assertEqual(cache(get('/short-parent')[1]),'HIT')
            time.sleep(2.2)
            refreshed=get('/short-parent')
            self.assertEqual(refreshed[0],200)
            self.assertNotEqual(cache(refreshed[1]),'HIT')
            self.assertEqual(len(app.calls),2)
            self.assertEqual(app.children,{FAST:1,SLOW:1},'Parent expiry does not invalidate fresh children')

    def test_unexpected_nested_private_child_is_visible_and_never_executes_an_unprepared_owner(self):
        secret=CHILD+'&esi_scope=private'
        class ChangedChild(CompositionApplication):
            def __call__(self,path,headers):
                if path==secret:raise AssertionError('Unprepared private callback executed')
                if path==FAST:
                    self.children[path]+=1
                    return '<esi:include src="'+secret.replace('&','&amp;')+'" />',fields(0)+[('Surrogate-Control','ESI/1.0')]
                return super().__call__(path,headers)
        app=ChangedChild()
        with proxy('ultracache',app) as get:
            self.declare(get)
            for expected in ('MISS','HIT'):
                response=get('/changed-private-child')
                self.assertEqual(response[0],200)
                self.assertEqual(cache(response[1]),expected)
                self.assertIn('data-ultracache-fragment-http-error=503',response[2])
                self.assertIn('slow-1',response[2])
                self.assertNotIn('<esi:',response[2])
            self.assertEqual(len(app.calls),1)


if __name__ == '__main__':
    unittest.main()
