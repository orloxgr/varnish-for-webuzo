"""Projected Shared-cookie guest fills with declared mock provider inputs.

This exercises native HTTP transport, not actual WordPress/User Switching.
"""
import base64
import copy
import hashlib
import json
import shutil
import unittest

from test_cookie_delivery import proxy, cookies
from test_cms_cookie_choices import cache
from test_cold_public_selection import Application
from test_delivery_continuation import BODY, PRIVATE, ADAPTIVE
from test_guest_projected_variant import ProjectedGuests
from test_guest_publication import GUEST_POLICY
from test_public_selection_runtime import control
from test_reuse_cookie_inputs import seal_recipe


class SharedProjectedGuests(ProjectedGuests):
    def __init__(self):
        super().__init__()
        self.base=Application(private=True)
        self.recipe=seal_recipe(dict(inputs=dict(cookieNames=['actual_session'],
            cookiePrefixes=['actual_auth_'],phpMaxInputVars=1000),fragments=[
                dict(url=PRIVATE,provider='personal',occurrences=2),
                dict(url=ADAPTIVE,provider='nonce',occurrences=1)]))
        self.supported_recipe=True

    def resolve(self,raw):
        return dict(version=1,bucket='html',locale='en_US',language='en',cookieValues=[])

    def __call__(self,path,headers):
        role=headers.get('X-UltraCache-Delivery-Public-Source-Role')
        if role is None and headers.get('X-UltraCache-Delivery-Guest-Publication-Version')=='1':
            self.calls.append((path,dict(headers)));self.guest_calls.append(dict(headers))
            expected=json.loads(base64.b64decode(headers['X-UltraCache-Delivery-Public-Source-Projection']))
            source=self.sources[self.tuple_key(expected)]
            body=b'<html>complete anonymous public page</html>'
            value=dict(schemaVersion=1,requestId=headers['X-UltraCache-Delivery-Request'],
                originalUrl=headers['X-UltraCache-Delivery-Original-URL'],guestPublic=dict(
                    policyDigest=headers['X-UltraCache-Delivery-Policy'],
                    wordpressPolicyDigest=headers['X-UltraCache-Delivery-WordPress-Policy'],
                    guestPolicyDigest=GUEST_POLICY,registryEpoch=headers['X-UltraCache-VCL-Public-Selection-Epoch'],
                    scope='/',manifest='guest.'+hashlib.sha256(body).hexdigest(),
                    sourceManifest=source['manifest'],sourceGeneration=source['publicParent']['generation'],
                    resolvedPublic=expected,resolvedOccurrences=3,
                    publicParent=dict(bodyBase64=base64.b64encode(body).decode(),
                        generation=hashlib.sha256(body).hexdigest(),freshRemaining=120),
                    headers=['Content-Type: text/html'],cookieDelivery='none',
                    guestInputs=dict(version=1,privateOccurrences=3,recipe=copy.deepcopy(self.recipe))))
            if not self.supported_recipe:value['guestPublic']['guestInputs']['recipe']['digest']='0'*64
            return json.dumps(value),[('Content-Type','application/vnd.ultracache.delivery+json'),
                ('Cache-Control','private, no-store'),('X-UltraCache-Delivery-Public-Selection-Version','1'),
                ('X-UltraCache-Delivery-Guest-Publication-Version','1')]
        if role is None and headers.get('X-UltraCache-Delivery-Phase')=='public-select':
            self.calls.append((path,dict(headers)))
            owner=next((pair.split('=',1)[1] for pair in headers.get('Cookie','').split('; ')
                        if pair.startswith('actual_session=')),headers.get('X-Test-Visitor','guest'))
            body=('private:'+owner).encode()
            return json.dumps(dict(schemaVersion=1,requestId=headers['X-UltraCache-Delivery-Request'],
                originalUrl=headers['X-UltraCache-Delivery-Original-URL'],privateDocument=dict(
                    status=200,contentType='text/html',bodyBase64=base64.b64encode(body).decode()))),[
                        ('Content-Type','application/vnd.ultracache.delivery+json'),
                        ('Cache-Control','private, no-store'),('X-UltraCache-Delivery-Public-Selection-Version','1')]
        result=super().__call__(path,headers)
        if role=='parent-v1':
            value=json.loads(result[0]);source=value['selectedPublic']
            source['publicParent'].update(bodyBase64=base64.b64encode(BODY.encode()).decode(),
                                          generation=hashlib.sha256(BODY.encode()).hexdigest())
            self.sources[self.tuple_key(source['resolvedPublic'])]=source
            return json.dumps(value),result[1]
        return result


@unittest.skipUnless(shutil.which('varnishd'),'Native Varnish required; skip is not acceptance')
class ColdSharedGuest(unittest.TestCase):
    def declare(self,get,projected=True):
        extra={'X-UltraCache-Public-Selection-Guest-Version':'1',
               'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY}
        if projected:extra.update({'X-UltraCache-Public-Selection-Public-Source-Version':'1',
                                  'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1'})
        self.assertEqual(control(get,enabled=True,names='',extra=extra)[0],200)

    def test_first_shared_visit_compiles_complete_guest_and_next_visitor_hits_without_origin(self):
        app=SharedProjectedGuests()
        with proxy('ultracache',app) as get:
            self.declare(get)
            first=get('/cold-shared','public_metric=A')
            self.assertEqual((first[0],cache(first[1])),(200,'MISS'))
            self.assertEqual(dict(first[1]).get('X-UltraCache-Guest-Publication'),'1')
            self.assertIn('complete anonymous public page',first[2]);self.assertEqual(cookies(first[1]),[])
            self.assertEqual([h.get('X-UltraCache-Delivery-Public-Source-Role') for _,h in app.calls],
                             ['resolver-v1','parent-v1',None])
            self.assertEqual(app.calls[0][1].get('Cookie'),'public_metric=A')
            self.assertIsNone(app.calls[1][1].get('Cookie'))
            count=len(app.calls);get.stop_origin()
            second=get('/cold-shared','public_metric=B')
            self.assertEqual((second[0],cache(second[1]),second[2]),(200,'HIT',first[2]))
            self.assertEqual(dict(second[1]).get('X-UltraCache-Guest-Publication'),'1')
            self.assertEqual(len(app.calls),count)

    def test_real_provider_input_declines_guest_and_keeps_original_owner_private(self):
        app=SharedProjectedGuests()
        with proxy('ultracache',app) as get:
            self.declare(get)
            first=get('/identity','actual_session=owner-A; public_metric=A')
            self.assertEqual((first[0],first[2]),(200,'private:owner-A'))
            self.assertNotIn('X-UltraCache-Guest-Publication',dict(first[1]))
            self.assertEqual(app.calls[-1][1].get('Cookie'),'actual_session=owner-A; public_metric=A')
            self.assertEqual(len(app.guest_calls),1,'Proof must reject an actual provider input after guest compilation')
            shared=get('/identity','public_metric=anonymous')
            self.assertEqual(shared[0],200)
            self.assertEqual(dict(shared[1]).get('X-UltraCache-Guest-Publication'),'1')
            second=get('/identity','actual_session=owner-B; public_metric=B')
            self.assertEqual((second[0],second[2]),(200,'private:owner-B'))
            self.assertNotIn('owner-A',second[2])
            self.assertNotIn('X-UltraCache-Guest-Publication',dict(second[1]))

    def test_absent_projected_capabilities_keep_legacy_private_fallback(self):
        app=SharedProjectedGuests()
        with proxy('ultracache',app) as get:
            self.declare(get,projected=False)
            result=get('/legacy','public_metric=A',{'X-Test-Visitor':'legacy-owner'})
            self.assertEqual(result[0],200);self.assertIn('private:legacy-owner',result[2])
            self.assertNotIn('X-UltraCache-Guest-Publication',dict(result[1]))
            self.assertFalse(app.guest_calls)

    def test_unsupported_provider_recipe_cannot_admit_complete_guest(self):
        app=SharedProjectedGuests();app.supported_recipe=False
        with proxy('ultracache',app) as get:
            self.declare(get)
            result=get('/unsupported','public_metric=A',{'X-Test-Visitor':'fallback-owner'})
            self.assertEqual(result[0],200);self.assertIn('private:fallback-owner',result[2])
            self.assertNotIn('X-UltraCache-Guest-Publication',dict(result[1]))


if __name__=='__main__':unittest.main()
