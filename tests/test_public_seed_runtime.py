"""Two finite native PUBLIC seed scenarios with an explicit mock producer.

Counters measure mock callbacks/origin requests, never real WP bootstraps.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import select
import shutil
import socket
import subprocess
import unittest
from urllib.parse import parse_qs, urlsplit

from test_guest_composition_runtime import CompositionApplication, FAST, SLOW
from test_fragment_batch_wire import token
from test_cookie_delivery import proxy, cookies
from test_public_selection_runtime import control
from test_guest_publication import GUEST_POLICY
from test_public_fragment_ttl import fields
from test_cms_cookie_choices import cache
from test_reuse_cookie_inputs import seal_recipe
from test_cold_public_selection import Application
from test_inline_selection import projection


class SeedApplication(CompositionApplication):
    def __init__(self, zero=False, pure=False):
        super().__init__()
        self.pure=pure
        if pure:self.private=False  # The source itself has no private fragment work.
        self.zero=zero; self.batches=[]; self.normal=[]; self.plan=None
        self.on_cold = self.on_batch = None

    def render(self,url):
        self.children[url]+=1
        body=(('fast-' if url==FAST else 'slow-')+str(self.children[url])).encode()
        ttl=0 if self.zero else 3 if url==FAST else 120
        return dict(url=url,occurrences=1,bodyBase64=base64.b64encode(body).decode(),
                    generation=hashlib.sha256(body).hexdigest(),freshRemaining=ttl,
                    validUntil=__import__('time').time_ns()//1000000000+ttl if ttl else 0,
                    headers=[name+': '+value for name,value in fields(ttl)])

    def __call__(self,path,headers):
        if 'ultracache_fragment_delivery=' in path:
            assert headers.get('X-UltraCache-Delivery-Phase')=='fragment-prepare',dict(headers)
            assert headers.get('Cookie') is None and headers.get('Authorization') is None
            query=parse_qs(urlsplit(path).query)
            assert headers.get('X-UltraCache-Delivery-Original-URL')==path
            assert headers.get('X-UltraCache-Delivery-Manifest')==query['ultracache_fragment_delivery'][0]
            expected=hashlib.sha256(('ultracache-fragment-delivery-subset-v1\n'+
                query['ultracache_fragment_delivery'][0]+'\n'+query['ultracache_fragment_subset'][0]).encode()).hexdigest()
            assert headers.get('X-UltraCache-Fragment-Delivery-Request-Digest')==expected
            indices=[int(value) for value in query['ultracache_fragment_subset'][0].split(',')]
            rows=[self.render(self.plan['fragments'][i]['url']) for i in indices]
            self.batches.append([row['url'] for row in rows])
            if self.on_batch:
                callback,self.on_batch=self.on_batch,None
                callback()
            result=dict(schemaVersion=2,requestId=headers['X-UltraCache-Delivery-Request'],originalUrl=path,
                        requestDigest=headers['X-UltraCache-Fragment-Delivery-Request-Digest'],
                        renderedFragments=[],failedFragments=[],publicFragmentsVersion=1,
                        renderedPublicFragments=rows,failedPublicFragments=[])
            return json.dumps(result),[('Content-Type','application/vnd.ultracache.fragment-delivery+json'),
                                      ('X-UltraCache-Fragment-Delivery-Version','1'),('Cache-Control','private, no-store')]
        if path in self.children:
            self.normal.append(path)
            row=self.render(path)
            return base64.b64decode(row['bodyBase64']),fields(row['freshRemaining'])
        # A real public purge can retain the current resolver tuple. Its next
        # request is a fresh parent-v1 capture, not another inline resolver.
        # Model that existing wire contract rather than requiring inline on
        # every legitimate source request.
        if (headers.get('X-UltraCache-Delivery-Public-Source-Role') == 'parent-v1' and
            not headers.get('X-UltraCache-Delivery-Inline-Selection-Version')):
            self.wire.append(dict(headers))
            raw,response=Application.__call__(self,path,headers)
            value=json.loads(raw);source=value['selectedPublic']
            source.pop('cookieUpdates');source.pop('renderedFragments')
            source.update(publicSource=dict(version=1,role='parent-v1'),resolvedPublic=projection())
            response=[(k,v) for k,v in response if k!='X-UltraCache-Delivery-Outcome']
            response += [('X-UltraCache-Delivery-Public-Source-Version','1'),
                         ('X-UltraCache-Delivery-Public-Source-Outcome','captured')]
            if self.on_cold:
                callback,self.on_cold=self.on_cold,None;callback()
            return json.dumps(value),response
        separate_guest = (headers.get('X-UltraCache-Delivery-Guest-Publication-Version') == '1' and
                          not headers.get('X-UltraCache-Delivery-Inline-Selection-Version'))
        render_headers=dict(headers)
        if separate_guest:
            # Reuse the mock's guest encoder; the observed request is still the
            # separate personal phase and never claims inline negotiation.
            render_headers['X-UltraCache-Delivery-Inline-Selection-Version']='1'
        raw,response=super().__call__(path,render_headers)
        self.wire[-1]=dict(headers)
        value=json.loads(raw);guest=value['inlineSelection']['guestComposition']
        if self.pure:
            # Explicit mock with no expanded private work. Existing wire fields,
            # including the canonical empty private closure, positively prove it.
            guest['resolvedOccurrences']=sum(row['occurrences'] for row in guest['publicIncludes'])
            guest['guestInputs']=dict(version=1,privateOccurrences=0,recipe=seal_recipe(dict(inputs=dict(cookieNames=[],cookiePrefixes=[],phpMaxInputVars=1000),fragments=[])))
        self.plan=dict(schemaVersion=2,scope='public',sourceUrl=path,
                       context=dict(policy=guest['wordpressPolicyDigest'],bucket='html',cookies='0'*64,locale='en_US',language='en'),
                       fragments=sorted(guest['publicIncludes'],key=lambda item:item['url']))
        rendered=[self.render(item['url']) for item in self.plan['fragments']]
        if headers.get('X-UltraCache-VCL-Fragment-Public-Seed-Version')=='1':
            guest['publicFragmentPlan']=dict(version=1,ticket=token(self.plan).decode())
            guest['renderedPublicFragments']=rendered
        if self.on_cold:
            callback,self.on_cold=self.on_cold,None
            callback()
        if separate_guest:
            value['guestComposition']=value.pop('inlineSelection')['guestComposition']
            response=[(k,v) for k,v in response if k not in ('X-UltraCache-Delivery-Inline-Selection-Version','Set-Cookie','Set-Cookie2')]
            response.append(('X-UltraCache-Delivery-Guest-Publication-Version','1'))
        return json.dumps(value),response

def large_application(padding=0,count=12,explicit_scope=False):
    urls=['/?ultracache_esi='+base64.urlsafe_b64encode(('public-'+str(i)+'x'*padding).encode()).decode().rstrip('=')+'.'+'a'*64+
          ('&esi_scope=public' if explicit_scope else '') for i in range(count)]
    class Larger(SeedApplication):
        def __init__(self):
            super().__init__();self.children.update({url:0 for url in urls})
        def __call__(self,path,headers):
            if path in self.children or 'ultracache_fragment_delivery=' in path: return super().__call__(path,headers)
            raw,response=super().__call__(path,headers)
            value=json.loads(raw);guest=value['inlineSelection']['guestComposition']
            body=('<html>'+''.join('<esi:include src="'+url.replace('&','&amp;')+'" />' for url in urls)+'</html>').encode()
            guest['publicParent'].update(bodyBase64=base64.b64encode(body).decode(),generation=hashlib.sha256(body).hexdigest())
            guest['resolvedOccurrences']=len(urls)+3
            guest['publicIncludes']=[dict(url=url,occurrences=1) for url in sorted(urls)]
            self.plan['fragments']=guest['publicIncludes']
            guest['publicFragmentPlan']=dict(version=1,ticket=token(self.plan).decode())
            guest['renderedPublicFragments']=[self.render(item['url']) for item in self.plan['fragments']]
            return json.dumps(value),response
    return Larger(),urls



@unittest.skipUnless(shutil.which('varnishd') and os.environ.get('SCP_TEST_COOKIE_MODULE'),
                     'An isolated matching native module is required; skip is not acceptance')
class PublicSeedRuntime(unittest.TestCase):
    def declare(self,get,compact=False,names='',caching=True):
        extra={
            'X-UltraCache-Public-Selection-Public-Source-Version':'1',
            'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1',
            'X-UltraCache-Public-Selection-Inline-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY,
            'X-UltraCache-Public-Selection-Guest-Public-ESI-Version':'1',
            'X-UltraCache-Public-Selection-Reuse-Version':'1',
            'X-UltraCache-Public-Selection-Reuse-Policy':'c'*64,
            'X-UltraCache-Fragment-Delivery-Version':'1',
            'X-UltraCache-Fragment-Delivery-Route':'/index.php',
            'X-UltraCache-Fragment-Caching-Enabled':'1' if caching else '0',
            'X-UltraCache-Fragment-Public-Seed-Version':'1'}
        if compact: extra['X-UltraCache-Public-Selection-Backend-Features-Version']='1'
        response=control(get,enabled=True,names=names,extra=extra)
        self.assertEqual(response[0],200,response)
        self.assertEqual(response[1].get('X-UltraCache-VCL-Fragment-Public-Seed-Version'),'1')
        return response[1]

    def response(self,get,path):
        try:
            response=get(path)
        except Exception:
            output=os.environ.get('OWNED_ASSESSMENT_OUTPUT')
            if output:
                Path(output,'public-seed-daemon.log').write_text((Path(get.instance).parent/'daemon.log').read_text())
                if hasattr(get,'adm'): Path(output,'public-seed-panic.log').write_text(get.adm('panic.show'))
                log=subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','request'],capture_output=True,text=True)
                Path(output,'public-seed-abort.log').write_text(log.stdout+log.stderr)
            raise
        if response[0]!=200 or path=='/seed-parent' or path.startswith('/seed-retention'):
            log=subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','request'],capture_output=True,text=True)
            if os.environ.get('OWNED_ASSESSMENT_OUTPUT'):
                Path(os.environ['OWNED_ASSESSMENT_OUTPUT'],'public-seed-'+path.strip('/').replace('/','-')+'.log').write_text(log.stdout+log.stderr)
        self.assertEqual(response[0],200,response)
        return response

    def test_cold_piggyback_then_hot_missing_subset_uses_ordinary_public_keys(self):
        app=SeedApplication()
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            first=self.response(get,'/seed-parent')
            self.assertEqual(first[2],'<html>[fast-1][slow-1]</html>',dict(calls=len(app.calls),batches=len(app.batches),normal=app.normal,features=[{k:v for k,v in h.items()if k in ('X-UltraCache-VCL-Fragment-Public-Seed-Version','X-UltraCache-Delivery-Inline-Selection-Version')}for h in app.wire]))
            self.assertEqual((len(app.calls),app.batches,app.normal),(1,[],[]))
            second=self.response(get,'/seed-parent')
            self.assertEqual((cache(second[1]),second[2],cookies(second[1])),('HIT',first[2],[]))
            self.assertEqual((len(app.calls),app.batches,app.normal),(1,[],[]))
            self.assertEqual(control(get,'exact-purge',path=FAST,scope=None)[0],200)
            third=self.response(get,'/seed-parent')
            self.assertEqual((cache(third[1]),third[2]),('HIT','<html>[fast-2][slow-1]</html>'))
            self.assertEqual((len(app.calls),app.batches,app.normal),(1,[[FAST]],[]))
            direct=self.response(get,FAST)
            self.assertEqual((cache(direct[1]),direct[2]),('HIT','fast-2'))
            self.assertEqual(app.normal,[])

    def test_ttl_zero_public_bytes_replay_only_for_the_current_parent(self):
        app=SeedApplication(zero=True)
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            first=self.response(get,'/seed-zero')
            self.assertEqual(first[2],'<html>[fast-1][slow-1]</html>')
            self.assertEqual((len(app.calls),app.normal),(1,[]))
            second=self.response(get,'/seed-zero')
            self.assertEqual(second[2],'<html>[fast-2][slow-2]</html>')
            self.assertEqual((len(app.calls),len(app.batches),app.normal),(1,1,[]))
            self.assertEqual(set(app.batches[0]),{FAST,SLOW})
            direct=self.response(get,FAST)
            self.assertNotEqual(cache(direct[1]),'HIT')
            self.assertEqual(direct[2],'fast-3')

    def ban_host(self,get):
        response=control(get,'host-ban',extra={'X-UltraCache-Object-Expression':
            'obj.http.X-Cache-Object-Host == "example.test" && obj.http.X-Cache-Object-URL ~ ".*"'})
        self.assertEqual(response[0],200,response)

    def test_fragment_cache_disabled_batches_current_rows_without_retaining_children(self):
        app=SeedApplication(zero=True,pure=True)
        with proxy('ultracache',app,management=True) as get:
            self.declare(get,caching=False)
            first=self.response(get,'/seed-retention-disabled')
            self.assertEqual(first[2],'<html>[fast-1][slow-1]</html>',dict(calls=len(app.calls),batches=len(app.batches),normal=app.normal,features=[{k:v for k,v in h.items()if k in ('X-UltraCache-VCL-Fragment-Public-Seed-Version','X-UltraCache-Delivery-Inline-Selection-Version')}for h in app.wire]))
            self.assertEqual((len(app.calls),app.batches,app.normal),(1,[],[]))
            second=self.response(get,'/seed-retention-disabled')
            self.assertEqual((cache(second[1]),second[2]),('HIT','<html>[fast-2][slow-2]</html>'))
            self.assertEqual((len(app.calls),len(app.batches),app.normal),(1,1,[]))
            self.assertEqual(set(app.batches[0]),{FAST,SLOW})
            third=self.response(get,'/seed-retention-disabled')
            self.assertEqual(third[2],'<html>[fast-3][slow-3]</html>')
            self.assertEqual((len(app.calls),len(app.batches),app.normal),(1,2,[]))
            direct=self.response(get,FAST)
            self.assertNotEqual(cache(direct[1]),'HIT')
            self.assertEqual(direct[2],'fast-4')

    def test_fragment_cache_disabled_does_not_retain_mixed_expanded_private_output(self):
        class Mixed(SeedApplication):
            def __init__(self):super().__init__(zero=True)
            def __call__(self,path,headers):
                if path not in self.children and 'ultracache_fragment_delivery=' not in path and not headers.get('X-UltraCache-Delivery-Phase'):
                    # The normal origin owner also has a complete current
                    # document when an old mixed object is retired on OFF.
                    self.calls.append((path,None,headers.get('Cookie')))
                    fast=self.render(FAST);slow=self.render(SLOW)
                    body='<html><b>private-nonce-'+str(len(self.calls))+'</b>['+base64.b64decode(fast['bodyBase64']).decode()+']['+base64.b64decode(slow['bodyBase64']).decode()+']</html>'
                    return body,[('Content-Type','text/html'),('Cache-Control','private, no-store')]
                raw,fields_out=super().__call__(path,headers)
                if path not in self.children and 'ultracache_fragment_delivery=' not in path:
                    value=json.loads(raw);guest=value['inlineSelection']['guestComposition']
                    body=base64.b64decode(guest['publicParent']['bodyBase64'])
                    body=body.replace(b'<html>',('<html><b>private-nonce-'+str(len(self.calls))+'</b>').encode())
                    guest['publicParent'].update(bodyBase64=base64.b64encode(body).decode(),generation=hashlib.sha256(body).hexdigest())
                    raw=json.dumps(value)
                return raw,fields_out
        app=Mixed()
        with proxy('ultracache',app,management=True) as get:
            self.declare(get,caching=True)
            first=self.response(get,'/seed-retention-mixed')
            self.assertEqual((first[0],first[2]),(200,'<html><b>private-nonce-1</b>[fast-1][slow-1]</html>'))
            self.declare(get,caching=False)
            second=self.response(get,'/seed-retention-mixed')
            self.assertEqual((second[0],second[2]),(200,'<html><b>private-nonce-2</b>[fast-2][slow-2]</html>'))
            self.assertNotEqual(cache(second[1]),'HIT')
            third=self.response(get,'/seed-retention-mixed')
            self.assertEqual((third[0],third[2]),(200,'<html><b>private-nonce-3</b>[fast-3][slow-3]</html>'))
            self.assertNotEqual(cache(third[1]),'HIT')
            self.assertEqual((len(app.calls),app.batches,app.normal),(3,[],[]))

    def test_storage_toggle_during_off_batch_rejects_the_old_request_rows(self):
        app=SeedApplication(zero=True,pure=True)
        with proxy('ultracache',app,management=True) as get:
            self.declare(get,caching=False)
            self.response(get,'/seed-retention-toggle')
            app.on_batch=lambda:self.declare(get,caching=True)
            result=self.response(get,'/seed-retention-toggle')
            self.assertEqual(result[2],'<html>[fast-3][slow-3]</html>')
            self.assertNotIn('fast-2',result[2]);self.assertNotIn('slow-2',result[2])
            self.assertEqual((len(app.calls),len(app.batches),app.normal),(2,1,[]))

    def test_post_commit_purge_completes_owned_rows_without_aborting_parent(self):
        self.post_commit_storage_retirement('purge')

    def test_post_commit_storage_toggle_completes_owned_rows_without_aborting_parent(self):
        self.post_commit_storage_retirement('toggle')

    def post_commit_storage_retirement(self,kind):
        class RetiredRows(SeedApplication):
            def __init__(self):
                super().__init__(zero=True,pure=True);self.decline_fast=False
            def __call__(self,path,headers):
                raw,fields_out=super().__call__(path,headers)
                if 'ultracache_fragment_delivery=' in path and self.decline_fast:
                    self.decline_fast=False;value=json.loads(raw)
                    value['renderedPublicFragments']=[row for row in value['renderedPublicFragments'] if row['url']!=FAST]
                    value['failedPublicFragments']=[dict(url=FAST,occurrences=1,status=409,code='state-conflict')]
                    raw=json.dumps(value)
                return raw,fields_out
        app=RetiredRows();retired=[]
        # Observe the actual selected child's synth boundary. The former origin
        # callback depended on retrying its already failed provider, which must
        # no longer happen. The barrier changes no product owner or grant; the
        # main test actor still performs the real authenticated native control.
        with socket.socket() as barrier:
            barrier.bind(('127.0.0.1',0));barrier.listen(1)
            address='127.0.0.1:'+str(barrier.getsockname()[1])
            def observation(source):
                self.assertEqual(source.count('import std;'),1)
                source=source.replace('import std;','import std;\nimport vtc;')
                needle='sub vcl_synth {'
                self.assertEqual(source.count(needle),4)
                hook=('\n    if (req.esi_level > 0 && req.url == '+json.dumps(FAST)+
                      ' && req_top.http.X-Owned-Post-Commit == "1") {\n'
                      '        vtc.barrier_sync('+json.dumps(address)+',0s);\n    }\n')
                return source.replace(needle,needle+hook,1)
            with proxy('ultracache',app,management=True,transform=observation) as get:
                self.post_commit_storage_retirement_at_gate(kind,app,retired,get,barrier)

    def post_commit_storage_retirement_at_gate(self,kind,app,retired,get,barrier):
        self.declare(get,caching=False)
        path='/seed-retention-post-commit-'+kind
        first=self.response(get,path)
        self.assertEqual((first[0],first[2]),(200,'<html>[fast-1][slow-1]</html>'))
        def retire():
            if kind=='purge':self.ban_host(get)
            else:self.declare(get,caching=True)
            retired.append(kind)
        app.decline_fast=True
        with ThreadPoolExecutor(max_workers=1) as owner:
            request=owner.submit(get,path,extra={'X-Owned-Post-Commit':'1'})
            connection=None
            try:
                while not request.done():
                    if select.select([barrier],[],[],.01)[0]:
                        connection,peer=barrier.accept();self.assertEqual(peer[0],'127.0.0.1');break
                if connection is None:
                    request.result();self.fail('Actual child did not reach the post-commit barrier')
                retire()
            finally:
                if connection is not None:connection.close() # vtc barrier releases only on actual EOF.
            result=request.result()
        # The exact failed row stays failed. The successful sibling was
        # already selected by this TOP before the actual storage change.
        component=('<span role=alert data-ultracache-fragment-http-error=409 '
                   'data-ultracache-fragment-error-code=state-conflict>'
                   'Page component unavailable (HTTP 409).</span>')
        self.assertEqual((result[0],result[2]),(200,'<html>['+component+'][slow-2]</html>'))
        self.assertEqual(retired,[kind]);self.assertEqual(app.normal,[])
        following=self.response(get,path)
        self.assertEqual((following[0],following[2]),(200,'<html>[fast-3][slow-3]</html>'))
        self.assertEqual(app.children,{FAST:3,SLOW:3})
        self.assertEqual(len(app.calls),2 if kind=='purge' else 1)
        output=os.environ.get('OWNED_ASSESSMENT_OUTPUT')
        if output:
            Path(output,'post-commit-'+kind+'.private.json').write_text(json.dumps(dict(
                cold=dict(status=first[0],body=first[2]),selectedParent=dict(status=result[0],body=result[2]),
                nextParent=dict(status=following[0],body=following[2]),retirement=retired,
                sourceCalls=len(app.calls),batches=len(app.batches),ordinaryChildren=app.normal),indent=2))

    def test_negotiated_bit19_keeps_cold_and_hot_batch_under_existing_header_budget(self):
        from test_backend_mutation_header_budget import FEATURE_HEADERS
        from test_backend_header_budget import BROWSER
        app=SeedApplication();wire=[]
        def compact_origin(path,headers):
            raw=dict(headers);wire.append(raw)
            if 'X-UltraCache-Backend-Features' in raw:
                bits=int(raw['X-UltraCache-Backend-Features'].split('.')[1],16)
                self.assertEqual(bits>>20,0)
                self.assertTrue(bits&(1<<19))
                self.assertNotIn('X-UltraCache-VCL-Fragment-Public-Seed-Version',raw)
                expanded=dict(raw)
                for index,name in enumerate((*FEATURE_HEADERS,'X-UltraCache-VCL-Guest-Public-ESI-Version',
                                              'X-UltraCache-VCL-Fragment-Public-Seed-Version')):
                    if bits&(1<<index):expanded[name]='1'
                return app(path,expanded)
            return app(path,headers)
        with proxy('ultracache',compact_origin,daemon_parameters=('http_max_hdr=64','workspace_backend=96k')) as get:
            self.declare(get,compact=True)
            first=get('/seed-budget',extra=BROWSER)
            self.assertEqual((first[0],first[2]),(200,'<html>[fast-1][slow-1]</html>'))
            self.assertEqual(control(get,'exact-purge',path=FAST,scope=None)[0],200)
            second=get('/seed-budget',extra=BROWSER)
            self.assertEqual((second[0],second[2]),(200,'<html>[fast-2][slow-1]</html>'))
            actual=[h for h in wire if 'X-UltraCache-Backend-Features' in h]
            self.assertEqual(len(actual),2)
            self.assertTrue(all(len(h)<64 for h in actual))

    def test_purge_during_cold_render_reenters_current_original_route_without_stale_publish(self):
        app=SeedApplication()
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            app.on_cold=lambda:self.ban_host(get)
            result=get('/seed-cold-race')
            if result[0] != 200:
                trace=subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','raw',
                    '-i','VCL_Error,VCL_Log,FetchError,Error,ReqURL,BereqURL'],capture_output=True,text=True)
                self.fail(str(dict(response=result,requests=[{k:h.get(k) for k in ('X-UltraCache-Delivery-Phase','X-UltraCache-Delivery-Public-Source-Role','X-UltraCache-Delivery-Inline-Selection-Version')} for h in app.wire]))+trace.stdout+trace.stderr)
            self.assertEqual(result[2],'<html>[fast-2][slow-2]</html>')
            self.assertEqual((len(app.calls),app.normal),(3,[]))
            self.assertEqual([h.get('X-UltraCache-Delivery-Public-Source-Role') for h in app.wire],
                             ['resolver-v1','parent-v1',None])
            self.assertEqual([h.get('X-UltraCache-Delivery-Inline-Selection-Version') for h in app.wire],
                             ['1',None,None])
            following=self.response(get,'/seed-cold-race')
            self.assertEqual((following[2],len(app.calls)),(result[2],3))

    def test_real_native_purge_fences_an_application_raw_fallback_before_serial_esi(self):
        self.purged_application_fallback('raw')

    def test_real_native_purge_retires_a_private_document_before_current_selection(self):
        self.purged_application_fallback('private')

    def purged_application_fallback(self,mode):
        app=SeedApplication();first=[True]
        def origin(path,headers):
            body,response=app(path,headers)
            if first[0] and headers.get('X-UltraCache-Delivery-Phase')=='public-select':
                first[0]=False
                # The actual PHP producer can lose its source claim during
                # purge and legitimately return ordinary HTML, not a seed row.
                value=json.loads(body)
                if mode == 'private':
                    value['inlineSelection']=dict(privateDocument=dict(status=200,contentType='text/html',
                        bodyBase64=base64.b64encode(b'<p>retired private document</p>').decode()))
                    return json.dumps(value),response
                raw=base64.b64decode(value['inlineSelection']['guestComposition']['publicParent']['bodyBase64'])
                return raw,[('Content-Type','text/html'),('Cache-Control','private, no-store'),
                            ('Surrogate-Control','ESI/1.0'),('X-UltraCache-ESI-Shared-Parent','1')]
            return body,response
        with proxy('ultracache',origin,management=True) as get:
            self.declare(get)
            app.on_cold=lambda:self.ban_host(get)
            result=self.response(get,'/seed-raw-purge-race')
            self.assertEqual(result[2],'<html>[fast-2][slow-2]</html>')
            self.assertEqual((len(app.calls),app.normal),(2,[]))
            following=self.response(get,'/seed-raw-purge-race')
            self.assertEqual((following[2],cache(following[1]),len(app.calls)),(result[2],'HIT',2))

    def test_purge_during_hot_batch_retires_bytes_and_preserves_current_parent_delivery(self):
        app=SeedApplication()
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            self.response(get,'/seed-hot-race')
            self.assertEqual(control(get,'exact-purge',path=FAST,scope=None)[0],200)
            app.on_batch=lambda:self.ban_host(get)
            result=self.response(get,'/seed-hot-race')
            self.assertEqual(result[2],'<html>[fast-3][slow-2]</html>')
            self.assertEqual((len(app.calls),app.normal,len(app.batches)),(2,[],1))
            following=self.response(get,'/seed-hot-race')
            self.assertEqual((following[2],len(app.calls)),(result[2],2))

    def test_private_tag_bookkeeping_preserves_public_fills_and_private_cas(self):
        from test_reuse_authority import NativeReuseAuthority
        authority=NativeReuseAuthority()
        app=SeedApplication();writes=[]
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            def private_write():
                # Model unrelated private-provider bookkeeping during both
                # cold rendering and a hot public subset callback. These are
                # real native controls, never a public purge or a mock fence.
                old=authority.ready(get)
                transaction=authority.begin(get,old,'synthetic-private-write-'+str(len(writes)))
                retry=authority.begin(get,transaction,'synthetic-private-write-'+str(len(writes)))
                self.assertEqual(retry['remainingMutations'],1)
                self.assertEqual(authority.publish(get,retry,status=409)['reason'],'mutation-active')
                done=authority.commit(get,transaction)
                self.assertNotEqual(done['revision'],old['revision'])
                self.assertEqual(authority.publish(get,old,status=409)['reason'],'revision-changed')
                authority.call(get,'private-mutation-ack',done,extra={
                    'X-UltraCache-Private-Transaction':done['transaction'],
                    'X-UltraCache-Private-Lease':done['lease']})
                published=authority.publish(get,authority.observe(get),'e'*64)
                changed=authority.publish(get,published,'f'*64)
                self.assertNotEqual(changed['revision'],published['revision'])
                authority.call(get,'private-tag-retire',changed)
                recreated=authority.observe(get)
                self.assertEqual(recreated['state'],'unbound')
                self.assertNotEqual(recreated['revision'],changed['revision'])
                writes.append(True)
            app.on_cold=private_write
            first=self.response(get,'/seed-private-bookkeeping')
            self.assertEqual(first[2],'<html>[fast-1][slow-1]</html>')
            self.assertEqual((len(app.calls),app.normal,len(writes)),(1,[],1))
            self.assertEqual(control(get,'exact-purge',path=FAST,scope=None)[0],200)
            app.on_batch=private_write
            second=self.response(get,'/seed-private-bookkeeping')
            self.assertEqual((cache(second[1]),second[2]),('HIT','<html>[fast-2][slow-1]</html>'))
            self.assertEqual((len(app.calls),app.batches,app.normal,len(writes)),(1,[[FAST]],[],2))
            following=self.response(get,'/seed-private-bookkeeping')
            self.assertEqual((cache(following[1]),following[2]),('HIT',second[2]))
            self.assertEqual(len(app.batches),1)
            # An outstanding private writer also remains a private fence,
            # without changing public admission or committed public HITs.
            current=authority.ready(get)
            transaction=authority.begin(get,current,'synthetic-public-seed-active')
            result=self.response(get,'/seed-active-writer')
            self.assertEqual(result[2],second[2],'Existing fresh public objects keep their ordinary keys')
            self.assertEqual((len(app.calls),app.normal),(2,[]))
            self.assertEqual(authority.publish(get,transaction,status=409)['reason'],'mutation-active')
            done=authority.commit(get,transaction)
            self.assertEqual(authority.publish(get,current,status=409)['reason'],'revision-changed')
            authority.call(get,'private-mutation-ack',done,extra={
                'X-UltraCache-Private-Transaction':done['transaction'],
                'X-UltraCache-Private-Lease':done['lease']})
            following=self.response(get,'/seed-active-writer')
            self.assertEqual((cache(following[1]),following[2]),('HIT',result[2]))
            self.assertEqual((len(app.calls),app.normal),(2,[]))

    def test_second_real_purge_is_an_explicit_finite_conflict_without_stale_success(self):
        app=SeedApplication()
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            def again():
                self.ban_host(get)
                app.on_cold=again
            app.on_cold=again
            result=get('/seed-repeat-race')
            self.assertEqual(result[0],409,result)
            self.assertIn('Public fragment state conflict',result[2])
            self.assertEqual((len(app.calls),app.normal),(2,[]))

    def test_paired_manual_warm_settles_receipt_then_guest_batches_missing_public_children(self):
        from test_paired_warm import PairedProducer, PairedWarm
        from test_projected_variant_lookup import NAMES
        from test_guest_warm_projection import proof, DELIVERY
        seed=SeedApplication()
        class WarmApplication(PairedProducer):
            def __call__(self,path,headers):
                if path in seed.children or 'ultracache_fragment_delivery=' in path:
                    return seed(path,headers)
                raw,response=super().__call__(path,headers)
                value=json.loads(raw)
                if 'guestPublic' not in value: return raw,response
                guest=value.pop('guestPublic')
                body=('<html>[<esi:include src="'+FAST+'" />][<esi:include src="'+SLOW+'" />]</html>').encode()
                guest['publicParent'].update(bodyBase64=base64.b64encode(body).decode(),generation=hashlib.sha256(body).hexdigest())
                guest['publicIncludes']=[dict(url=url,occurrences=1) for url in sorted(seed.children)]
                guest['resolvedOccurrences']+=2
                resolved=guest['resolvedPublic']
                seed.plan=dict(schemaVersion=2,scope='public',sourceUrl=path,
                               context=dict(policy=guest['wordpressPolicyDigest'],bucket=resolved['bucket'],cookies='0'*64,
                                            locale=resolved['locale'],language=resolved['language']),fragments=guest['publicIncludes'])
                guest['publicFragmentPlan']=dict(version=1,ticket=token(seed.plan).decode())
                guest['renderedPublicFragments']=[seed.render(item['url']) for item in seed.plan['fragments']]
                value['guestComposition']=guest
                return json.dumps(value),response
        app=WarmApplication()
        with proxy('ultracache',app,management=True,policies=PairedWarm().policy()) as get:
            caps=self.declare(get,names=','.join(NAMES))
            result=get('/seed-warm',extra=proof('/seed-warm',caps))
            self.assertEqual(result[0],200,result)
            self.assertEqual(dict(result[1]).get(DELIVERY),'public-parent-only')
            before=len(app.calls)
            guest=self.response(get,'/seed-warm')
            self.assertEqual(guest[2],'<html>[fast-2][slow-2]</html>')
            self.assertEqual((len(app.calls),len(seed.batches),seed.normal),(before,1,[]))
            following=self.response(get,'/seed-warm')
            self.assertEqual((following[2],len(seed.batches)),(guest[2],1))

    def test_late_expanded_request_rollback_then_same_http1_session_remains_usable(self):
        import http.client
        app,urls=large_application()
        def rollback(source):
            source=source.replace('  call scp_init;','''  call scp_init;
  if (req.http.host == "other.test" && req.url == "/storage-budget") {
    if (req.restarts < 5) { return (restart); }
    return (synth(299,"Unexpected retained allowance"));
  }
''',1)
            return source.replace('sub vcl_deliver {','''sub vcl_deliver {
  if (req.esi_level == 0 && req.restarts == 10 && req.http.X-Test-Rollback == "1") {
    std.rollback(); return (synth(598,"Owned rollback fixture"));
  }
''',1)
        def application(path,headers):
            if path == '/storage-basic':return 'Basic works',[('Cache-Control','public, max-age=120')]
            return app(path,headers)
        with proxy('ultracache',application,transform=rollback,management=True,other_profile='basic') as get:
            self.declare(get)
            client=http.client.HTTPConnection(*get.endpoint,timeout=15)
            try:
                client.request('GET','/seed-rollback',headers=dict(get.request_headers,**{'X-Test-Rollback':'1'}))
                response=client.getresponse();response.read()
                self.assertEqual(response.status,598)
                self.assertIsNotNone(client.sock)
                session=client.sock.getsockname()
                client.request('GET','/storage-basic',headers=dict(get.request_headers,Host='other.test'))
                basic=client.getresponse();basic_body=basic.read().decode()
                self.assertEqual((basic.status,basic_body),(200,'Basic works'))
                self.assertEqual(client.sock.getsockname(),session)
                client.request('GET','/seed-rollback',headers=get.request_headers)
                response=client.getresponse();body=response.read().decode()
                self.assertEqual(response.status,200,body)
                self.assertNotIn('<esi:',body)
                self.assertIsNotNone(client.sock)
                self.assertEqual(client.sock.getsockname(),session)
                following=self.response(get,'/seed-rollback')
                self.assertEqual(following[2],body)
                client.request('GET','/storage-budget',headers=dict(get.request_headers,Host='other.test'))
                budget=client.getresponse();budget.read()
                self.assertEqual(budget.status,503,'Next Basic request must have its embedded allowance, not the raised continuation allowance')
            finally:client.close()

    def test_expanded_vcl_failure_rolls_back_then_next_connection_is_healthy(self):
        app,urls=large_application()
        def failure(source):
            return source.replace('sub vcl_deliver {','''sub vcl_deliver {
  if (req.esi_level == 0 && req.restarts == 10 && req.http.X-Test-Failure == "1") {
    return (fail);
  }
''',1)
        with proxy('ultracache',app,transform=failure,management=True) as get:
            self.declare(get)
            failed=get('/seed-vclfail',extra={'X-Test-Failure':'1'})
            self.assertEqual(failed[0],503,failed)
            recovered=self.response(get,'/seed-vclfail')
            self.assertNotIn('<esi:',recovered[2])
            following=self.response(get,'/seed-vclfail')
            self.assertEqual(following[2],recovered[2])

    def test_client_abort_during_expanded_hot_batch_keeps_next_delivery_valid(self):
        import socket,threading
        app,urls=large_application()
        entered,released,finished=threading.Event(),threading.Event(),threading.Event()
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            self.response(get,'/seed-abort')
            for url in urls:self.assertEqual(control(get,'exact-purge',path=url,scope=None)[0],200)
            def blocked():
                entered.set()
                try:self.assertTrue(released.wait(10),'Owned abort barrier was not released')
                finally:finished.set()
            app.on_batch=blocked
            client=socket.create_connection(get.endpoint,timeout=15)
            try:
                request='GET /seed-abort HTTP/1.1\r\n'+''.join(name+': '+value+'\r\n' for name,value in get.request_headers.items())+'\r\n'
                client.sendall(request.encode())
                self.assertTrue(entered.wait(10),'Must abort after the native probe sequence, not before request dispatch')
                client.shutdown(socket.SHUT_RDWR);client.close();released.set()
                self.assertTrue(finished.wait(10))
                following=self.response(get,'/seed-abort')
                self.assertNotIn('<esi:',following[2])
                repeated=self.response(get,'/seed-abort')
                self.assertEqual(repeated[2],following[2])
            finally:released.set();client.close()

    def test_larger_finite_public_plan_has_no_default_restart_count_cliff(self):
        self.large_public_delivery()

    def test_thirty_two_public_fragments_and_browser_negotiation_fit_request_workspace(self):
        self.large_public_delivery(count=32,padding=100,explicit_scope=True)

    def test_sixty_four_public_fragments_and_browser_negotiation_fit_request_workspace(self):
        self.large_public_delivery(count=64,padding=100,explicit_scope=True)

    def test_request_metadata_reuse_requires_exact_negotiation_and_query_inputs(self):
        checks=r'''
  if (req.url == "/metadata-proof") {
    set req.http.Accept = "TEXT/HTML;q=1.0";
    set req.http.Accept-Language = "EN-us;q=1.0,en;q=0.50";
    call scp_representation_recv;
    if (req.http.X-SCP-Vary-Accept != "text/html" || req.http.X-SCP-Vary-Accept-Language != "en-us,en;q=0.5" ||
        !cookie_handoff.request_representations_restore()) { return (synth(590)); }
    set req.http.Accept = "application/json";
    unset req.http.Accept-Language;
    if (cookie_handoff.request_representations_restore()) { return (synth(591)); }
    unset req.http.X-SCP-Vary-Accept;
    unset req.http.X-SCP-Vary-Accept-Language;
    call scp_representation_recv;
    if (req.http.X-SCP-Vary-Accept != "application/json" || req.http.X-SCP-Vary-Accept-Language ||
        !cookie_handoff.request_representations_restore()) { return (synth(592)); }
    unset req.http.Accept;
    if (cookie_handoff.request_representations_restore()) { return (synth(593)); }
    unset req.http.X-SCP-Vary-Accept;
    call scp_representation_recv;
    if (req.http.X-SCP-Vary-Accept || !cookie_handoff.request_representations_restore()) { return (synth(594)); }
    set req.http.Accept = "";
    if (cookie_handoff.request_representations_restore()) { return (synth(584)); }
    call scp_representation_recv;
    if (!cookie_handoff.request_representations_restore()) { return (synth(583)); }
    set req.http.X-SCP-Query = "value=%2f";
    call scp_cms_normalize;
    if (req.http.X-SCP-CMS-Query != "value=/" || !cookie_handoff.request_cms_restore()) { return (synth(595)); }
    set req.http.X-SCP-Query = "value=%41";
    if (cookie_handoff.request_cms_restore()) { return (synth(596)); }
    call scp_cms_normalize;
    if (req.http.X-SCP-CMS-Query != "value=A" || !cookie_handoff.request_cms_restore()) { return (synth(597)); }
    unset req.http.X-SCP-Query;
    if (cookie_handoff.request_cms_restore()) { return (synth(598)); }
    call scp_cms_normalize;
    if (req.http.X-SCP-CMS-Query || !cookie_handoff.request_cms_restore()) { return (synth(599)); }
    set req.http.X-SCP-Query = "";
    if (cookie_handoff.request_cms_restore()) { return (synth(582)); }
    call scp_cms_normalize;
    if (!cookie_handoff.request_cms_restore()) { return (synth(581)); }
    if (!cookie_handoff.request_header("X-Test-Stable","one") || req.http.X-Test-Stable != "one" ||
        !cookie_handoff.request_header("X-Test-Stable","two") || req.http.X-Test-Stable != "two" ||
        !cookie_handoff.request_header("X-Test-Stable","one") || req.http.X-Test-Stable != "one") { return (synth(589)); }
    return (synth(200,"Metadata checked"));
  }
'''
        def transformed(source):
            start=source.index('sub vcl_recv {')
            return source[:start]+source[start:].replace('call scp_selection_context;',checks+'\n  call scp_selection_context;',1)
        with proxy('ultracache',lambda p,h:('ordinary',fields(0)),transform=transformed) as get:
            self.assertEqual(get('/metadata-proof')[0],200)

    def large_public_delivery(self,count=12,padding=600,explicit_scope=False):
        import http.client
        app,urls=large_application(padding,count,explicit_scope)
        with proxy('ultracache',app,management=True) as get:
            self.declare(get)
            connection=http.client.HTTPConnection(*get.endpoint,timeout=15)
            def same_connection():
                connection.request('GET','/seed-many',headers=dict(get.request_headers,**{
                    'Accept':'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                    'Accept-Language':'en-US,en;q=0.9'}))
                response=connection.getresponse();body=response.read().decode()
                if response.status!=200 and os.environ.get('OWNED_ASSESSMENT_OUTPUT'):
                    log=subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','request'],capture_output=True,text=True)
                    Path(os.environ['OWNED_ASSESSMENT_OUTPUT'],'public-many-'+str(count)+'.log').write_text(log.stdout+log.stderr)
                self.assertEqual(response.status,200,body)
                self.assertIsNotNone(connection.sock,'Must reuse HTTP/1 session, not reconnect')
                return body,connection.sock.getsockname()
            try:
                first,session=same_connection()
                self.assertNotIn('<esi:',first);self.assertEqual(app.normal,[])
                for url in urls:self.assertEqual(app.children[url],1)
                for url in urls:self.assertEqual(control(get,'exact-purge',path=url,scope=None)[0],200)
                second,next_session=same_connection()
                self.assertEqual(next_session,session)
                self.assertNotIn('<esi:',second);self.assertEqual(app.normal,[])
                self.assertEqual(len(app.batches),1)
                self.assertEqual(set(app.batches[0]),set(urls))
                for url in urls:self.assertEqual(app.children[url],2)
                third,third_session=same_connection()
                self.assertEqual((third,third_session),(second,session))
                self.assertEqual(len(app.batches),1)
            finally:connection.close()


if __name__=='__main__':
    unittest.main()
