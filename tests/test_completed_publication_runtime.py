"""Real native HTTP/storage fixture; a missing Varnish is explicitly unqualified."""
import base64
import concurrent.futures
import contextlib
import gzip
import hashlib
import http.client
import json
import shutil
import socket
import time
import unittest
from urllib.parse import quote

from test_cookie_delivery import proxy
from test_public_selection_runtime import control
from test_public_source import source_sample

PREFIX='X-UltraCache-Completed-Publication-'


@unittest.skipUnless(shutil.which('varnishd'), 'Native Varnish required; skipped is not qualification')
class CompletedPublicationRuntime(unittest.TestCase):
    def declare(self,get,*,names='',scope='/',wordpress_policy='b'*64):
        status,headers,_=control(get,enabled=True,names=names,scope=scope,wordpress_policy=wordpress_policy,extra={
            'X-UltraCache-Public-Selection-Public-Source-Version':'1',
            'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Policy':'c'*64,
            'X-UltraCache-Public-Selection-Inline-Version':'1',
            'X-UltraCache-Public-Selection-Source-Retention-Version':'1'})
        self.assertEqual(status,200)
        lower={k.lower():v for k,v in headers.items()}
        self.assertEqual(lower['x-ultracache-vcl-completed-publication-version'],'1')
        return lower

    def request(self,get,operation,headers,body=None):
        actual=dict(get.request_headers)
        actual.update({'Accept':'text/html','X-Forwarded-Proto':'https',
            'X-UltraCache-Contract':'2','X-UltraCache-Token':'b'*64,
            'X-UltraCache-Public-Selection-Scope':'/',
            'X-UltraCache-Operation':'completed-publication-'+operation})
        actual.update(headers)
        if body is not None: actual['Content-Type']='application/json'
        client=http.client.HTTPConnection(*get.endpoint,timeout=15)
        try:
            client.request('PURGE','/__ultracache-vcl-contract-v2',body=body,headers=actual)
            response=client.getresponse(); content=response.read()
            self.assertIn('no-store',response.getheader('Cache-Control',''))
            self.assertEqual(response.getheader('X-UltraCache-VCL-Auth'),'token')
            self.assertEqual(response.getheader('X-UltraCache-VCL-Operation'),'completed-publication-'+operation)
            self.assertEqual(response.getheader('X-UltraCache-VCL-Adapter'),'ultracache-webuzo-v2')
            return response.status,json.loads(content)
        finally:client.close()

    def reserve(self,get,identifier='1'*64,extra=None,projection=None):
        projection=projection or dict(version=1,bucket='html',locale='en_US',language='',cookieValues=[])
        headers={PREFIX+'Version':'1',PREFIX+'Id':identifier,PREFIX+'URL':'/',
            PREFIX+'Deadline':str(time.time()+60),
            PREFIX+'Projection':base64.b64encode(json.dumps(projection).encode()).decode()}
        headers.update(extra or {})
        status,result=self.request(get,'reserve',headers)
        self.assertEqual(status,200,result); self.assertEqual(result['status'],'reserved')
        headers[PREFIX+'Reservation']=result['reservation']
        return headers,result,projection

    def payload(self,reservation,projection,body=b'<html>completed public source</html>',url='/'):
        value=source_sample(); selected=value['selectedPublic']
        value.update(requestId=reservation['requestId'],originalUrl=url)
        selected.update(policyDigest=reservation['nativePolicy'],wordpressPolicyDigest=reservation['wordpressPolicy'],
            resolvedPublic=projection,headers=['Content-Type: text/html; charset=UTF-8',
                'X-UltraCache-Delivery-Prepare: /index.php?ultracache_delivery='+quote(selected['manifest'],safe=''),
                'X-UltraCache-ESI-Private-Count: 0',
                'X-UltraCache-Cookie-Settings: '+reservation['wordpressPolicy'],
                'Vary: Cookie, X-Forwarded-Proto, Accept-Language'])
        selected['publicParent']=dict(generation=hashlib.sha256(body).hexdigest(),
            bodyBase64=base64.b64encode(body).decode(),freshRemaining=60)
        return value

    def fixture(self):
        calls=[]
        def origin(path,headers):
            calls.append((path,dict(headers)))
            return 'ordinary provider response',[('Cache-Control','private, no-store')]
        return proxy('ultracache',origin),calls

    def test_completed_source_is_actually_stored_and_next_plain_get_needs_no_origin(self):
        fixture,calls=self.fixture()
        with fixture as get:
            self.declare(get); headers,reservation,projection=self.reserve(get)
            value=self.payload(reservation,projection)
            status,reply=self.request(get,'commit',headers,json.dumps(value))
            self.assertEqual((status,reply['status']),(200,'stored'))
            self.assertIs(reply['storedNow'],True)
            self.assertEqual(reply['generation'],value['selectedPublic']['publicParent']['generation'])
            self.assertLessEqual(reply['deadline'],float(headers[PREFIX+'Deadline']))
            self.assertEqual(calls,[])
            status,fields,body=get('/',extra={'Accept':'text/html','X-Forwarded-Proto':'https'})
            self.assertEqual(status,200); self.assertEqual(body,'<html>completed public source</html>')
            self.assertEqual(dict(fields).get('X-Webuzo-Varnish'),'HIT')
            self.assertEqual(calls,[])
            duplicate_status,duplicate=self.request(get,'commit',headers,json.dumps(value))
            self.assertEqual(duplicate_status,200)
            self.assertIs(duplicate['storedNow'],False)
            repeated_headers=dict(headers);del repeated_headers[PREFIX+'Reservation']
            repeated_status,repeated=self.request(get,'reserve',repeated_headers)
            self.assertEqual((repeated_status,repeated['status']),(200,'stored'))
            self.assertIs(repeated['storedNow'],False)
            changed=dict(headers); changed['Accept-Language']='fr'
            self.assertEqual(self.request(get,'commit',changed,json.dumps(value))[0],409)
            self.assertEqual(calls,[])

    def test_only_one_concurrent_commit_acknowledges_new_storage(self):
        fixture,calls=self.fixture()
        with fixture as get:
            self.declare(get); headers,reservation,projection=self.reserve(get)
            body=json.dumps(self.payload(reservation,projection))
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
                replies=list(workers.map(lambda _:self.request(get,'commit',headers,body),range(2)))
            self.assertEqual(sum(status==200 and reply.get('storedNow') is True for status,reply in replies),1)
            for status,reply in replies:
                self.assertIn(status,(200,409))
                if status==200:self.assertIsInstance(reply['storedNow'],bool)
                else:self.assertEqual(reply['status'],'rejected')
            self.assertEqual(calls,[])

    def test_purge_supersession_cancel_and_real_vary_change_refuse_without_origin(self):
        fixture,calls=self.fixture()
        with fixture as get:
            self.declare(get); a,ra,pa=self.reserve(get)
            b,rb,pb=self.reserve(get,'2'*64)
            self.assertEqual(self.request(get,'commit',a,json.dumps(self.payload(ra,pa)))[0],409)
            self.assertEqual(self.request(get,'cancel',b)[0],200)
            self.assertEqual(self.request(get,'commit',b,json.dumps(self.payload(rb,pb)))[0],409)
            c,rc,pc=self.reserve(get,'3'*64)
            self.assertEqual(control(get,'exact-purge',path='/')[0],200)
            self.assertEqual(self.request(get,'commit',c,json.dumps(self.payload(rc,pc)))[0],409)
            d,rd,pd=self.reserve(get,'4'*64)
            changed=dict(d); changed['Accept-Language']='fr'
            self.assertEqual(self.request(get,'commit',changed,json.dumps(self.payload(rd,pd)))[0],409)
            self.assertEqual(calls,[])

    def test_private_fields_and_corrupt_body_never_receive_storage_ack(self):
        fixture,calls=self.fixture()
        with fixture as get:
            self.declare(get)
            for number,field in enumerate(['privateDocument','renderedFragments','cookieUpdates']):
                headers,reservation,projection=self.reserve(get,hashlib.sha256(str(number).encode()).hexdigest())
                value=self.payload(reservation,projection); value['selectedPublic'][field]={}
                self.assertEqual(self.request(get,'commit',headers,json.dumps(value))[0],400)
            headers,reservation,projection=self.reserve(get,'9'*64)
            value=self.payload(reservation,projection)
            value['selectedPublic']['publicParent']['generation']='0'*64
            self.assertEqual(self.request(get,'commit',headers,json.dumps(value))[0],400)
            self.assertEqual(calls,[])

    def test_expired_source_and_exhausted_native_restart_budget_never_execute_origin(self):
        calls=[]
        def origin(path,headers):
            calls.append(path)
            return 'provider response',[('Cache-Control','private, no-store')]
        with proxy('ultracache',origin,daemon_parameters=('max_restarts=0',)) as get:
            self.declare(get); headers,reservation,projection=self.reserve(get)
            expired=dict(headers); expired[PREFIX+'Deadline']=str(time.time()-1)
            self.assertEqual(self.request(get,'commit',expired,json.dumps(self.payload(reservation,projection)))[0],409)
            self.assertEqual(self.request(get,'commit',headers,json.dumps(self.payload(reservation,projection)))[0],503)
            self.assertEqual(calls,[])

    def test_upload_encoding_survives_native_restart_without_ignoring_vary(self):
        fixture,calls=self.fixture()
        with fixture as get:
            self.declare(get)
            headers,reservation,projection=self.reserve(get,extra={'Accept-Encoding':'gzip, deflate'})
            value=self.payload(reservation,projection)
            value['selectedPublic']['headers'].append('Vary: Accept-Encoding')
            status,reply=self.request(get,'commit',headers,json.dumps(value))
            self.assertEqual((status,reply['status']),(200,'stored'),reply)
            client=http.client.HTTPConnection(*get.endpoint,timeout=15)
            try:
                client.request('GET','/',headers=dict(get.request_headers,Accept='text/html',
                    **{'Accept-Encoding':'gzip','X-Forwarded-Proto':'https'}))
                response=client.getresponse(); body=response.read()
                if response.getheader('Content-Encoding')=='gzip':body=gzip.decompress(body)
                self.assertEqual(response.status,200)
                self.assertEqual(response.getheader('X-Webuzo-Varnish'),'HIT')
                self.assertEqual(body,b'<html>completed public source</html>')
            finally:client.close()
            self.assertEqual(calls,[])
            self.assertEqual(self.request(get,'commit',headers,json.dumps(value))[0],200)
            changed=dict(headers); changed['Accept-Encoding']='identity'
            self.assertEqual(self.request(get,'commit',changed,json.dumps(value))[0],409)
            self.assertEqual(calls,[])
            # A changed varied input is also refused before the first store.
            headers,reservation,projection=self.reserve(get,'2'*64,{'Accept-Encoding':'gzip, deflate'})
            value=self.payload(reservation,projection)
            value['selectedPublic']['headers'].append('Vary: Accept-Encoding')
            headers['Accept-Encoding']='identity'
            self.assertEqual(self.request(get,'commit',headers,json.dumps(value))[0],409)
            self.assertEqual(calls,[])
            headers,reservation,projection=self.reserve(get,'3'*64,{'Accept-Encoding':'gzip, deflate'})
            html=('<html>'+''.join('<esi:include src="/private-part?slot=%d"/>'%i for i in range(4))+'</html>').encode()
            value=self.payload(reservation,projection,html); selected=value['selectedPublic']; selected['occurrences']=4
            selected['headers']=[h.replace('Count: 0','Count: 4') for h in selected['headers']]
            selected['headers']+=['Surrogate-Control: ESI/1.0','X-UltraCache-ESI-Shared-Parent: 1','Vary: Accept-Encoding']
            status,reply=self.request(get,'commit',headers,json.dumps(value))
            self.assertEqual((status,reply['status']),(200,'stored'),reply)
            self.assertEqual(calls,[])

    def test_four_private_includes_are_parsed_but_never_executed_by_publication(self):
        fixture,calls=self.fixture()
        with fixture as get:
            self.declare(get); headers,reservation,projection=self.reserve(get)
            html=('<html>'+''.join('<esi:include src="/private-part?slot=%d"/>'%i for i in range(4))+'</html>').encode()
            value=self.payload(reservation,projection,html); selected=value['selectedPublic']; selected['occurrences']=4
            selected['headers']=[h.replace('Count: 0','Count: 4') for h in selected['headers']]
            selected['headers']+=['Surrogate-Control: ESI/1.0','X-UltraCache-ESI-Shared-Parent: 1']
            status,reply=self.request(get,'commit',headers,json.dumps(value))
            self.assertEqual((status,reply['status']),(200,'stored')); self.assertEqual(calls,[])

    def test_real_vary_siblings_and_projected_variant_cookies_keep_their_own_html(self):
        policies=dict(schemaVersion=1,rules=[dict(id='custom:display_currency',
            match=dict(kind='exact',value='display_currency'),description='Synthetic display variant',action='variant')])
        calls=[]
        def origin(path,headers):
            calls.append(path);return 'provider response',[('Cache-Control','private, no-store')]
        with proxy('ultracache',origin,policies=policies) as get:
            self.declare(get,names='display_currency')
            for number,(currency,language) in enumerate([('EUR','en'),('EUR','fr'),('USD','en')]):
                projection=dict(version=1,bucket='html',locale='en_US',language='',cookieValues=[
                    dict(name='display_currency',valueBase64=base64.b64encode(currency.encode()).decode())])
                headers,reservation,projection=self.reserve(get,str(number+1)*64,{'Accept-Language':language},projection)
                body=('<html>'+currency+'-'+language+'</html>').encode()
                status,reply=self.request(get,'commit',headers,json.dumps(self.payload(reservation,projection,body)))
                self.assertEqual((status,reply['status']),(200,'stored'))
            for currency,language in [('EUR','en'),('EUR','fr'),('USD','en')]:
                status,fields,body=get('/',cookie='display_currency='+currency,extra={'Accept':'text/html','Accept-Language':language})
                self.assertEqual((status,body),(200,'<html>'+currency+'-'+language+'</html>'))
                self.assertEqual(dict(fields).get('X-Webuzo-Varnish'),'HIT')
            self.assertEqual(calls,[])

    def test_scoped_exact_route_and_native_ttl_reduction_do_not_renew_source(self):
        calls=[]
        def origin(path,headers):
            calls.append(path);return 'provider response',[('Cache-Control','private, no-store')]
        with proxy('ultracache',origin,site_settings={'backend_vcl':'set beresp.ttl = 1s;'}) as get:
            self.declare(get,scope='/shop/')
            url='/shop/item?color=blue&color=red'
            headers,reservation,projection=self.reserve(get,extra={PREFIX+'URL':url,
                'X-UltraCache-Public-Selection-Scope':'/shop/',PREFIX+'Deadline':str(time.time()+4)})
            before=time.time()
            status,reply=self.request(get,'commit',headers,json.dumps(self.payload(reservation,projection,url=url)))
            self.assertEqual((status,reply['status']),(200,'stored'))
            self.assertLessEqual(reply['deadline'],before+1.5)
            self.assertEqual(get(url,extra={'Accept':'text/html'})[2],'<html>completed public source</html>')
            time.sleep(1.1)
            repeated=self.request(get,'commit',headers,json.dumps(self.payload(reservation,projection,url=url)))
            self.assertEqual(repeated[0],200)
            self.assertEqual(repeated[1]['deadline'],reply['deadline'])
            bad=dict(headers);bad[PREFIX+'URL']='/outside/'
            self.assertEqual(self.request(get,'commit',bad,json.dumps(self.payload(reservation,projection)))[0],400)
            self.assertEqual(calls,[])

    def test_uncacheable_storage_and_actual_vcl_failure_never_ack_or_execute_origin(self):
        for response in ['set beresp.uncacheable = true; set beresp.ttl = 0s;',
                         'return (fail);']:
            with self.subTest(response=response):
                calls=[]
                def origin(path,headers):
                    calls.append(path);return 'provider response',[]
                def transform(source):
                    return source.replace('call scp_backend_response;','call scp_backend_response; '+response,1)
                with proxy('ultracache',origin,transform=transform) as get:
                    self.declare(get);headers,reservation,projection=self.reserve(get)
                    status,reply=self.request(get,'commit',headers,json.dumps(self.payload(reservation,projection)))
                    self.assertEqual((status,reply['status']),(503,'rejected'));self.assertEqual(calls,[])

    def test_cancel_purge_supersession_declaration_and_expiry_at_real_post_store_boundary(self):
        for action in ['cancel','purge','supersede','declaration','expiry']:
            with self.subTest(action=action),socket.socket() as barrier:
                barrier.bind(('127.0.0.1',0));barrier.listen(1);barrier.settimeout(15)
                address='127.0.0.1:'+str(barrier.getsockname()[1])
                def transform(source):
                    source=source.replace('import std;','import std;\nimport vtc;',1)
                    return source.replace('call scp_deliver;',
                        'if (req.http.X-Test-Publication-Gate == "1" && cookie_handoff.completed_publication_active()) {'+
                        'vtc.barrier_sync('+json.dumps(address)+',0s); } call scp_deliver;',1)
                calls=[]
                def origin(path,headers):
                    calls.append(path);return 'provider response',[('Cache-Control','private, no-store')]
                with proxy('ultracache',origin,transform=transform) as get:
                    self.declare(get)
                    extra={'X-Test-Publication-Gate':'1'}
                    if action=='expiry':extra[PREFIX+'Deadline']=str(time.time()+2)
                    headers,reservation,projection=self.reserve(get,extra=extra)
                    value=self.payload(reservation,projection)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        future=pool.submit(self.request,get,'commit',headers,json.dumps(value))
                        connection,_=barrier.accept()
                        try:
                            if action=='cancel':self.assertEqual(self.request(get,'cancel',headers)[0],200)
                            elif action=='purge':self.assertEqual(control(get,'exact-purge',path='/')[0],200)
                            elif action=='supersede':new=self.reserve(get,'2'*64)
                            elif action=='declaration':self.declare(get,wordpress_policy='d'*64)
                            else:time.sleep(max(0,float(headers[PREFIX+'Deadline'])-time.time())+.1)
                        finally:connection.close()
                        status,reply=future.result(timeout=15)
                    self.assertEqual((status,reply['status']),(409,'rejected'))
                    self.assertEqual(calls,[])
                    if action=='supersede':
                        h,r,p=new
                        self.assertEqual(self.request(get,'commit',h,json.dumps(self.payload(r,p,b'<html>new owner</html>')))[0],200)
                        self.assertEqual(get('/',extra={'Accept':'text/html'})[2],'<html>new owner</html>')
                        self.assertEqual(calls,[])
                    elif action=='cancel':
                        self.assertEqual(get('/',cookie='_ga=synthetic',extra={'Accept':'text/html'})[2],'provider response')
                        self.assertEqual(len(calls),1)

    @contextlib.contextmanager
    def partial_upload(self,get,headers,payload):
        actual=dict(get.request_headers)
        actual.update({'Accept':'text/html','Accept-Encoding':'identity','X-Forwarded-Proto':'https',
            'X-UltraCache-Contract':'2','X-UltraCache-Token':'b'*64,
            'X-UltraCache-Public-Selection-Scope':'/',
            'X-UltraCache-Operation':'completed-publication-commit',
            'Content-Type':'application/json','Transfer-Encoding':'chunked','Expect':'100-continue'})
        actual.update(headers)
        wire=('PURGE /__ultracache-vcl-contract-v2 HTTP/1.1\r\n'+
            ''.join(name+': '+value+'\r\n' for name,value in actual.items())+'\r\n').encode()
        client=socket.create_connection(get.endpoint,timeout=15);reader=client.makefile('rb')
        try:
            client.sendall(wire)
            self.assertIn(b'100 Continue',reader.readline())
            while reader.readline()!=b'\r\n':pass
            data=json.dumps(payload).encode();half=len(data)//2
            client.sendall(('%x\r\n'%half).encode()+data[:half]+b'\r\n')
            yield client,data[half:]
        finally:reader.close();client.close()

    def test_partial_upload_cancellation_and_client_abort_release_the_owned_operation(self):
        from test_public_selection_runtime import pending_diagnostic
        for action in ['cancel','abort']:
            with self.subTest(action=action):
                calls=[]
                # The existing diagnostic measures actual native associations;
                # it does not fabricate a publication or provider response.
                def origin(path,headers):
                    calls.append(path);return 'provider response',[]
                with proxy('ultracache',origin,transform=pending_diagnostic) as get:
                    self.declare(get);headers,reservation,projection=self.reserve(get)
                    with self.partial_upload(get,headers,self.payload(reservation,projection)) as (client,remaining):
                        if action=='cancel':
                            self.assertEqual(self.request(get,'cancel',headers)[0],200)
                            client.sendall(('%x\r\n'%len(remaining)).encode()+remaining+b'\r\n0\r\n\r\n')
                            response=http.client.HTTPResponse(client);response.begin()
                            self.assertEqual(response.status,409)
                            self.assertEqual(json.loads(response.read())['status'],'rejected')
                        else:client.shutdown(socket.SHUT_RDWR)
                    retry=dict(headers);retry.pop(PREFIX+'Reservation')
                    until=time.monotonic()+5
                    while True:
                        status,reply=self.request(get,'reserve',retry)
                        if reply.get('reason')!='publication-active':break
                        self.assertLess(time.monotonic(),until,'Native aborted upload did not finalize')
                        time.sleep(.01)
                    self.assertEqual(status,409)
                    self.assertEqual(reply['reason'],'reservation-changed')
                    self.assertEqual(get('/__test_selection_pending')[2],'pending=0')
                    self.assertEqual(calls,[])

    def test_basic_retains_ordinary_cache_and_cannot_advertise_publication(self):
        calls=[]
        def origin(path,headers):
            calls.append(path);return 'basic response',[('Cache-Control','public, max-age=120')]
        with proxy('basic',origin) as get:
            status,headers,_=control(get)
            self.assertEqual(status,200)
            self.assertNotIn('X-UltraCache-VCL-Completed-Publication-Version',headers)
            get('/')
            status,headers,body=get('/')
            self.assertEqual((status,body),(200,'basic response'))
            self.assertEqual(dict(headers).get('X-Webuzo-Varnish'),'HIT')
            self.assertEqual(calls,['/'])
