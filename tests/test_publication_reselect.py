"""A verified early conflict retires only its old parent before one new selection."""
import base64
import concurrent.futures
import threading
import hashlib
import json
import shutil
import subprocess
import unittest
from urllib.parse import quote
from test_cookie_delivery import proxy,cookies
from test_cms_cookie_choices import cache
from test_cold_public_selection import Application,choices
from test_public_selection_runtime import control
from test_delivery_continuation import BODY,envelope

class Publications(Application):
    def __init__(self):
        super().__init__(private=True)
        self.generations={};self.observed=[];self.providers=[];self.corrupt=None
        self.reason='publication-binding-mismatch';self.reject_selection=False;self.conflict_barrier=None
    def publication(self,path,host='example.test'):
        body=BODY.replace('parent[',self.generations.get(host+path,self.generations.get(path,'A'))+'[')
        token='mock.'+hashlib.sha256((path+'|'+body).encode()).hexdigest()
        return body,token
    def conflict(self,path,headers):
        if self.conflict_barrier:self.conflict_barrier.wait(timeout=8)
        assert headers.get('X-UltraCache-VCL-Publication-Reselect-Version')=='1'
        fields=[('Cache-Control','private, no-store'),('Surrogate-Control','no-store'),
          ('X-UltraCache-Delivery-Conflict-Version','1'),
          ('X-UltraCache-Delivery-Conflict',self.reason),
          ('X-UltraCache-Delivery-Request',headers['X-UltraCache-Delivery-Request']),
          ('X-UltraCache-Delivery-Original-URL',headers['X-UltraCache-Delivery-Original-URL']),
          ('X-UltraCache-Delivery-Manifest-SHA256',hashlib.sha256(headers['X-UltraCache-Delivery-Manifest'].encode()).hexdigest())]
        body=''
        if self.corrupt=='body':body='not an early empty conflict'
        elif self.corrupt=='cookie':fields.append(('Set-Cookie','already-consumed=1'))
        elif self.corrupt=='encoding':fields.append(('Content-Encoding','gzip'))
        elif self.corrupt:
            name,mode=self.corrupt
            key=next(i for i,(k,v) in enumerate(fields) if k==name)
            if mode=='missing':fields.pop(key)
            elif mode=='duplicate':fields.append(fields[key])
            else:fields[key]=(name,'wrong')
        return 409,body,fields
    def __call__(self,path,headers):
        phase=headers.get('X-UltraCache-Delivery-Phase')
        self.observed.append((path,phase,headers.get('Cookie'),headers.get('Accept')))
        body,token=self.publication(path,headers.get("Host","example.test"))
        if phase=='prepare':
            if headers.get('X-UltraCache-Delivery-Manifest')!=token:return self.conflict(path,headers)
            self.providers.append((path,phase))
            return envelope(headers,headers.get('X-Test-Visitor','guest')),[('Cache-Control','private, no-store'),('X-UltraCache-Delivery-Outcome','verified')]
        if phase=='public-select':
            if self.reject_selection:
                fields=[('Cache-Control','private, no-store')]
                if self.reject_selection=='declared':
                    fields += [('Content-Type','application/vnd.ultracache.delivery+json'),
                               ('X-UltraCache-Delivery-Public-Selection-Version','1'),
                               ('X-UltraCache-Delivery-Conflict-Version','1'),
                               ('X-UltraCache-Delivery-Conflict','publication-binding-mismatch')]
                return 409,'',fields
            self.providers.append((path,phase))
            raw,fields=super().__call__(path,headers);output=json.loads(raw);selected=output['selectedPublic']
            selected['manifest']=token
            selected['publicParent'].update(generation=hashlib.sha256(body.encode()).hexdigest(),bodyBase64=base64.b64encode(body.encode()).decode())
            selected['headers']=[f for f in selected['headers'] if not f.startswith('X-UltraCache-Delivery-Prepare:')]
            selected['headers'].append('X-UltraCache-Delivery-Prepare: /index.php?ultracache_delivery='+quote(token,safe=''))
            return json.dumps(output),fields
        return 'plain public',[('Cache-Control','public, max-age=120')]

class ProjectedPublications(Publications):
    def __call__(self,path,headers):
        role=headers.get('X-UltraCache-Delivery-Public-Source-Role')
        projection=dict(version=1,bucket='html',locale='en_US',language='en',cookieValues=[])
        if role=='resolver-v1':
            self.observed.append((path,'resolver',headers.get('Cookie'),headers.get('Accept')))
            return json.dumps(dict(schemaVersion=1,requestId=headers['X-UltraCache-Delivery-Request'],
                originalUrl=headers['X-UltraCache-Delivery-Original-URL'],resolvedPublic=projection)),[
                ('Content-Type','application/vnd.ultracache.delivery+json'),
                ('Cache-Control','private, no-store'),
                ('X-UltraCache-Delivery-Public-Selection-Version','1'),
                ('X-UltraCache-Delivery-Public-Source-Version','1'),
                ('X-UltraCache-Delivery-Public-Source-Outcome','resolved')]
        result=super().__call__(path,headers)
        if headers.get('X-UltraCache-Delivery-Phase')!='public-select' or len(result)==3:return result
        raw,fields=result;value=json.loads(raw)
        if headers.get('X-UltraCache-Delivery-Public-Source-Projection-Version')=='1':
            value['selectedPublic']['resolvedPublic']=projection
        if role=='parent-v1':
            value['selectedPublic'].pop('cookieUpdates');value['selectedPublic'].pop('renderedFragments')
            value['selectedPublic']['publicSource']=dict(version=1,role='parent-v1')
            fields=[(k,v) for k,v in fields if k!='X-UltraCache-Delivery-Outcome']+[
                ('X-UltraCache-Delivery-Public-Source-Version','1'),
                ('X-UltraCache-Delivery-Public-Source-Outcome','captured')]
        return json.dumps(value),fields


@unittest.skipUnless(shutil.which('varnishd'),'Native Varnish required')
class PublicationReselect(unittest.TestCase):
    def test_shared_guest_miss_reselects_stale_parent_with_default_restart_budget(self):
        from test_guest_publication import GUEST_POLICY
        app=Publications()
        with proxy('ultracache',app,daemon_parameters=('max_restarts=4',)) as get:
            self.assertEqual(control(get,enabled=True,names='',extra={
                'X-UltraCache-Public-Selection-Guest-Version':'1',
                'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY})[0],200)
            # A present empty Cookie uses the ordinary parent namespace, so A
            # already exists before a Shared-cookie visitor's guest MISS.
            first=get('/race','',{'Accept':'text/html','X-Test-Visitor':'A'})
            self.assertEqual((first[0],cache(first[1])),(200,'MISS'))
            self.assertIn('A[',first[2])
            app.generations['/race']='B'
            start=len(app.observed)
            current=get('/race','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
            if current[0]!=200:
                log=subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','request',
                    '-i','Hit,Link,VCL_Log,RespReason,ReqHeader'],capture_output=True,text=True)
                self.fail(str(current[0])+'\n'+log.stdout[-12000:])
            self.assertIn('B[',current[2]);self.assertIn('private:B',current[2])
            self.assertNotIn('private:A',current[2])
            self.assertEqual([phase for _,phase,_,_ in app.observed[start:]],['prepare','public-select'])
            following=get('/race','shared_metric=C',{'Accept':'text/html','X-Test-Visitor':'C'})
            self.assertEqual((following[0],cache(following[1])),(200,'HIT'))
            self.assertIn('B[',following[2]);self.assertIn('private:C',following[2])
            self.assertNotIn('private:B',following[2])

    def test_projected_guest_decline_fills_current_snapshot_with_default_restart_budget(self):
        from test_guest_publication import GUEST_POLICY
        app=ProjectedPublications()
        with proxy('ultracache',app,daemon_parameters=('max_restarts=4',)) as get:
            self.assertEqual(control(get,enabled=True,names='',extra={
                'X-UltraCache-Public-Selection-Guest-Version':'1',
                'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY,
                'X-UltraCache-Public-Selection-Public-Source-Version':'1',
                'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1'})[0],200)
            first=get('/race','',{'Accept':'text/html','X-Test-Visitor':'A'})
            self.assertEqual((first[0],cache(first[1])),(200,'MISS'))
            self.assertIn('A[',first[2])
            app.generations['/race']='B'
            start=len(app.observed)
            current=get('/race','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
            self.assertEqual((current[0],cache(current[1])),(200,'MISS'))
            self.assertIn('B[',current[2]);self.assertIn('private:B',current[2])
            self.assertNotIn('private:A',current[2])
            self.assertNotIn('X-UltraCache-Guest-Publication',dict(current[1]))
            calls=app.observed[start:]
            self.assertEqual([phase for _,phase,_,_ in calls],
                             ['resolver','public-select','public-select','public-select'])
            # The declined cookieless guest is never delivered as this owner.
            self.assertEqual(calls[0][2],'shared_metric=B')
            self.assertIsNone(calls[1][2]);self.assertIsNone(calls[2][2])
            self.assertEqual(calls[3][2],'shared_metric=B')
            # No complete guest proof was supplied. The next owner still uses
            # authenticated personal selection, rather than a public guest HIT.
            following=get('/race','shared_metric=C',{'Accept':'text/html','X-Test-Visitor':'C'})
            self.assertEqual(following[0],200)
            self.assertIn('B[',following[2]);self.assertIn('private:C',following[2])
            self.assertNotIn('private:B',following[2])
            self.assertNotIn('X-UltraCache-Guest-Publication',dict(following[1]))

    def primed(self,get,app):
        self.assertEqual(control(get,enabled=True,names='')[0],200)
        status,fields,body=get('/race',extra={'Accept':'text/html','X-Test-Visitor':'A'})
        self.assertEqual((status,cache(fields)),(200,'MISS'))
        self.assertIn('A[',body)
        app.generations['/race']='B'
    def test_verified_conflict_selects_new_parent_once_and_next_visit_hits(self):
        for reason in ('publication-binding-mismatch','public-publication-unavailable'):
            app=Publications();app.reason=reason
            with self.subTest(reason=reason),proxy('ultracache',app,policies=choices(('shared_metric','shared'))) as get:
                self.primed(get,app)
                start=len(app.observed);providers=len(app.providers)
                status,fields,body=get('/race','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
                if status!=200:
                    log=subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','request','-i','VCL_Log,VCL_Error,RespReason'],capture_output=True,text=True)
                    self.fail(log.stdout[-5000:])
                self.assertEqual((status,cache(fields)),(200,'MISS'))
                self.assertIn('B[',body);self.assertIn('private:B',body);self.assertNotIn('private:A',body)
                self.assertEqual([p for _,p,_,_ in app.observed[start:]],['prepare','public-select'])
                self.assertEqual(len(app.providers)-providers,1)
                self.assertTrue(all(c=='shared_metric=B' for _,_,c,_ in app.observed[start:]))
                self.assertFalse(any('Conflict' in k or 'Manifest-SHA256' in k or 'Reselect-Version' in k for k,v in fields))
                status,fields,body=get('/race',extra={'Accept':'text/html','X-Test-Visitor':'C'})
                self.assertEqual((status,cache(fields)),(200,'HIT'));self.assertIn('private:C',body)
    def test_retirement_is_exact_url_and_publication(self):
        app=Publications()
        with proxy('ultracache',app) as get:
            self.primed(get,app)
            self.assertEqual(get('/untouched',extra={'Accept':'text/html'})[0],200)
            self.assertEqual(get('/race',extra={'Accept':'text/html'})[0],200)
            status,fields,_=get('/untouched',extra={'Accept':'text/html'})
            self.assertEqual((status,cache(fields)),(200,'HIT'))
    def test_wrong_manifest_conflict_never_enters_reselection(self):
        app=Publications()
        with proxy('ultracache',app,daemon_parameters=('max_restarts=4',)) as get:
            self.primed(get,app)
            app.corrupt=('X-UltraCache-Delivery-Manifest-SHA256','wrong')
            start=len(app.observed);providers=len(app.providers)
            self.assertEqual(get('/race',extra={'Accept':'text/html'})[0],503)
            self.assertEqual([phase for _,phase,_,_ in app.observed[start:]],['prepare'])
            self.assertEqual(len(app.providers),providers)
    def test_incomplete_or_consumed_conflicts_never_retry(self):
        bad=[(name,mode) for name in ('X-UltraCache-Delivery-Conflict-Version','X-UltraCache-Delivery-Conflict',
              'X-UltraCache-Delivery-Request','X-UltraCache-Delivery-Original-URL','X-UltraCache-Delivery-Manifest-SHA256')
              for mode in ('missing','wrong','duplicate')]+['cookie','body','encoding']
        for case in bad:
            app=Publications();app.corrupt=case
            with self.subTest(case=case),proxy('ultracache',app) as get:
                self.primed(get,app);start=len(app.observed);providers=len(app.providers)
                status,fields,_=get('/race',extra={'Accept':'text/html'})
                self.assertEqual(status,503)
                self.assertEqual([p for _,p,_,_ in app.observed[start:]],['prepare'])
                self.assertEqual(len(app.providers),providers)
    def test_concurrent_conflicts_keep_each_owner_and_rotate_associations(self):
        app=Publications()
        with proxy('ultracache',app,policies=choices(('shared_metric','shared'))) as get:
            self.primed(get,app);app.conflict_barrier=threading.Barrier(2)
            start=len(app.providers)
            def visit(visitor):
                return visitor,get('/race','shared_metric='+visitor,{'Accept':'text/html','X-Test-Visitor':visitor})
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results=list(pool.map(visit,('B','C')))
            for owner,(status,fields,body) in results:
                self.assertEqual(status,200);self.assertIn('B[',body)
                self.assertIn('private:'+owner,body)
                self.assertNotIn('private:'+('C' if owner=='B' else 'B'),body)
                self.assertEqual(dict(fields).get('X-UltraCache-Delivery-Outcome'),'verified')
            self.assertEqual(len(app.providers)-start,2)
            self.assertEqual(sum(phase=='prepare' for _,phase,_,_ in app.observed),2)

    def test_current_registry_and_restart_budget_are_required(self):
        for disabled,budget in ((True,4),(False,2)):
            app=Publications()
            with self.subTest(disabled=disabled,budget=budget),proxy('ultracache',app,daemon_parameters=('max_restarts='+str(budget),)) as get:
                self.primed(get,app)
                if disabled:self.assertEqual(control(get,enabled=False,names='')[0],200)
                count=len(app.providers);start=len(app.observed)
                self.assertEqual(get('/race',extra={'Accept':'text/html'})[0],503)
                self.assertEqual(len(app.providers),count)
                self.assertEqual([p for _,p,_,_ in app.observed[start:]],['prepare'])
    def test_later_selection_error_never_retries_and_preserves_raw_origin_status(self):
        for kind,expected in (('raw',409),('declared',503)):
            app=Publications()
            with self.subTest(kind=kind),proxy('ultracache',app) as get:
                self.primed(get,app);app.reject_selection=kind;start=len(app.observed)
                self.assertEqual(get('/race',extra={'Accept':'text/html'})[0],expected)
                self.assertEqual([p for _,p,_,_ in app.observed[start:]],['prepare','public-select'])
    def test_retirement_preserves_same_url_on_other_adapter_site_and_host(self):
        app=Publications();app.generations['other.test/race']='A'
        with proxy('ultracache',app,other_profile='ultracache') as get:
            other={'Host':'other.test','Accept':'text/html'}
            other_token='d'*64 if 'X-WV-Gateway' in get.request_headers else 'C'*32
            self.assertEqual(control(get,enabled=True,names='',extra={'Host':'other.test','X-UltraCache-Token':other_token})[0],200)
            self.assertEqual(get('/race',extra=other)[0],200)
            self.primed(get,app)
            self.assertEqual(get('/race',extra={'Accept':'text/html'})[0],200)
            status,fields,body=get('/race',extra=other)
            self.assertEqual((status,cache(fields)),(200,'HIT'));self.assertIn('A[',body)


if __name__=='__main__':unittest.main()
