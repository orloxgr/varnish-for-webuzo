"""Callable actual-owner protocol scenarios for an owned native fixture.

Mock producer only; these functions do not launch a daemon or claim WP proof.
"""
import base64
import copy
import hashlib
import json
from test_guest_resume_restart import ConflictThenDecline
from test_guest_publication import GUEST_POLICY
from test_reuse_cookie_inputs import seal_recipe
from test_public_selection_runtime import control
from test_backend_mutation_header_budget import FEATURE_HEADERS


class PersonalApplication(ConflictThenDecline):
    def __init__(self, guest_equal=False, issuer_relevant=False):
        super().__init__();self.guest_equal=guest_equal;self.issuer_relevant=issuer_relevant;self.personal=[]

    def __call__(self,path,headers):
        original=dict(headers);headers=dict(headers)
        wire=headers.get('X-UltraCache-Backend-Features')
        if wire:
            bits=int(wire.split('.')[1],16)
            names=(*FEATURE_HEADERS,'X-UltraCache-VCL-Guest-Public-ESI-Version',
                'X-UltraCache-VCL-Fragment-Public-Seed-Version','X-UltraCache-Delivery-Personal-Version')
            assert len(names)==21
            for i,name in enumerate(names):
                if bits&(1<<i):headers[name]='1'
        raw,fields=super().__call__(path,headers)
        if headers.get('X-UltraCache-Delivery-Public-Source-Role') or headers.get('X-UltraCache-Delivery-Phase')!='public-select':
            return raw,fields
        assert headers.get('X-UltraCache-Delivery-Personal-Version')=='1'
        assert headers.get('Cookie')=='shared_metric=B'
        assert wire and int(wire.split('.')[1],16)&(1<<20)
        self.personal.append(original)
        value=json.loads(raw);selected=value.pop('selectedPublic');body=b'<html>complete public guest</html>'
        recipe=seal_recipe(dict(inputs=dict(cookieNames=['actual_session' if self.guest_equal else 'shared_metric'],
            cookiePrefixes=[],phpMaxInputVars=1000),fragments=[dict(url=f['url'],provider='mock',occurrences=f['occurrences'])
                for f in selected['renderedFragments']]))
        guest=dict(policyDigest=selected['policyDigest'],wordpressPolicyDigest=selected['wordpressPolicyDigest'],
            guestPolicyDigest=GUEST_POLICY,registryEpoch=headers['X-UltraCache-VCL-Public-Selection-Epoch'],scope='/',
            manifest='guest.'+hashlib.sha256(body).hexdigest(),sourceManifest=selected['manifest'],
            sourceGeneration=selected['publicParent']['generation'],resolvedPublic=copy.deepcopy(selected['resolvedPublic']),
            resolvedOccurrences=selected['occurrences'],publicParent=dict(generation=hashlib.sha256(body).hexdigest(),
                bodyBase64=base64.b64encode(body).decode(),freshRemaining=120),headers=['Content-Type: text/html'],
            cookieDelivery='none',guestInputs=dict(version=1,privateOccurrences=selected['occurrences'],recipe=recipe))
        value['personalSelection']=dict(selectedPublic=selected,guestPublic=guest)
        return json.dumps(value),fields+[('X-UltraCache-Delivery-Personal-Version','1'),('Set-Cookie','owner=personal; Path=/')]+(
            [('Set-Cookie','actual_session=created-by-provider; Path=/; HttpOnly')] if self.issuer_relevant else [])


def declare_personal(get):
    declaration=control(get,enabled=True,names='',extra={
        'X-UltraCache-Public-Selection-Guest-Version':'1',
        'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY,
        'X-UltraCache-Public-Selection-Public-Source-Version':'1',
        'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1',
        'X-UltraCache-Public-Selection-Personal-Version':'1',
        'X-UltraCache-Public-Selection-Backend-Features-Version':'1',
        'X-UltraCache-Public-Selection-Guest-Public-ESI-Version':'1',
        'X-UltraCache-Public-Selection-Reuse-Version':'1',
        'X-UltraCache-Public-Selection-Reuse-Policy':'c'*64,
        'X-UltraCache-Fragment-Delivery-Version':'1',
        'X-UltraCache-Fragment-Delivery-Route':'/index.php',
        'X-UltraCache-Fragment-Caching-Enabled':'1',
        'X-UltraCache-Fragment-Public-Seed-Version':'1'})
    assert declaration[0]==200
    assert declaration[1].get('X-UltraCache-VCL-Personal-Selection-Version')=='1'
    return declaration


def run_personal_conflict_decline(get,app):
    """One actual GET: real public invalidation plus mismatching guest inputs.

    The already captured owner response must complete without another render.
    """
    app.get=get
    declare_personal(get)
    status,fields,body=get('/combined-personal-decline','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
    assert status==200 and 'private:B' in body and 'private:guest' not in body
    assert [r['role'] for r in app.route]==['resolver-v1','parent-v1','parent-v1',None]
    assert dict(fields).get('X-Test-Restart')=='4' and len(app.personal)==1
    assert [v for k,v in fields if k.lower()=='set-cookie']==['shared_metric=issued; Path=/','owner=personal; Path=/']+(
        ['actual_session=created-by-provider; Path=/; HttpOnly'] if app.issuer_relevant else [])
    assert app.controls==[200]
    return dict(passed=True,status=status,backendStages=app.route,finalRestart=4,ordinaryGets=1,
        explicitControls=2,personalExecutions=1,scope='Real native combined owner response, guest decline, no duplicate personal render')


class LateCommitApplication(PersonalApplication):
    def __init__(self):
        super().__init__(guest_equal=True);self.invalidated=True;self.children=0

    def __call__(self,path,headers):
        from test_guest_composition_runtime import FAST
        from test_fragment_batch_wire import token
        from test_public_fragment_ttl import fields as child_fields
        raw,response=super().__call__(path,headers)
        if headers.get('X-UltraCache-Delivery-Personal-Version')!='1' and not (
                headers.get('X-UltraCache-Backend-Features') and int(headers['X-UltraCache-Backend-Features'].split('.')[1],16)&(1<<20)):
            return raw,response
        value=json.loads(raw);part=value['personalSelection'];guest=part.pop('guestPublic')
        self.children+=1;child=('fresh-child-'+str(self.children)).encode()
        body=('<html>guest-'+str(self.children)+'[<esi:include src="'+FAST+'" />]</html>').encode()
        guest['manifest']='guest.'+hashlib.sha256(body).hexdigest()
        guest['publicParent'].update(generation=hashlib.sha256(body).hexdigest(),bodyBase64=base64.b64encode(body).decode())
        guest['resolvedOccurrences']+=1
        guest['publicIncludes']=[dict(url=FAST,occurrences=1)]
        guest['publicFragmentPlan']=dict(version=1,ticket=token(dict(schemaVersion=2,scope='public',sourceUrl=path,
            context=dict(policy=guest['wordpressPolicyDigest'],bucket='html',cookies='0'*64,locale='en_US',language='en'),
            fragments=guest['publicIncludes'])).decode())
        guest['renderedPublicFragments']=[dict(url=FAST,occurrences=1,generation=hashlib.sha256(child).hexdigest(),
            bodyBase64=base64.b64encode(child).decode(),freshRemaining=120,
            validUntil=__import__('time').time_ns()//1000000000+120,headers=[k+': '+v for k,v in child_fields(120)])]
        part['guestComposition']=guest
        return json.dumps(value),response


def late_commit_observation(source):
    # Actual native public invalidation at the final guest commit. This changes
    # no restart/owner/result and adds no backend response or product bypass.
    needle='        set req.http.X-SCP-Delivery-State = cookie_handoff.delivery_deliver('
    hook=r'''
        if (req.url == "/combined-late-commit" && req.esi_level == 0 &&
            cookie_handoff.guest_result() && !req.http.X-Test-Late-Revoked) {
            set req.http.X-Test-Late-Revoked = "1";
            if (!std.ban({"obj.http.X-Cache-Object-Host == "example.test" && obj.http.X-Cache-Object-URL ~ ".*""})) {
                return (synth(503,"Test actual public ban failed"));
            }
            cookie_handoff.public_seed_revoke(req.http.X-SCP-Site,req.http.host);
            std.log("test actual late guest commit invalidation");
        }
'''
    assert source.count(needle)==3
    return source.replace(needle,hook+needle)


def run_personal_late_commit(get,app):
    app.get=get;declare_personal(get)
    status,fields,body=get('/combined-late-commit','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
    assert status==200 and body=='<html>guest-2[fresh-child-2]</html>'
    assert [r['role'] for r in app.route]==['resolver-v1','parent-v1',None,'parent-v1',None]
    assert len(app.personal)==2 and not app.controls
    assert [v for k,v in fields if k.lower()=='set-cookie']==[
        'shared_metric=issued; Path=/','owner=personal; Path=/','owner=personal; Path=/']
    return dict(passed=True,status=status,backendStages=app.route,personalExecutions=2,
        ordinaryGets=1,explicitControls=1,finalRestart=dict(fields).get('X-Test-Restart'),
        scope='Actual late commit invalidation retires first guest and preserves issuer chronology')


class RawPersonalApplication(PersonalApplication):
    def __init__(self):
        super().__init__();self.invalidated=True

    def __call__(self,path,headers):
        raw,response=super().__call__(path,headers)
        if len(self.personal):
            return 302,'real redirect body',[('Location','/account'),('Cache-Control','private, no-store'),
                ('Content-Type','text/plain'),('Set-Cookie','owner=redirect; Path=/')]
        return raw,response


def run_personal_raw(get,app):
    app.get=get;declare_personal(get)
    status,fields,body=get('/combined-real-redirect','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
    assert status==302 and body=='real redirect body' and dict(fields).get('Location')=='/account'
    assert [r['role'] for r in app.route]==['resolver-v1','parent-v1',None] and len(app.personal)==1
    assert [v for k,v in fields if k.lower()=='set-cookie']==['shared_metric=issued; Path=/','owner=redirect; Path=/']
    return dict(passed=True,status=status,backendStages=app.route,personalExecutions=1,
        ordinaryGets=1,explicitControls=1,scope='Actual undeclared redirect status/body/MIME/cookies, no JSON or rerender')
