"""Finite guest-decline reservation regression sources.

The HTTP case is callable by an explicitly admitted normal-jail native owner;
this file starts no daemon and changes no installed service. The C failure case
uses the real request-stash helper with simulated engine references, not ABI or
native lifecycle qualification. Source/AST review alone is not a passing test.
"""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

from test_publication_reselect import ProjectedPublications
from test_public_selection_runtime import control
from test_guest_publication import GUEST_POLICY
from test_request_storage import PREFIX

COMPILER=shutil.which('cc') or shutil.which('gcc')


def restart_observation(source):
    # Test-only current restart ordinal, not an auth/protocol/owner override.
    return source.replace('call scp_deliver;',
        'set resp.http.X-Test-Restart = req.restarts; call scp_deliver;',1)


class ConflictThenDecline(ProjectedPublications):
    def __init__(self):
        super().__init__();self.get=None;self.invalidated=False;self.route=[];self.controls=[]

    def __call__(self,path,headers):
        role=headers.get('X-UltraCache-Delivery-Public-Source-Role')
        if headers.get('X-UltraCache-Delivery-Phase')=='public-select':
            self.route.append(dict(role=role,cookie=headers.get('Cookie')))
        result=super().__call__(path,headers)
        if role=='parent-v1' and not self.invalidated:
            self.invalidated=True
            # One actual native public invalidation retires the captured owner
            # while its original parent response is in flight. No fake conflict,
            # VCL restart injection, delay, retry or restart-limit change.
            reply=control(self.get,'host-ban',extra={'X-UltraCache-Object-Expression':
                'obj.http.X-Cache-Object-Host == "example.test" && obj.http.X-Cache-Object-URL ~ ".*"'})
            assert reply[0]==200;self.controls.append(reply[0])
        if role=='resolver-v1':
            raw,fields=result
            result=raw,fields+[('Set-Cookie','shared_metric=issued; Path=/')]
        return result


def run_conflict_then_guest_decline(get,app):
    """Focused case1. Caller owns normal-jail daemon, module/build receipt,
    choices(('shared_metric','shared')), restart_observation VCL, and closure.
    One declaration, one finite real host-ban callback, one ordinary GET only.
    Exact compiled UC_NATIVE_REQUEST_STASH=1 must be proved by caller's receipt.
    """
    app.get=get
    declaration=control(get,enabled=True,names='',extra={
        'X-UltraCache-Public-Selection-Guest-Version':'1',
        'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY,
        'X-UltraCache-Public-Selection-Public-Source-Version':'1',
        'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1',
        'X-UltraCache-Public-Selection-Guest-Public-ESI-Version':'1',
        'X-UltraCache-Public-Selection-Reuse-Version':'1',
        'X-UltraCache-Public-Selection-Reuse-Policy':'c'*64,
        'X-UltraCache-Fragment-Delivery-Version':'1',
        'X-UltraCache-Fragment-Delivery-Route':'/index.php',
        'X-UltraCache-Fragment-Caching-Enabled':'1',
        'X-UltraCache-Fragment-Public-Seed-Version':'1'})
    assert declaration[0]==200
    assert declaration[1].get('X-UltraCache-VCL-Fragment-Public-Seed-Version')=='1'
    status,fields,body=get('/finite-guest-decline','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
    assert status==200 and 'private:B' in body and 'private:guest' not in body
    assert 'X-UltraCache-Guest-Publication' not in dict(fields)
    assert [row['role'] for row in app.route]==['resolver-v1','parent-v1','parent-v1',None,None]
    assert dict(fields).get('X-Test-Restart')=='5'
    assert app.route[-1]['cookie']=='shared_metric=B' and app.controls==[200]
    assert [v for k,v in fields if k.lower()=='set-cookie']==['shared_metric=issued; Path=/']
    # Actual final D_RETURN occurs after prepare4; status200 must not be a
    # Too-many-restarts synth. Caller retains final native VSL and build receipt.
    return dict(passed=True,status=status,backendStages=app.route,finalRestart=5,ordinaryGets=1,
        explicitControls=2,scope='Real native finite conflict/decline path, mock application; not WP acceptance')


class ConflictThenChangedProjection(ConflictThenDecline):
    """A new parent independently changes its tuple: hints are not authority."""
    def __init__(self):
        super().__init__();self.parents=0

    def __call__(self,path,headers):
        import json
        role=headers.get('X-UltraCache-Delivery-Public-Source-Role')
        if role=='parent-v1':self.parents+=1
        raw,fields=super().__call__(path,headers)
        if self.parents>=2 and headers.get('X-UltraCache-Delivery-Phase')=='public-select':
            value=json.loads(raw)
            row=value.get('resolvedPublic') or value.get('selectedPublic',{}).get('resolvedPublic')
            if row:row['locale']='fr_FR'
            if role=='parent-v1' and self.parents==2:
                # A changed pure-source tuple uses its existing explicit
                # resolved outcome, never a captured body with mismatched input.
                value={k:v for k,v in value.items() if k!='selectedPublic'}
                value['resolvedPublic']=row
                fields=[(k,'resolved' if k=='X-UltraCache-Delivery-Public-Source-Outcome' else v) for k,v in fields]
            raw=json.dumps(value)
        return raw,fields


def run_conflict_then_changed_projection(get,app):
    """Focused case2: a changed fresh tuple must execute the real resolver."""
    app.get=get
    declaration=control(get,enabled=True,names='',extra={
        'X-UltraCache-Public-Selection-Guest-Version':'1',
        'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY,
        'X-UltraCache-Public-Selection-Public-Source-Version':'1',
        'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1',
        'X-UltraCache-Public-Selection-Guest-Public-ESI-Version':'1',
        'X-UltraCache-Public-Selection-Reuse-Version':'1',
        'X-UltraCache-Public-Selection-Reuse-Policy':'c'*64,
        'X-UltraCache-Fragment-Delivery-Version':'1',
        'X-UltraCache-Fragment-Delivery-Route':'/index.php',
        'X-UltraCache-Fragment-Caching-Enabled':'1',
        'X-UltraCache-Fragment-Public-Seed-Version':'1'})
    assert declaration[0]==200
    status,fields,body=get('/finite-changed-projection','shared_metric=B',{'Accept':'text/html','X-Test-Visitor':'B'})
    assert status==200 and 'private:B' in body and 'private:guest' not in body
    assert [r['role'] for r in app.route]==['resolver-v1','parent-v1','parent-v1','resolver-v1','parent-v1',None,None]
    assert dict(fields).get('X-Test-Restart')=='7'
    assert app.route[-1]['cookie']=='shared_metric=B' and app.controls==[200]
    # Two real resolver executions issue two chronological browser fields.
    assert [v for k,v in fields if k.lower()=='set-cookie']==['shared_metric=issued; Path=/']*2
    return dict(passed=True,status=status,backendStages=app.route,finalRestart=7,ordinaryGets=1,
        explicitControls=2,scope='Real native changed-parent tuple requires resolver; mock application')


RESUME_STUBS=r'''
struct continuation {
    unsigned warm_pair,warm_source,guest_requested,guest_reply,guest_declined,source_next;
    void *selection;
    const char *diagnostic_reason;
};
#define SOURCE_PERSONAL 7u
static unsigned freed,disabled,warmed;
static int warm_parent_select(VRT_CTX,struct continuation *d) { (void)ctx;(void)d;++warmed;return 3; }
static void delivery_selection_free(void *p) { assert(p);++freed; }
static void guest_disable(VRT_CTX) { (void)ctx;++disabled; }
'''

REFUSALS=r'''
int main(void) {
    struct worker worker={0};
    struct objcore objects[6]={{1},{1},{1},{1},{1},{1}};
    struct ocstash *embedded=calloc(1,sizeof(*embedded)+9*sizeof(*embedded->ocs));
    struct req request={.restarts=4,.max_restarts=5,.stash=embedded,.wrk=&worker};
    struct http http={.nhd=1,.shd=16};
    struct vrt_ctx context={.req=&request,.http_req=&http};
    struct continuation original={.selection=&worker,.guest_requested=1,.guest_reply=1},d;
    embedded->magic=OCSTASH_MAGIC;embedded->l=9;embedded->n=6;
    for(unsigned i=0;i<6;++i)embedded->ocs[i]=&objects[i];
    vmod_request_storage_managed(&context);
    delivery_request_url(&context,"/fixture");
    assert(!strcmp(http.hd[0].b,"/fixture"));
    d=original;fail_allocation=1;
    assert(!guest_resume_personal(&context,&d));
    assert(d.selection==original.selection && d.guest_requested==1 && d.guest_reply==1);
    assert(!d.guest_declined && !d.source_next && !freed && !disabled);
    assert(!strcmp(d.diagnostic_reason,"guest-personal-restart-capacity"));
    assert(request.stash==embedded && request.max_restarts==5);
    d=original;request.restarts=UINT_MAX-1;
    assert(!guest_resume_personal(&context,&d));
    assert(d.selection==original.selection && d.guest_requested==1 && !d.guest_declined && !freed && !disabled);
    assert(!strcmp(d.diagnostic_reason,"guest-personal-restart-capacity"));
    request.restarts=4;d=original;
    assert(guest_resume_personal(&context,&d));
    assert(request.max_restarts==6 && request.stash!=embedded);
    assert(!d.selection && !d.guest_requested && !d.guest_reply && d.guest_declined && d.source_next==SOURCE_PERSONAL);
    assert(freed==1 && disabled==1);
    request.restarts=6;owned.methods->fini(&context,owned.priv);memset(&owned,0,sizeof(owned));
    assert(request.stash==embedded && request.max_restarts==6);
    d=original;d.warm_pair=d.warm_source=1;
    assert(guest_resume_personal(&context,&d)==3 && warmed==1 && freed==1 && disabled==1);
    free(embedded);return 0;
}
'''


@unittest.skipUnless(COMPILER,'C compiler required; skip is not acceptance')
class GuestResumeReservationRefusal(unittest.TestCase):
    def test_refusal_precedes_guest_mutation_and_success_reserves_exact_return(self):
        """Focused case2: real helper, injected allocation/overflow, simulated ABI."""
        native=Path(__file__).resolve().parents[1]/'shared/native'
        source=(native/'public_selection_registry.c').read_text()
        begin=source.index('static int guest_resume_personal(')
        end=source.index('\nstatic int public_selection_parse(',begin)
        function=source[begin:end]
        with tempfile.TemporaryDirectory(prefix='guest-resume-refusal-') as folder:
            root=Path(folder)
            (root/'delivery_request_stash.c').write_bytes((native/'delivery_request_stash.c').read_bytes())
            (root/'uc_engine_req_stash.h').write_bytes((native/'engine/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/cache_req_stash.h').read_bytes())
            (root/'main.c').write_text(PREFIX+RESUME_STUBS+function+REFUSALS)
            executable=root/('test.exe' if os.name=='nt' else 'test')
            build=subprocess.run([COMPILER,'-std=c11','-Wall','-Wextra','-Werror','-DUC_NATIVE_REQUEST_STASH=1',
                '-I'+folder,str(root/'main.c'),'-o',str(executable)],capture_output=True,text=True)
            self.assertEqual(build.returncode,0,build.stdout+build.stderr)
            run=subprocess.run([str(executable)],capture_output=True,text=True)
            self.assertEqual(run.returncode,0,run.stdout+run.stderr)


if __name__=='__main__':unittest.main()
