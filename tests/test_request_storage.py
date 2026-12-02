"""Failure ordering for the real helper with simulated engine-owned references.

This fault-injection harness is not native ABI/lifecycle acceptance. Separate
disposable Varnish tests exercise actual normal/rollback/abort/H1 ownership.
"""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

PREFIX = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define v_counted_by_(x)
#define VCL_VOID void
#define VCL_BOOL int
#define VCL_STRING const char *
#include <ctype.h>
#define VRT_CTX const struct vrt_ctx *ctx
#define SLT_VCL_Log 0
#define VMOD_PRIV_METHODS_MAGIC 1
#define CHECK_OBJ_NOTNULL(p,m) assert((p) && (p)->magic == (m))
struct ocstash;
struct worker { int unused; };
struct http { unsigned nhd,shd; struct { char *b; } hd[1]; const char *key,*query; };
#define HTTP_HDR_URL 0
#define HDR(s) (s)
#define TOSTRAND(s) (s)
typedef const char *hdr_t;
struct objcore { unsigned refs; };
struct req { unsigned esi_level, restarts, max_restarts; struct ocstash *stash; struct worker *wrk; };
struct vrt_ctx { struct req *req; void *vsl; struct http *http_req; };
static void VRT_l_req_url(VRT_CTX, const void *unused, const char *url) {
    (void)unused; ctx->http_req->hd[0].b=(char *)url;
}
static unsigned diagnostics;
#define VSLb(...) ((void)++diagnostics)
#ifdef UC_NATIVE_REQUEST_STASH
static void http_Unset(struct http *http,hdr_t name) {
    if (!strcmp(name,"X-SCP-Key-URL")) http->key=NULL; else http->query=NULL;
}
static void http_SetHeader(struct http *http,const char *line) {
    if (!strncmp(line,"X-SCP-Key-URL: ",15)) http->key=line+15; else http->query=line+13;
}
static void http_SetH(struct http *http,unsigned slot,const char *value) { http->hd[slot].b=(char *)value; }
static int http_GetHdr(struct http *http,hdr_t name,const char **value) {
    (void)name; *value=http->key; return *value!=NULL;
}
struct vmod_priv_methods { unsigned magic; const char *type; void (*fini)(VRT_CTX,void *); };
struct vmod_priv { void *priv; const struct vmod_priv_methods *methods; };
static struct vmod_priv owned;
static struct vmod_priv *VRT_priv_task(VRT_CTX, const void *token) { (void)ctx; (void)token; return &owned; }
static struct vmod_priv *VRT_priv_task_get(VRT_CTX, const void *token) { (void)ctx; (void)token; return &owned; }
static unsigned releases, fail_allocation;
static int HSH_DerefObjCore(struct worker *worker, struct objcore **object) {
    assert(worker && object && *object && (*object)->refs);
    --(*object)->refs; *object = NULL; ++releases; return 0;
}
static void *fault_calloc(size_t count, size_t size) {
    if (fail_allocation) { fail_allocation = 0; return NULL; }
    return calloc(count,size);
}
#define calloc fault_calloc
#endif
#include "delivery_request_stash.c"
'''

KNOWN = r'''
int main(void) {
    struct worker worker = {0};
    struct objcore objects[3] = {{1},{1},{1}};
    struct ocstash *embedded = calloc(1,sizeof(*embedded)+9*sizeof(*embedded->ocs)), *old;
    struct req request = {.restarts=1,.max_restarts=4,.stash=embedded,.wrk=&worker};
    struct http http = {.nhd=1,.shd=16};
    struct vrt_ctx context = {.req=&request,.http_req=&http};
    embedded->magic=OCSTASH_MAGIC; embedded->l=9; embedded->n=3;
    for (unsigned i=0;i<3;++i) embedded->ocs[i]=&objects[i];
    vmod_request_storage_managed(&context);
    delivery_request_url(&context,"/fixture?value=1");
    assert(vmod_request_query(&context));
    assert(!vmod_request_key_restore(&context));
    http.key="/fixture?value=1"; vmod_request_key_capture(&context);
    assert(vmod_request_key_restore(&context));
    fail_allocation=1;
    assert(!delivery_request_restarts(&context,20));
    assert(request.stash==embedded && request.max_restarts==4 && embedded->n==3 && !releases);
    assert(!delivery_request_restarts(&context,UINT_MAX));
    assert(request.stash==embedded && request.max_restarts==4 && embedded->n==3 && !releases);
    assert(delivery_request_restarts(&context,20));
    old=request.stash;
    assert(old!=embedded && old->n==3 && embedded->n==0 && !releases);
    for (unsigned i=0;i<3;++i) assert(!embedded->ocs[i] && old->ocs[i]==&objects[i]);
    fail_allocation=1;
    assert(!delivery_request_restarts(&context,30));
    assert(request.stash==old && old->n==3 && request.max_restarts==20 && !releases);
    request.restarts=12;
    owned.methods->fini(&context,owned.priv); memset(&owned,0,sizeof(owned));
    http.hd[0].b="/next";http.key=http.query=NULL;
    assert(request.stash==embedded && embedded->n==0 && releases==3 && request.max_restarts==12);
    for (unsigned i=0;i<3;++i) assert(!objects[i].refs && !embedded->ocs[i]);
    request.restarts=0;
    vmod_request_storage_ingress(&context);
    assert(request.max_restarts==4);
    request.max_restarts=2;
    vmod_request_storage_managed(&context);
    assert(delivery_request_restarts(&context,3));
    assert(request.stash==embedded); /* no heap, still restores allowance */
    owned.methods->fini(&context,owned.priv); memset(&owned,0,sizeof(owned));
    assert(request.max_restarts==2 && request.stash==embedded && releases==3);
    free(embedded); return 0;
}
'''

UNKNOWN = r'''
int main(void) {
    struct req request = {.max_restarts=4};
    struct http http = {.nhd=1,.shd=16};
    struct vrt_ctx context = {.req=&request,.http_req=&http};
    delivery_request_url(&context,"/fixture");
    vmod_request_storage_ingress(&context); vmod_request_storage_managed(&context);
    assert(!delivery_request_restarts(&context,12));
    assert(request.max_restarts==4 && !request.stash && diagnostics==1);
    assert(delivery_request_restarts(&context,4));
    assert(request.max_restarts==4 && !request.stash);
    return 0;
}
'''


@unittest.skipUnless(shutil.which('cc'),'C compiler required; skip is not acceptance')
class RequestStorageFailureOrdering(unittest.TestCase):
    def run_harness(self, known):
        native=Path(__file__).resolve().parents[1]/'shared/native'
        with tempfile.TemporaryDirectory(prefix='request-storage-') as folder:
            target=Path(folder)
            (target/'delivery_request_stash.c').write_bytes((native/'delivery_request_stash.c').read_bytes())
            (target/'uc_engine_req_stash.h').write_bytes((native/'engine/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/cache_req_stash.h').read_bytes())
            (target/'main.c').write_text(PREFIX+(KNOWN if known else UNKNOWN))
            build=subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',
                *(['-DUC_NATIVE_REQUEST_STASH=1'] if known else []),'-I'+folder,str(target/'main.c'),
                '-o',str(target/'test')],capture_output=True,text=True)
            self.assertEqual(build.returncode,0,build.stdout+build.stderr)
            run=subprocess.run([str(target/'test')],capture_output=True,text=True)
            self.assertEqual(run.returncode,0,run.stdout+run.stderr)

    def test_allocation_overflow_growth_and_no_heap_restore_preserve_ownership(self):
        self.run_harness(True)

    def test_unsupported_engine_declines_extension_without_guessing_layout(self):
        self.run_harness(False)


if __name__=='__main__':unittest.main()
