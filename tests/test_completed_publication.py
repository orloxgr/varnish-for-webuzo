"""Actual portable admission/CAS and source grammar, not native-store proof."""
import base64
import copy
import ctypes
import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import test_delivery_envelope as wire
from test_delivery_envelope import CC, DocumentPointer
from test_public_selection import NATIVE, WORDPRESS, URL, SelectionPointer
from test_public_source import source_sample
from test_inline_selection import projection

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class CompletedPublicationState(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='uc-completed-publication-')
        src = Path(cls.temp.name)/'state.c'
        src.write_text(r'''
#include "completed_publication_state.h"
struct completed_publication_record *make(const char *context, double deadline) {
    struct completed_publication_record *r = calloc(1,sizeof(*r));
    if (!r) return NULL;
    strcpy(r->context,context); strcpy(r->epoch,"epoch");
    strcpy(r->native_policy,"native"); strcpy(r->wordpress_policy,"wordpress");
    r->deadline = deadline; r->declaration_identity = 2; r->revision = 3; return r;
}
void insert(struct completed_publication_record **head, struct completed_publication_record *r) {
    completed_publication_record_insert(head,r);
}
int current(struct completed_publication_record *r,double now,const char *epoch,const char *native,
    const char *wordpress,uint64_t identity,uint64_t revision) {
    return completed_publication_record_current(r,now,epoch,native,wordpress,identity,revision);
}
int warm(struct completed_publication_record *r,double now,double stored_deadline,
    const char *token,const char *generation,const char *url) {
    strcpy(r->token,"receipt");strcpy(r->generation,"generation");
    if (!r->url) { r->url=malloc(2);strcpy(r->url,"/"); }
    r->stored_deadline=stored_deadline;
    return completed_publication_warm_record_current(r,now,"epoch","native","wordpress",2,3,token,generation,url);
}
void state(struct completed_publication_record *r,unsigned state) { r->state = state; }
double deadline(struct completed_publication_record *r) { return r->deadline; }
void prune(struct completed_publication_record **head,double now) { completed_publication_records_prune(head,now); }
void finish(struct completed_publication_record **head) { completed_publication_records_free(head); }
''',encoding='utf-8')
        library = Path(cls.temp.name)/('state.dll' if os.name == 'nt' else 'state.so')
        command = [CC,'-std=c99','-Wall','-Wextra','-Werror','-shared','-O2',
            '-I'+str(ROOT/'shared/native'),str(src),'-o',str(library)]
        if os.name != 'nt': command += ['-fPIC','-lm']
        result = subprocess.run(command,capture_output=True,text=True)
        if result.returncode: raise AssertionError(result.stdout+result.stderr)
        cls.lib = ctypes.CDLL(str(library)); ptr = ctypes.c_void_p
        cls.lib.make.argtypes=[ctypes.c_char_p,ctypes.c_double]; cls.lib.make.restype=ptr
        cls.lib.insert.argtypes=[ctypes.POINTER(ptr),ptr]
        cls.lib.current.argtypes=[ptr,ctypes.c_double]+[ctypes.c_char_p]*3+[ctypes.c_uint64]*2
        cls.lib.current.restype=ctypes.c_int
        cls.lib.warm.argtypes=[ptr,ctypes.c_double,ctypes.c_double]+[ctypes.c_char_p]*3
        cls.lib.warm.restype=ctypes.c_int
        cls.lib.state.argtypes=[ptr,ctypes.c_uint]
        cls.lib.deadline.argtypes=[ptr]; cls.lib.deadline.restype=ctypes.c_double
        cls.lib.prune.argtypes=[ctypes.POINTER(ptr),ctypes.c_double]
        cls.lib.finish.argtypes=[ctypes.POINTER(ptr)]

    @classmethod
    def tearDownClass(cls):
        if os.name == 'nt':
            import _ctypes
            _ctypes.FreeLibrary(cls.lib._handle)
        cls.lib=None; cls.temp.cleanup()

    def setUp(self): self.head=ctypes.c_void_p()
    def tearDown(self): self.lib.finish(ctypes.byref(self.head)); self.assertFalse(self.head)

    def add(self, context=b'context-a', expiry=200):
        row=self.lib.make(context,expiry); self.assertTrue(row)
        self.lib.insert(ctypes.byref(self.head),row); return row

    def test_warm_requires_actual_current_stored_receipt_generation_url_and_finite_lifetime(self):
        row=self.add()
        warm=lambda **kw:self.lib.warm(row,kw.get('now',100),kw.get('stored',150),
            kw.get('token',b'receipt'),kw.get('generation',b'generation'),kw.get('url',b'/'))
        self.assertFalse(warm(), 'A reserve is not stored source authority')
        self.lib.state(row,2)
        self.assertTrue(warm())
        for kwargs in ({'token':b'other'},{'generation':b'new'},{'url':b'/other'},
                       {'stored':100},{'stored':float('nan')},{'stored':float('inf')},{'now':201}):
            with self.subTest(kwargs=kwargs): self.assertFalse(warm(**kwargs))
        self.add()
        self.assertFalse(warm(), 'A superseded generation cannot populate guest HTML')

    def admitted(self,row,now=100,epoch=b'epoch',native=b'native',wordpress=b'wordpress',identity=2,revision=3):
        return bool(self.lib.current(row,now,epoch,native,wordpress,identity,revision))

    def test_new_same_context_supersedes_A_but_another_representation_does_not(self):
        a=self.add(); other=self.add(b'context-b'); self.assertTrue(self.admitted(a))
        b=self.add(); self.assertFalse(self.admitted(a)); self.assertTrue(self.admitted(b))
        self.assertTrue(self.admitted(other))

    def test_cancellation_and_each_real_authority_change_refuse_admission(self):
        row=self.add()
        for kwargs in [dict(epoch=b'new'),dict(native=b'new'),dict(wordpress=b'new'),dict(identity=4),dict(revision=4)]:
            with self.subTest(kwargs=kwargs): self.assertFalse(self.admitted(row,**kwargs))
        self.lib.state(row,1); self.assertTrue(self.admitted(row))
        self.lib.state(row,3); self.assertFalse(self.admitted(row))

    def test_source_deadline_is_not_renewed_and_expiry_releases_metadata(self):
        row=self.add(expiry=125)
        self.assertTrue(self.admitted(row,now=124.999)); self.assertFalse(self.admitted(row,now=125))
        self.lib.state(row,2)
        self.assertEqual(self.lib.deadline(row),125)
        self.assertFalse(self.admitted(row,now=126))
        self.lib.prune(ctypes.byref(self.head),125); self.assertFalse(self.head)

    def test_nonfinite_clock_or_deadline_never_admits(self):
        row=self.add()
        for now in [math.nan, math.inf, -math.inf]: self.assertFalse(self.admitted(row,now=now))
        bad=self.add(b'bad',math.inf); self.assertFalse(self.admitted(bad))


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class CompletedPublicationGrammar(unittest.TestCase):
    setUpClass=classmethod(wire.DeliveryEnvelope.setUpClass.__func__)
    tearDownClass=classmethod(wire.DeliveryEnvelope.tearDownClass.__func__)

    def source(self):
        value=source_sample(); value['selectedPublic']['resolvedPublic']=projection()
        return value

    def parse(self,value):
        raw=json.dumps(value).encode(); selected=SelectionPointer(); document=DocumentPointer()
        resolved=ctypes.c_void_p(); reason=ctypes.c_char_p()
        fn=self.lib.delivery_projected_selection_parse_manifest_diagnostic
        fn.argtypes=[ctypes.c_void_p,ctypes.c_size_t]+[ctypes.c_char_p]*4+[ctypes.c_int,
            ctypes.POINTER(SelectionPointer),ctypes.POINTER(DocumentPointer),ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_char_p),ctypes.c_uint]
        fn.restype=ctypes.c_int
        self.lib.delivery_selection_free.argtypes=[SelectionPointer]
        self.lib.delivery_public_projection_free.argtypes=[ctypes.c_void_p]
        try:
            return bool(fn(raw,len(raw),b'42',URL.encode(),NATIVE.encode(),WORDPRESS.encode(),1,
                ctypes.byref(selected),ctypes.byref(document),ctypes.byref(resolved),ctypes.byref(reason),1)
                and selected and not document and not resolved)
        finally:
            self.lib.delivery_selection_free(selected); self.lib.delivery_private_document_free(document)
            self.lib.delivery_public_projection_free(resolved)

    def test_four_private_includes_remain_source_only_without_rendered_private_bytes(self):
        import hashlib
        value=self.source(); s=value['selectedPublic']
        html='<html>'+''.join('<esi:include src="/index.php?ultracache_esi=opaque-%d&amp;esi_scope=private"/>'%i for i in range(4))+'</html>'
        s['occurrences']=4
        s['headers']=[h.replace('Count: 0','Count: 4') for h in s['headers']]
        s['publicParent']['bodyBase64']=base64.b64encode(html.encode()).decode()
        s['publicParent']['generation']=hashlib.sha256(html.encode()).hexdigest()
        self.assertTrue(self.parse(value))

    def test_body_digest_role_context_and_private_field_rejections(self):
        self.assertTrue(self.parse(self.source()))
        for field in ['privateDocument','renderedFragments','cookieUpdates','guestPublic','reuseCandidate']:
            value=self.source(); value['selectedPublic'][field]={}
            with self.subTest(field=field): self.assertFalse(self.parse(value))
        for mutate in [lambda v:v.update(requestId='foreign'), lambda v:v.update(originalUrl='/foreign'),
            lambda v:v['selectedPublic']['publicParent'].update(generation='0'*64),
            lambda v:v['selectedPublic'].update(publicSource=dict(version=1,role='guest')),
            lambda v:v['selectedPublic'].pop('resolvedPublic')]:
            value=copy.deepcopy(self.source()); mutate(value); self.assertFalse(self.parse(value))
