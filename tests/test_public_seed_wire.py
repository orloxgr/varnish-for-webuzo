"""Typed public wire parsed by actual C; no runtime/WordPress claim."""
import base64
import copy
import ctypes
import hashlib
import json
import unittest

from test_fragment_batch_wire import FragmentBatchWire, token, payload, REQUEST
from test_delivery_envelope import CC, Pointer
from test_guest_composition import CHILD


def row(ttl=30):
    body = b'<div>public bytes</div>'
    return dict(url=CHILD, occurrences=1, bodyBase64=base64.b64encode(body).decode(),
                generation=hashlib.sha256(body).hexdigest(), freshRemaining=ttl,
                validUntil=2000000000 if ttl else 0,
                headers=['Content-Type: text/html; charset=UTF-8',
                         'Cache-Control: public, max-age=30' if ttl else 'Cache-Control: private, no-store'])


@unittest.skipUnless(CC, 'C compiler required; skip is not acceptance')
class PublicSeedWire(unittest.TestCase):
    setUpClass = classmethod(FragmentBatchWire.setUpClass.__func__)
    tearDownClass = classmethod(FragmentBatchWire.tearDownClass.__func__)

    def test_explicit_public_ticket_and_complete_typed_batch_preserve_private_v1(self):
        value = payload()
        value.update(schemaVersion=2, scope='public', fragments=[dict(url=CHILD, occurrences=1)])
        wire = token(value)
        batch = ctypes.c_void_p(); result = ctypes.c_void_p()
        try:
            self.assertEqual(self.lib.delivery_fragment_batch_parse(wire,len(wire),ctypes.byref(batch)),1)
            reply = dict(schemaVersion=2,requestId='123',originalUrl=REQUEST,
                         requestDigest=hashlib.sha256(b'ultracache-fragment-delivery-v1\n'+wire).hexdigest(),
                         renderedFragments=[],failedFragments=[],publicFragmentsVersion=1,
                         renderedPublicFragments=[row()],failedPublicFragments=[])
            raw = json.dumps(reply).encode()
            args = (b'123',REQUEST.encode(),batch,ctypes.byref(result))
            self.assertEqual(self.lib.delivery_fragment_envelope_parse_v1(raw,len(raw),*args),1)
            self.lib.delivery_fragment_results_free(result); result = ctypes.c_void_p()
            bad = copy.deepcopy(reply); bad['renderedPublicFragments'][0]['occurrences']=2
            raw=json.dumps(bad).encode()
            self.assertEqual(self.lib.delivery_fragment_envelope_parse_v1(raw,len(raw),*args),0)
        finally:
            self.lib.delivery_fragment_results_free(result); self.lib.delivery_fragment_batch_free(batch)
        for mutation in (dict(schemaVersion=1,scope='public'),dict(schemaVersion=2,scope='private'),dict(schemaVersion=2)):
            bad=payload();bad.update(mutation);raw=token(bad);batch=ctypes.c_void_p()
            self.assertEqual(self.lib.delivery_fragment_batch_parse(raw,len(raw),ctypes.byref(batch)),0)

    def test_ttl_zero_is_explicit_and_private_or_corrupt_public_rows_are_rejected(self):
        self.lib.delivery_public_fragments_parse.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.POINTER(Pointer)]
        self.lib.delivery_public_fragments_parse.restype=ctypes.c_int
        def parse(value):
            raw=json.dumps(value).encode(); output=Pointer()
            ok=self.lib.delivery_public_fragments_parse(raw,len(raw),ctypes.byref(output))
            self.lib.delivery_free_fragments(output)
            return ok
        self.assertEqual(parse([row()]),1)
        self.assertEqual(parse([row(0)]),1)
        for field,value in (('validUntil',0),('generation','a'*64),('bodyBase64','invalid!'),('occurrences',0)):
            bad=row();bad[field]=value
            self.assertEqual(parse([bad]),0)
        for header in ('Set-Cookie: owner=other','Cache-Control: private, no-store',
                       'Vary: *','X-SCP-Private-Object: 1','Surrogate-Control: no-store'):
            bad=row();bad['headers'].append(header)
            self.assertEqual(parse([bad]),0)
        self.assertEqual(parse([row(),row()]),0)


if __name__ == '__main__':
    unittest.main()
