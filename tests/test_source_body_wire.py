"""Body-only declarations: portable framing is never native cache authority."""
import copy
import ctypes
import hashlib
import json
import unittest
from test_reuse_cookie_inputs import CC, ROOT, ReuseCookieInputs, lp
from test_reuse_wire import ReuseWire


class BodyContext(ctypes.Structure):
    _fields_ = [(name, ctypes.c_char * 65) for name in
                ('javascript_policy', 'public_context', 'publication', 'representation')]


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class SourceBodyWire(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ReuseCookieInputs.setUpClass.__func__(cls)
        cls.lib.delivery_source_body_representation.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_void_p]
        cls.lib.delivery_source_body_candidate_parse.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
        cls.lib.delivery_source_body_candidate_free.argtypes = [ctypes.c_void_p]
        cls.lib.delivery_source_body_envelope_split.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        cls.lib.delivery_source_body_record_parse.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
            ctypes.POINTER(BodyContext), ctypes.POINTER(ctypes.c_void_p)]
        cls.lib.delivery_reuse_record_parse.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
        cls.lib.delivery_reuse_record_free.argtypes = [ctypes.c_void_p]

    tearDownClass = classmethod(ReuseCookieInputs.tearDownClass.__func__)

    def proposal(self):
        recipe = json.loads((ROOT / 'tests/fixtures/private_reuse_recipe_v1.json').read_text())['vectors'][1]['recipe']
        return dict(version=1, context=dict(version=1, role='source-body-admission-v1',
            scriptSourceFormat='complete-private-script-source-v1', javascriptPolicy='a'*64,
            publicSourceContext='b'*64, publicationDigest='d'*64, representation='e'*64),
            candidate=dict(version=1, requestId='1'*64, challenge='2'*64, inputEvidence='3'*64, recipe=recipe))

    def parse(self, value):
        raw = json.dumps(value, separators=(',', ':')).encode() if isinstance(value, dict) else value
        out = ctypes.c_void_p()
        accepted = self.lib.delivery_source_body_candidate_parse(raw, len(raw), ctypes.byref(out))
        try:
            self.assertEqual(bool(accepted), bool(out.value))
            return bool(accepted)
        finally:
            self.lib.delivery_source_body_candidate_free(out)

    def test_purpose_separated_vector_and_closed_genuine_candidate_grammar(self):
        frame = b''.join(lp(v) for v in ('ultracache-source-body-admission-v1',
            'complete-private-script-source-v1', 'a'*64, 'b'*64, 'c'*64))
        expected = hashlib.sha256(frame).hexdigest()
        self.assertEqual(expected, 'ed9b8b0b52fb144a10f6d42ab717f91e24baaaa7fa1d70e5c02088c8ebb9c278')
        result = ctypes.create_string_buffer(65)
        self.assertEqual(self.lib.delivery_source_body_representation(b'a'*64, b'b'*64, b'c'*64, result), 1)
        self.assertEqual(result.value.decode(), expected)
        self.assertEqual(self.lib.delivery_source_body_representation(b'A'*64, b'b'*64, b'c'*64, result), 0)
        value = self.proposal()
        self.assertTrue(self.parse(value))
        for path in ((), ('context',), ('candidate',), ('candidate', 'recipe')):
            for remove in (False, True):
                bad = copy.deepcopy(value); node = bad
                for key in path: node = node[key]
                if remove: del node[next(iter(node))]
                else: node['bodyBase64'] = 'cHJpdmF0ZQ=='
                self.assertFalse(self.parse(bad), (path, remove))
        for key in ('version', 'role', 'scriptSourceFormat', 'javascriptPolicy', 'publicSourceContext'):
            raw = json.dumps(value, separators=(',', ':')).encode()
            token = ('"'+key+'":').encode(); at = raw.index(token); end = at + len(token)
            if raw[end:end+1] == b'"': end = raw.index(b'"', end+1)+1
            else:
                while raw[end:end+1] not in (b',', b'}'): end += 1
            self.assertFalse(self.parse(raw[:end]+b','+raw[at:end]+raw[end:]), key)

    def test_optional_proposal_preserves_original_binary_safe_members(self):
        original = dict(schemaVersion=1, requestId='123', originalUrl='/actual',
                        renderedFragments=[dict(url='/private', html='α\0actual', occurrences=1)])
        for proposal in (self.proposal(), dict(version=99, bodyBase64='declined')):
            raw = json.dumps(dict(original, sourceBodyAdmission=proposal), ensure_ascii=False).encode()
            out, member = ctypes.c_void_p(), ctypes.c_void_p()
            length, member_length = ctypes.c_size_t(), ctypes.c_size_t()
            accepted = self.lib.delivery_source_body_envelope_split(raw, len(raw), ctypes.byref(out),
                ctypes.byref(length), ctypes.byref(member), ctypes.byref(member_length))
            try:
                self.assertEqual(accepted, 1)
                self.assertEqual(json.loads(ctypes.string_at(out, length.value)), original)
                self.assertEqual(json.loads(ctypes.string_at(member, member_length.value)), proposal)
            finally:
                self.lib.delivery_reuse_frame_free(out, length.value+1)
                self.lib.delivery_reuse_frame_free(member, member_length.value+1)
        legacy = ReuseWire.metadata(self)
        body = copy.deepcopy(legacy)
        del body['reuse']['admission']['cookieWork']
        for fragment in body['reuse']['admission']['fragments']:
            fragment.update(bodySha256=hashlib.sha256(b'').hexdigest(), byteLength=0)
        body['sourceBodyAdmission'] = dict(version=1, context=self.proposal()['context'], reuse=body.pop('reuse'))
        body['sourceBodyAdmission']['context'].update(
            publicationDigest=body['sourceBodyAdmission']['reuse']['context']['publicationDigest'],
            representation=body['sourceBodyAdmission']['reuse']['context']['representation'])
        def metadata(value, body_only):
            raw = json.dumps(value).encode(); record = ctypes.c_void_p(); context = BodyContext()
            if body_only:
                result = self.lib.delivery_source_body_record_parse(raw, len(raw), ctypes.byref(context), ctypes.byref(record))
            else: result = self.lib.delivery_reuse_record_parse(raw, len(raw), ctypes.byref(record))
            try: return result
            finally: self.lib.delivery_reuse_record_free(record)
        self.assertEqual(metadata(body, True), 1)
        self.assertEqual(metadata(legacy, False), 1)
        no_work = copy.deepcopy(legacy); del no_work['reuse']['admission']['cookieWork']
        self.assertEqual(metadata(no_work, False), 0)
        forged_work = copy.deepcopy(body)
        forged_work['sourceBodyAdmission']['reuse']['admission']['cookieWork'] = dict(state='none', validUntil=2000000400)
        self.assertEqual(metadata(forged_work, True), 0)
        self.assertEqual(metadata(legacy, True), 0)
        self.assertEqual(metadata(body, False), 0)
        mismatched = copy.deepcopy(body)
        mismatched['sourceBodyAdmission']['context']['representation'] = '0'*64
        self.assertEqual(metadata(mismatched, True), 0)
        for key in ('bodySha256', 'byteLength'):
            missing = copy.deepcopy(body)
            del missing['sourceBodyAdmission']['reuse']['admission']['fragments'][0][key]
            self.assertEqual(metadata(missing, True), 0)
        extra_body = copy.deepcopy(legacy)
        extra_body['reuse']['admission']['fragments'][0].update(bodySha256='a'*64, byteLength=0)
        self.assertEqual(metadata(extra_body, False), 0)
