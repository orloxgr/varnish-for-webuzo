"""Explicit optional plan extraction; actual pending source owns negotiation."""
import copy
import ctypes
import json
import unittest
from pathlib import Path
from test_delivery_envelope import CC, DeliveryEnvelope, Pointer, ParentPointer, DocumentPointer, sample


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class ScriptProjectionEnvelope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        DeliveryEnvelope.setUpClass.__func__(cls)
        cls.lib.delivery_script_projection_envelope_split.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
        cls.lib.delivery_script_projection_envelope_split.restype = ctypes.c_int
        cls.lib.delivery_script_projection_envelope_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        cls.lib.delivery_script_projection_free.argtypes = [ctypes.c_void_p]
        cls.plan = json.loads((Path(__file__).parent / 'fixtures/javascript-script-projection.json').read_text())['vectors'][1]['expected']

    tearDownClass = classmethod(DeliveryEnvelope.tearDownClass.__func__)

    def split(self, value):
        raw = json.dumps(value, ensure_ascii=False).encode() if isinstance(value, dict) else value
        original, projection = ctypes.c_void_p(), ctypes.c_void_p()
        length, present, complete = ctypes.c_size_t(), ctypes.c_uint(), ctypes.c_uint()
        accepted = self.lib.delivery_script_projection_envelope_split(raw, len(raw), ctypes.byref(original),
            ctypes.byref(length), ctypes.byref(projection), ctypes.byref(present), ctypes.byref(complete))
        try:
            if not accepted:
                self.assertFalse(original.value); self.assertFalse(projection.value)
                self.assertEqual((length.value, present.value, complete.value), (0, 0, 0))
                return None
            copied = ctypes.string_at(original, length.value) if original.value else None
            return copied, bool(projection.value), present.value, complete.value
        finally:
            self.lib.delivery_script_projection_envelope_free(original, length)
            self.lib.delivery_script_projection_free(projection)

    def original(self, raw):
        fragments, parent, document = Pointer(), ParentPointer(), DocumentPointer()
        accepted = self.lib.delivery_envelope_parse(raw, len(raw), b'123', b'/article?q=original', 3,
            ctypes.byref(fragments), ctypes.byref(parent), ctypes.byref(document))
        try:
            if not accepted: return None
            fragment = fragments
            while fragment:
                if ctypes.string_at(fragment.contents.url).decode() == sample()['renderedFragments'][0]['url']:
                    return ctypes.string_at(fragment.contents.html, fragment.contents.length)
                fragment = fragment.contents.next
            self.fail('Original selected fragment is missing')
        finally:
            self.lib.delivery_free_fragments(fragments)
            self.lib.delivery_public_parent_free(parent)
            self.lib.delivery_private_document_free(document)

    def test_explicit_format_and_valid_or_declined_optional_plan_preserve_original_bytes(self):
        base = sample(); base['renderedFragments'][0]['html'] = '<p>α\0actual</p>'
        self.assertEqual(self.split(base), (None, False, 0, 0))
        for complete in (False, True):
            for plan in (self.plan, {'version': 2}, None, [self.plan]):
                item = copy.deepcopy(base); item['scriptProjection'] = plan
                if complete: item['scriptSourceFormat'] = 'complete-private-script-source-v1'
                raw, valid, present, marked = self.split(item)
                self.assertEqual((valid, present, marked), (plan == self.plan, 1, int(complete)))
                self.assertEqual(json.loads(raw), base)
                self.assertEqual(self.original(raw), base['renderedFragments'][0]['html'].encode())
                # Old entry points do not silently adopt new extension fields.
                self.assertIsNone(self.original(json.dumps(item).encode()))
        item = copy.deepcopy(base); item['scriptSourceFormat'] = 'complete-private-script-source-v1'
        raw, valid, present, complete = self.split(item)
        self.assertEqual((valid, present, complete), (False, 0, 1))
        self.assertEqual(json.loads(raw), base)
        # A complete marker is retained even without a plan. The native owner
        # must refuse it, rather than treating complete rows as legacy-safe.
        item['reuseCandidate'] = {'unrelated': 'preserved'}
        raw = self.split(item)[0]
        self.assertEqual(json.loads(raw)['reuseCandidate'], item['reuseCandidate'])
        self.assertIsNone(self.original(raw))

    def test_ambiguous_format_or_json_fails_while_invalid_plan_is_only_declined(self):
        base = sample(); base['scriptProjection'] = self.plan
        raw = json.dumps(base).encode()
        for bad in (raw + b'{}', raw[:-1], raw.replace(b'"scriptProjection":', b'"scriptProjection":null,"scriptProjection":', 1)):
            self.assertIsNone(self.split(bad))
        for marker in ('legacy', 'complete-private-script-source-v2', None, {}, 1, True):
            item = copy.deepcopy(base); item['scriptSourceFormat'] = marker
            self.assertIsNone(self.split(item))
        item = copy.deepcopy(base); item['scriptSourceFormat'] = 'complete-private-script-source-v1'
        raw = json.dumps(item).encode()
        self.assertIsNone(self.split(raw.replace(b'"scriptSourceFormat":',
            b'"scriptSourceFormat":"complete-private-script-source-v1","scriptSourceFormat":', 1)))
        # A semantically malformed optional object is structurally valid JSON;
        # the original owner still receives exactly its original members.
        raw = json.dumps(base).replace('"version": 1', '"version": 1, "version": 1', 1).encode()
        original, valid, present, complete = self.split(raw)
        self.assertEqual((valid, present, complete), (False, 1, 0))
        self.assertEqual(json.loads(original), sample())
        # Escaped root key spelling uses JSON semantics without corrupting the
        # raw original HTML strings during the boundary scan.
        raw = json.dumps(base).replace('"scriptProjection"', '"script\\u0050rojection"').encode()
        self.assertEqual(self.split(raw)[1:], (True, 1, 0))
