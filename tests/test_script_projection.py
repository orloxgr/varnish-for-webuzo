"""Portable C grammar/digest against unchanged independent application vectors.
No live source pointer, origin provenance, output or cache authority is granted.
"""
import base64
import copy
import ctypes
import hashlib
import json
import struct
import unittest
from pathlib import Path
from test_delivery_envelope import CC, DeliveryEnvelope


def lp(value):
    value = value.encode() if isinstance(value, str) else value
    return struct.pack('!I', len(value)) + value


def span_frame(span):
    return (b''.join(lp(span[key]) for key in ('unit', 'occurrence', 'generation', 'scope'))
        + struct.pack('!QQ', span['offset'], span['length'])
        + lp(span['bodySha256']) + lp(span['sha256']))


def canonical(value):
    frame = lp('ultracache-script-projection-v1') + struct.pack('!I', value['version'])
    frame += b''.join(lp(value[key]) for key in ('frameId', 'publicSourceContext', 'entryMode',
        'javascriptPolicy', 'applicationScope', 'manifestIdentity', 'sourceSha256', 'sha256'))
    frame += struct.pack('!I', len(value['segments'])) + b''.join(span_frame(x) for x in value['segments'])
    frame += struct.pack('!I', len(value['derivedUnits']))
    for row in sorted(value['derivedUnits'], key=lambda x: x['unit'].encode()):
        frame += b''.join(lp(row[key]) for key in ('unit', 'scope', 'generation', 'bodySha256'))
        frame += struct.pack('!Q', row['byteLength']) + lp(base64.b64decode(row['bodyBase64']))
        frame += lp(row['origin']['sha256']) + struct.pack('!I', len(row['origin']['spans']))
        frame += b''.join(span_frame(x) for x in row['origin']['spans'])
    return frame


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class ScriptProjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        DeliveryEnvelope.setUpClass.__func__(cls)
        cls.lib.delivery_script_projection_parse.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
        cls.lib.delivery_script_projection_parse.restype = ctypes.c_int
        cls.lib.delivery_script_projection_frame.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        cls.lib.delivery_script_projection_frame.restype = ctypes.c_int
        cls.lib.delivery_script_projection_frame_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        cls.lib.delivery_script_projection_free.argtypes = [ctypes.c_void_p]
        cls.vectors = json.loads((Path(__file__).parent / 'fixtures/javascript-script-projection.json').read_text())['vectors']

    tearDownClass = classmethod(DeliveryEnvelope.tearDownClass.__func__)

    def parse(self, value):
        raw = json.dumps(value, ensure_ascii=False).encode() if isinstance(value, dict) else value
        buffer = ctypes.create_string_buffer(raw)
        projection, frame, length = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_size_t()
        accepted = self.lib.delivery_script_projection_parse(buffer, len(raw), ctypes.byref(projection))
        if not accepted:
            self.assertFalse(projection.value)
            return None
        try:
            # The parsed body/references must be owned after the input changes.
            ctypes.memset(buffer, 0, len(raw))
            self.assertEqual(self.lib.delivery_script_projection_frame(projection, ctypes.byref(frame), ctypes.byref(length)), 1)
            return ctypes.string_at(frame, length.value)
        finally:
            self.lib.delivery_script_projection_frame_free(frame, length)
            self.lib.delivery_script_projection_free(projection)

    def sealed(self, value):
        value['planDigest'] = hashlib.sha256(canonical(value)).hexdigest()
        return value

    def test_exact_independent_vectors_and_owned_canonical_frame(self):
        self.assertEqual(len(self.vectors), 2)
        for vector in self.vectors:
            with self.subTest(vector=vector['name']):
                wire = vector['expected']
                expected = bytes.fromhex(vector['frameHex'])
                self.assertEqual(canonical(wire), expected)
                self.assertEqual(hashlib.sha256(expected).hexdigest(), wire['planDigest'])
                self.assertEqual(self.parse(wire), expected)
                # JSON member order/escaped UTF-8 spelling is not digest order.
                encoded = json.dumps(dict(reversed(list(wire.items()))), ensure_ascii=True).encode()
                self.assertEqual(self.parse(encoded), expected)
        # A digest-only portable parser cannot authenticate native source facts.
        item = copy.deepcopy(self.vectors[0]['expected'])
        item['frameId'] = 'f' * 64
        self.assertIsNotNone(self.parse(self.sealed(item)))

    def test_rejects_malformed_schema_base64_ranges_derived_references_and_digest(self):
        original = self.vectors[1]['expected']
        for key, bad in (('version', True), ('version', 2), ('entryMode', 'fragment'),
                ('applicationScope', '//foreign.test/'), ('frameId', 'A' * 64),
                ('planDigest', '0' * 64), ('recipeDigest', 'f' * 64)):
            item = copy.deepcopy(original); item[key] = bad
            with self.subTest(top=key): self.assertIsNone(self.parse(item))
        for key in original:
            item = copy.deepcopy(original); del item[key]
            with self.subTest(missing=key): self.assertIsNone(self.parse(item))
        for key, bad in (('unit', ''), ('occurrence', '\0'), ('scope', 'shared'),
                ('offset', -1), ('offset', 2**64), ('offset', 2**64-1),
                ('length', 0), ('length', 1.5), ('length', True), ('unknown', 1)):
            item = copy.deepcopy(original); item['segments'][0][key] = bad
            with self.subTest(span=key, bad=bad): self.assertIsNone(self.parse(item))
        for mutate in (
                lambda x: x['derivedUnits'].reverse(),
                lambda x: x['derivedUnits'].append(copy.deepcopy(x['derivedUnits'][-1])),
                lambda x: x['derivedUnits'][0].update(scope='public'),
                lambda x: x['derivedUnits'][0].update(bodyBase64='Zh=='),
                lambda x: x['derivedUnits'][0].update(byteLength=0),
                lambda x: x['derivedUnits'][0].update(bodySha256='f'*64),
                lambda x: x['derivedUnits'][0]['origin'].update(offset=0),
                lambda x: x['derivedUnits'][0]['origin'].update(spans=[])):
            item = copy.deepcopy(original); mutate(item)
            self.assertIsNone(self.parse(item))
        # Re-sealing malformed local relationships must not make them valid.
        for mode in ('unused', 'partial', 'derived-origin'):
            item = copy.deepcopy(original); row = item['derivedUnits'][0]
            if mode == 'unused':
                item['segments'] = [s for s in item['segments'] if s['unit'] != row['unit']]
            elif mode == 'partial':
                next(s for s in item['segments'] if s['unit'] == row['unit'])['length'] -= 1
            else:
                row['origin']['spans'][0]['unit'] = row['unit']
            with self.subTest(relationship=mode): self.assertIsNone(self.parse(self.sealed(item)))
        raw = json.dumps(original).encode()
        self.assertIsNone(self.parse(raw.replace(b'"version": 1', b'"version": 1, "version": 1', 1)))
        self.assertIsNone(self.parse(raw + b'{}'))
        self.assertIsNone(self.parse(raw.replace(b'"unit":', b'"unit": "\xff", "unit":', 1)))
