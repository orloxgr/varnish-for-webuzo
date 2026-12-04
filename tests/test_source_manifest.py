"""Portable C source metadata grammar; native receipt authority is separate."""
import copy
import ctypes
import hashlib
import json
import struct
import unittest
from pathlib import Path
from test_delivery_envelope import CC, DeliveryEnvelope
from test_public_selection import SelectionPointer, NATIVE, WORDPRESS, URL
from test_public_source import source_sample


def lp(value):
    value = value.encode() if isinstance(value, str) else value
    return struct.pack('!I', len(value)) + value


def declaration(rows=()):
    rows = [dict(url=url, provider=provider, occurrences=count,
        descriptor=hashlib.sha256(lp('ultracache-private-descriptor-v1') + lp(url) + lp(provider)).hexdigest())
        for url, provider, count in rows]
    rows.sort(key=lambda row: row['descriptor'])
    selected = source_sample()['selectedPublic']
    frame = lp('ultracache-source-manifest-rows-v1') + struct.pack('!I', len(rows))
    for row in rows:
        frame += lp(row['descriptor']) + lp(row['url']) + lp(row['provider']) + struct.pack('!Q', row['occurrences'])
    return dict(version=1, sourceGeneration=selected['publicParent']['generation'],
        manifestIdentity=hashlib.sha256(selected['manifest'].encode()).hexdigest(),
        rowsDigest=hashlib.sha256(frame).hexdigest(), occurrences=sum(row['occurrences'] for row in rows), fragments=rows)


class Row(ctypes.Structure):
    pass
Row._fields_ = [('next', ctypes.POINTER(Row)), ('descriptor', ctypes.c_char * 65),
    ('url', ctypes.c_void_p), ('provider', ctypes.c_void_p), ('occurrences', ctypes.c_uint64)]


class Manifest(ctypes.Structure):
    _fields_ = [('generation', ctypes.c_char * 65), ('manifest', ctypes.c_char * 65),
        ('rows', ctypes.c_char * 65), ('identity', ctypes.c_char * 65),
        ('occurrences', ctypes.c_uint64), ('count', ctypes.c_size_t), ('fragments', ctypes.POINTER(Row))]


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class SourceManifest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        DeliveryEnvelope.setUpClass.__func__(cls)
        pointer = ctypes.POINTER(Manifest)
        cls.lib.delivery_source_manifest_parse.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(pointer)]
        cls.lib.delivery_source_manifest_parse.restype = ctypes.c_int
        cls.lib.delivery_source_manifest_clone.argtypes = [pointer]
        cls.lib.delivery_source_manifest_clone.restype = pointer
        cls.lib.delivery_source_manifest_free.argtypes = [pointer]
        cls.lib.delivery_public_source_parse_manifest_diagnostic.argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_char_p] * 4 + [ctypes.POINTER(SelectionPointer), ctypes.POINTER(ctypes.c_char_p), ctypes.c_uint]
        cls.lib.delivery_public_source_parse_manifest_diagnostic.restype = ctypes.c_int
        cls.lib.delivery_selection_free.argtypes = [SelectionPointer]
        cls.lib.delivery_selection_source_manifest_status.argtypes = [SelectionPointer]
        cls.lib.delivery_selection_source_manifest_status.restype = ctypes.c_int

    tearDownClass = classmethod(DeliveryEnvelope.tearDownClass.__func__)

    def parse(self, value):
        raw = json.dumps(value).encode() if isinstance(value, dict) else value
        result = ctypes.POINTER(Manifest)()
        accepted = self.lib.delivery_source_manifest_parse(raw, len(raw), ctypes.byref(result))
        if not accepted:
            self.assertFalse(result)
            return None
        cloned = self.lib.delivery_source_manifest_clone(result)
        self.assertTrue(cloned)
        self.lib.delivery_source_manifest_free(result)
        try:
            rows = []; row = cloned.contents.fragments
            while row:
                rows.append((ctypes.string_at(row.contents.url).decode(), ctypes.string_at(row.contents.provider).decode(), row.contents.occurrences))
                row = row.contents.next
            return cloned.contents.identity.decode(), rows
        finally:
            self.lib.delivery_source_manifest_free(cloned)

    def selected(self, metadata, version):
        value = source_sample(); s = value['selectedPublic']
        s['occurrences'] = metadata['occurrences']
        s['headers'] = [line.replace('Count: 0', 'Count: ' + str(metadata['occurrences'])) for line in s['headers']]
        s['sourceManifest'] = metadata
        raw = json.dumps(value).encode(); output = SelectionPointer(); reason = ctypes.c_char_p()
        accepted = self.lib.delivery_public_source_parse_manifest_diagnostic(raw, len(raw), b'42', URL.encode(), NATIVE.encode(), WORDPRESS.encode(), ctypes.byref(output), ctypes.byref(reason), version)
        try:
            if not accepted: self.assertFalse(output)
            else:
                self.assertEqual(ctypes.string_at(output.contents.parent.contents.body, output.contents.parent.contents.length), b'<html>EUR20</html>')
            return self.lib.delivery_selection_source_manifest_status(output) if accepted else None
        finally:
            self.lib.delivery_selection_free(output)

    def test_exact_canonical_metadata_ownership_and_explicit_parser_negotiation(self):
        vectors = json.loads((Path(__file__).parent / 'fixtures/source_manifest_v1.json').read_text())['vectors']
        for vector in vectors:
            with self.subTest(shared_vector=vector['name']):
                self.assertIsNotNone(self.parse(vector['expected']))
                self.assertEqual(hashlib.sha256(bytes.fromhex(vector['rowsFrameHex'])).hexdigest(), vector['expected']['rowsDigest'])
        for metadata in (declaration(), declaration((('/index.php?ultracache_esi=source-a', 'synthetic-a', 2), ('/index.php?ultracache_esi=source-b', 'synthetic-b', 1)))):
            identity, rows = self.parse(metadata)
            expected = hashlib.sha256(lp('ultracache-source-manifest-v1') + lp(metadata['manifestIdentity']) + lp(metadata['sourceGeneration']) + lp(metadata['rowsDigest']) + struct.pack('!Q', metadata['occurrences'])).hexdigest()
            self.assertEqual(identity, expected)
            self.assertEqual(sum(row[2] for row in rows), metadata['occurrences'])
            self.assertEqual(self.selected(metadata, 1), 1)
            self.assertIsNone(self.selected(metadata, 0))
            self.assertIsNone(self.selected(metadata, 2))
        for field in ('sourceGeneration', 'manifestIdentity'):
            metadata = declaration(); metadata[field] = 'f' * 64
            self.assertEqual(self.selected(metadata, 1), -1)

    def test_rejects_malformed_rows_counts_hashes_duplicate_keys_and_reuse_fields(self):
        original = declaration((('/index.php?ultracache_esi=source-a', 'synthetic-a', 2), ('/index.php?ultracache_esi=source-b', 'synthetic-b', 1)))
        for field, value in (('version', True), ('version', 2), ('rowsDigest', '0' * 64), ('occurrences', 2), ('cache', {}), ('inputs', {}), ('bodyBase64', ''), ('ttl', 60)):
            item = copy.deepcopy(original); item[field] = value
            with self.subTest(field=field):
                self.assertIsNone(self.parse(item)); self.assertEqual(self.selected(item, 1), -1)
        for field, value in (('descriptor', 'a' * 64), ('url', '//foreign.test/path'), ('provider', 'bad\x01provider'), ('occurrences', 0), ('cache', {})):
            item = copy.deepcopy(original); item['fragments'][0][field] = value
            with self.subTest(row=field): self.assertIsNone(self.parse(item))
        for rows in (list(reversed(original['fragments'])), [original['fragments'][0]] * 2):
            item = copy.deepcopy(original); item['fragments'] = rows; self.assertIsNone(self.parse(item))
        raw = json.dumps(original).replace('"version": 1', '"version": 1, "version": 1')
        self.assertIsNone(self.parse(raw.encode()))
