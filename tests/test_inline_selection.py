"""Additive original-route wire grammar, using the actual portable C parser."""
import copy
import ctypes
import json
import unittest

from test_public_selection import CC, PublicSelection, SelectionPointer, NATIVE, WORDPRESS, URL, sample
from test_guest_envelope import sample as guest_sample, GUEST, EPOCH
from test_delivery_envelope import DocumentPointer


def projection():
    return dict(version=1, bucket='html', locale='en_US', language='en', cookieValues=[])


def finished():
    source = sample()['selectedPublic']
    source.pop('cookieUpdates'); source.pop('renderedFragments')
    source['publicSource'] = dict(version=1, role='parent-v1')
    source['resolvedPublic'] = projection()
    guest = guest_sample()['guestPublic']
    guest.update(sourceManifest=source['manifest'], sourceGeneration=source['publicParent']['generation'],
                 resolvedPublic=projection())
    return dict(schemaVersion=1, requestId='42', originalUrl=URL,
                inlineSelection=dict(sourcePublic=source, guestPublic=guest))


@unittest.skipUnless(CC, 'C compiler required; skip is not acceptance')
class InlineSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        PublicSelection.setUpClass.__func__(cls)
        cls.lib.delivery_inline_selection_parse.argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_char_p]*7 + [
            ctypes.POINTER(SelectionPointer), ctypes.POINTER(SelectionPointer), ctypes.POINTER(DocumentPointer),
            ctypes.POINTER(ctypes.c_char_p)]
        cls.lib.delivery_inline_selection_parse.restype = ctypes.c_int

    tearDownClass = classmethod(PublicSelection.tearDownClass.__func__)

    def parse(self, value):
        raw = json.dumps(value).encode()
        source = SelectionPointer(); selected = SelectionPointer(); document = DocumentPointer()
        reason = ctypes.c_char_p()
        try:
            ok = self.lib.delivery_inline_selection_parse(raw, len(raw), b'42', URL.encode(),
                NATIVE.encode(), WORDPRESS.encode(), GUEST.encode(), EPOCH.encode(), b'/',
                ctypes.byref(source), ctypes.byref(selected), ctypes.byref(document), ctypes.byref(reason))
            if not ok:
                self.assertFalse(source); self.assertFalse(selected); self.assertFalse(document)
                return None
            if document:
                return dict(private=ctypes.string_at(document.contents.body, document.contents.length))
            return dict(source=bool(source), guest=selected.contents.guest,
                        ttl=selected.contents.parent.contents.fresh_remaining)
        finally:
            self.lib.delivery_selection_free(source); self.lib.delivery_selection_free(selected)
            self.lib.delivery_private_document_free(document)

    def test_finished_guest_requires_its_exact_original_source_generation(self):
        value = finished()
        self.assertEqual(self.parse(value), dict(source=True, guest=1, ttl=1234))
        value['inlineSelection']['guestPublic']['sourceGeneration'] = '0'*64
        self.assertIsNone(self.parse(value))

    def test_preparing_parent_requires_zero_freshness_and_cannot_mix_private_outcomes(self):
        parent = sample()['selectedPublic']; parent['resolvedPublic'] = projection()
        parent['publicParent']['freshRemaining'] = 0
        value = dict(schemaVersion=1, requestId='42', originalUrl=URL, inlineSelection=dict(selectedPublic=parent))
        self.assertEqual(self.parse(value), dict(source=False, guest=0, ttl=0))
        nonzero = copy.deepcopy(value)
        nonzero['inlineSelection']['selectedPublic']['publicParent']['freshRemaining'] = 1
        self.assertIsNone(self.parse(nonzero))
        value['inlineSelection'] = dict(privateDocument=dict(status=200, contentType='text/html', bodyBase64='cHJpdmF0ZQ=='))
        self.assertEqual(self.parse(value), dict(private=b'private'))


if __name__ == '__main__':
    unittest.main()
