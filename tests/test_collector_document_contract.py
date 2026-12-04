"""Actual C wire compatibility for same-render collector documents.

This verifies parser ownership and bytes, not WordPress rendering or native HTTP
assembly. Those require the separate owned application acceptance.
"""
import base64
import copy
import ctypes
import json
import unittest

import test_inline_selection as inline
from test_public_selection import SelectionPointer, NATIVE, WORDPRESS, URL, sample
from test_guest_envelope import GUEST, EPOCH
from test_delivery_envelope import DocumentPointer


@unittest.skipUnless(inline.CC, 'C compiler required; skipped is not acceptance')
class CollectorDocumentContract(unittest.TestCase):
    setUpClass = classmethod(inline.InlineSelection.setUpClass.__func__)
    tearDownClass = classmethod(inline.InlineSelection.tearDownClass.__func__)

    def parse(self, value, personal):
        raw = json.dumps(value).encode()
        first = SelectionPointer(); second = SelectionPointer(); document = DocumentPointer()
        reason = ctypes.c_char_p()
        parse = self.lib.delivery_personal_selection_parse if personal else self.lib.delivery_inline_selection_parse
        parse.argtypes = self.lib.delivery_inline_selection_parse.argtypes + ([ctypes.c_uint] if personal else [])
        parse.restype = ctypes.c_int
        args = [raw, len(raw), b'42', URL.encode(), NATIVE.encode(), WORDPRESS.encode(),
                GUEST.encode(), EPOCH.encode(), b'/', ctypes.byref(first), ctypes.byref(second),
                ctypes.byref(document), ctypes.byref(reason)]
        try:
            accepted = parse(*args, *([1] if personal else []))
            if not accepted:
                self.assertFalse(first); self.assertFalse(second); self.assertFalse(document)
                return None
            self.assertFalse(first); self.assertFalse(second); self.assertTrue(document)
            return (document.contents.status, ctypes.string_at(document.contents.content_type),
                    ctypes.string_at(document.contents.body, document.contents.length))
        finally:
            self.lib.delivery_selection_free(first); self.lib.delivery_selection_free(second)
            self.lib.delivery_private_document_free(document)

    @staticmethod
    def wire(personal):
        body = '<html><body>Visitor-specific output: \u03b1 <output>7</output></body></html>'.encode()
        envelope = 'personalSelection' if personal else 'inlineSelection'
        value = dict(schemaVersion=1, requestId='42', originalUrl=URL)
        value[envelope] = dict(privateDocument=dict(status=201, contentType='text/html; charset=UTF-8',
                                                    bodyBase64=base64.b64encode(body).decode()))
        return value, envelope, body

    def test_complete_document_keeps_its_bytes_status_and_type_in_both_protocols(self):
        for personal in (False, True):
            with self.subTest(original_cookie_protocol=personal):
                value, _, body = self.wire(personal)
                self.assertEqual(self.parse(value, personal), (201, b'text/html; charset=UTF-8', body))

    def test_document_cannot_mix_public_outcomes_or_cross_request_ownership(self):
        for personal in (False, True):
            value, envelope, _ = self.wire(personal)
            for field, replacement in (('requestId', 'another-request'), ('originalUrl', URL+'?other=1')):
                with self.subTest(original_cookie_protocol=personal, field=field):
                    invalid = copy.deepcopy(value); invalid[field] = replacement
                    self.assertIsNone(self.parse(invalid, personal))
            selected = sample()['selectedPublic']
            selected['resolvedPublic'] = inline.projection()
            selected['publicParent']['freshRemaining'] = 0
            public_outcomes = dict(inline.finished()['inlineSelection'], selectedPublic=selected)
            for outcome, public in public_outcomes.items():
                with self.subTest(original_cookie_protocol=personal, mixed_outcome=outcome):
                    invalid = copy.deepcopy(value); invalid[envelope][outcome] = public
                    self.assertIsNone(self.parse(invalid, personal))


if __name__ == '__main__':
    unittest.main()
