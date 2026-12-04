"""Portable C grammar binding, not native HTTP or application proof."""
import copy
import ctypes
import json
import unittest

from test_inline_selection import InlineSelection, finished, projection
from test_public_selection import CC, SelectionPointer, NATIVE, WORDPRESS, URL, sample
from test_delivery_envelope import DocumentPointer
from test_guest_envelope import GUEST, EPOCH


@unittest.skipUnless(CC,'C compiler required; skipped is not qualification')
class SourceRetentionGrammar(unittest.TestCase):
    setUpClass = classmethod(InlineSelection.setUpClass.__func__)
    tearDownClass = classmethod(InlineSelection.tearDownClass.__func__)

    def value(self):
        selected = sample()['selectedPublic']; selected['resolvedPublic'] = projection()
        return dict(schemaVersion=1,requestId='42',originalUrl=URL,personalSelection=dict(
            selectedPublic=selected,sourcePublic=finished()['inlineSelection']['sourcePublic']))

    def parse(self,value,negotiated):
        raw = json.dumps(value).encode()
        selected = SelectionPointer(); guest = SelectionPointer(); source = SelectionPointer()
        document = DocumentPointer(); reason = ctypes.c_char_p()
        parse = self.lib.delivery_personal_selection_parse_retained
        parse.argtypes = [ctypes.c_void_p,ctypes.c_size_t]+[ctypes.c_char_p]*7+[
            ctypes.POINTER(SelectionPointer),ctypes.POINTER(SelectionPointer),ctypes.POINTER(DocumentPointer),
            ctypes.POINTER(ctypes.c_char_p),ctypes.c_uint,ctypes.POINTER(SelectionPointer),ctypes.c_uint]
        parse.restype = ctypes.c_int
        try:
            ok = parse(raw,len(raw),b'42',URL.encode(),NATIVE.encode(),WORDPRESS.encode(),GUEST.encode(),EPOCH.encode(),
                b'/',ctypes.byref(selected),ctypes.byref(guest),ctypes.byref(document),ctypes.byref(reason),0,
                ctypes.byref(source),int(negotiated))
            if not ok:
                self.assertFalse(selected);self.assertFalse(guest);self.assertFalse(document);self.assertFalse(source)
            return bool(ok)
        finally:
            self.lib.delivery_selection_free(selected);self.lib.delivery_selection_free(guest)
            self.lib.delivery_selection_free(source);self.lib.delivery_private_document_free(document)

    def test_valid_same_source_requires_actual_optional_negotiation(self):
        value = self.value()
        self.assertFalse(self.parse(value,False))
        self.assertTrue(self.parse(value,True))

    def test_foreign_source_occurrence_cannot_attach_to_a_valid_original_owner(self):
        value = copy.deepcopy(self.value())
        value['personalSelection']['sourcePublic']['occurrences'] += 1
        self.assertFalse(self.parse(value,True))
