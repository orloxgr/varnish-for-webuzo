"""Negotiated public ESI grammar, executed by the real portable C parser."""
import base64
import copy
import ctypes
import hashlib
import json
import unittest

from test_inline_selection import InlineSelection, finished
from test_public_selection import CC, SelectionPointer, NATIVE, WORDPRESS, URL
from test_guest_envelope import GUEST, EPOCH
from test_delivery_envelope import DocumentPointer

CHILD = '/?ultracache_esi=cHVibGlj.'+'a'*64


def sample():
    value = finished()
    payload = value['inlineSelection']
    guest = payload.pop('guestPublic')
    body = ('<html>[<esi:include src="'+CHILD+'" />][<esi:include src="'+CHILD+'" />]</html>').encode()
    guest['publicParent'].update(bodyBase64=base64.b64encode(body).decode(), generation=hashlib.sha256(body).hexdigest())
    guest['publicIncludes'] = [dict(url=CHILD, occurrences=2)]
    guest['resolvedOccurrences'] = 2
    payload['guestComposition'] = guest
    return value


@unittest.skipUnless(CC, 'C compiler required; skip is not acceptance')
class GuestComposition(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        InlineSelection.setUpClass.__func__(cls)
        cls.lib.delivery_inline_selection_parse_extended.argtypes = cls.lib.delivery_inline_selection_parse.argtypes+[ctypes.c_uint]
        cls.lib.delivery_inline_selection_parse_extended.restype = ctypes.c_int
        cls.lib.delivery_guest_composition_parse_diagnostic.argtypes = [ctypes.c_void_p,ctypes.c_size_t]+[ctypes.c_char_p]*7+[
            ctypes.POINTER(SelectionPointer),ctypes.POINTER(ctypes.c_char_p)]
        cls.lib.delivery_guest_composition_parse_diagnostic.restype = ctypes.c_int

    tearDownClass = classmethod(InlineSelection.tearDownClass.__func__)

    def parse(self, value, negotiated=True, standalone=False, original_url=URL):
        raw = json.dumps(value).encode()
        source = SelectionPointer(); selected = SelectionPointer(); document = DocumentPointer(); reason = ctypes.c_char_p()
        try:
            bindings = [b'42',original_url.encode(),NATIVE.encode(),WORDPRESS.encode(),GUEST.encode(),EPOCH.encode(),b'/']
            if standalone:
                ok = self.lib.delivery_guest_composition_parse_diagnostic(raw,len(raw),*bindings,ctypes.byref(selected),ctypes.byref(reason))
            else:
                ok = self.lib.delivery_inline_selection_parse_extended(raw,len(raw),*bindings,ctypes.byref(source),
                    ctypes.byref(selected),ctypes.byref(document),ctypes.byref(reason),int(negotiated))
            if not ok:
                self.assertFalse(source); self.assertFalse(selected); self.assertFalse(document)
                return None
            parent = selected.contents.parent.contents
            return dict(guest=selected.contents.guest,ttl=parent.fresh_remaining,
                        body=ctypes.string_at(parent.body,parent.length))
        finally:
            self.lib.delivery_selection_free(source); self.lib.delivery_selection_free(selected)
            self.lib.delivery_private_document_free(document)

    def test_negotiated_inline_and_standalone_preserve_exact_public_boundaries(self):
        value = sample()
        self.assertEqual(self.parse(value)['ttl'],1234)
        self.assertIn(b'<esi:include',self.parse(value)['body'])
        self.assertIsNone(self.parse(value,negotiated=False))
        guest = value['inlineSelection']['guestComposition']
        standalone = {k:v for k,v in value.items() if k != 'inlineSelection'}
        standalone['guestComposition'] = guest
        self.assertEqual(self.parse(standalone,standalone=True)['guest'],1)
        # Existing complete and ephemeral branches still retain their meanings.
        self.assertIsNotNone(self.parse(finished(),negotiated=False))

    def test_retained_urls_counts_and_directives_are_exhaustive_and_not_private(self):
        original = sample()
        mutations = []
        value = copy.deepcopy(original);value['inlineSelection']['guestComposition']['publicIncludes'][0]['occurrences']=1;mutations.append(value)
        value = copy.deepcopy(original);value['inlineSelection']['guestComposition']['publicIncludes'].append(dict(url=CHILD,occurrences=2));mutations.append(value)
        for bad in ('https://example.test/?ultracache_esi=x','//example.test/x',CHILD+'&esi_scope=private',CHILD+'&esi_identity=wordpress','/?ultracache_esi=unsigned'):
            value = copy.deepcopy(original);value['inlineSelection']['guestComposition']['publicIncludes'][0]['url']=bad;mutations.append(value)
        for replacement in ('<esi:include src="'+CHILD+'" onerror="continue" />','<esi:remove>hidden</esi:remove>', '<esi:include src="/?ultracache_esi=other" />','<esi:include src="'+CHILD+'\x00hidden" />'):
            value = copy.deepcopy(original);parent=value['inlineSelection']['guestComposition']['publicParent']
            body=replacement.encode();parent.update(bodyBase64=base64.b64encode(body).decode(),generation=hashlib.sha256(body).hexdigest());mutations.append(value)
        for value in mutations:
            self.assertIsNone(self.parse(value))


if __name__ == '__main__':
    unittest.main()
