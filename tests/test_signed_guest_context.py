"""Native structure/binding checks; PHP remains the active-claim authority."""
import base64
import copy
import hashlib
import unittest

from test_guest_composition import GuestComposition, CHILD, sample
from test_public_selection import CC, URL


CONTEXT = 'c3ludGhldGljLWNvbXBhcmlzb24.'+'c'*64
SELECTOR = 'ultracache_part_measure='


def bound_sample(original, child, *, escaped=True):
    value = sample()
    value['originalUrl'] = original
    guest = value['inlineSelection']['guestComposition']
    attribute = child.replace('&', '&amp;') if escaped else child
    include = '[<esi:include src="'+attribute+'" />]'
    body = ('<html>'+include*2+'</html>').encode()
    guest['publicParent'].update(bodyBase64=base64.b64encode(body).decode(),
                                 generation=hashlib.sha256(body).hexdigest())
    guest['publicIncludes'] = [dict(url=child, occurrences=2)]
    return value


@unittest.skipUnless(CC, 'C compiler required; skip is not acceptance')
class SignedGuestContext(unittest.TestCase):
    setUpClass = classmethod(GuestComposition.setUpClass.__func__)
    tearDownClass = classmethod(GuestComposition.tearDownClass.__func__)
    parse = GuestComposition.parse

    def test_exact_context_and_ordinary_compatibility_across_envelopes(self):
        for context in (None, CONTEXT, 'a'*8127+'.'+'c'*64):
            original = URL+('&'+SELECTOR+context if context else '')
            for scope in ('', '&esi_scope=public'):
                child = CHILD+scope+('&'+SELECTOR+context if context else '')
                for escaped in (False, True):
                    value = bound_sample(original, child, escaped=escaped)
                    with self.subTest(context=bool(context), scope=scope, escaped=escaped):
                        parsed = self.parse(value, original_url=original)
                        if not escaped and '&' in child:
                            # Keep the existing escaped-attribute wire grammar.
                            self.assertIsNone(parsed)
                            continue
                        self.assertIsNotNone(parsed)
                        self.assertEqual(parsed['body'], base64.b64decode(
                            value['inlineSelection']['guestComposition']['publicParent']['bodyBase64']))
                        # The trusted expected URL is independent of JSON key order.
                        reordered = dict(reversed(list(value.items())))
                        self.assertIsNotNone(self.parse(reordered, original_url=original))
                        standalone = {k:v for k,v in reordered.items() if k != 'inlineSelection'}
                        standalone['guestComposition'] = value['inlineSelection']['guestComposition']
                        self.assertIsNotNone(self.parse(standalone, standalone=True, original_url=original))

    def test_context_does_not_relax_scope_identity_or_exact_coverage(self):
        original = URL+'&'+SELECTOR+CONTEXT
        child = CHILD+'&esi_scope=public&'+SELECTOR+CONTEXT
        bad_children = [
            CHILD, CHILD+'&esi_scope=public', child+'&extra=1', child+'&'+SELECTOR+CONTEXT,
            child.replace(CONTEXT, CONTEXT[:-1]+'d'), child.replace(CONTEXT, ''),
            child.replace('esi_scope=public', 'esi_scope=private'), child+'&esi_identity=wordpress',
            child.replace(SELECTOR, 'ultracache%5fpart_measure='),
            child.replace(CONTEXT, '%63'+CONTEXT[1:]), child.replace('/?', '/bad\\path?'),
            'https://example.test'+child, '/'+child,
            child.replace('esi_scope=public', 'esi_scope=public&esi_scope=public'),
            CHILD+'&'+SELECTOR+CONTEXT+'&esi_scope=public',
        ]
        for invalid in bad_children:
            with self.subTest(child=invalid):
                self.assertIsNone(self.parse(bound_sample(original, invalid), original_url=original))
        for invalid in (URL, original+'&'+SELECTOR+CONTEXT, URL+'&'+SELECTOR,
                        URL+'&'+SELECTOR+'x', URL+'&'+SELECTOR+'a'*8193,
                        URL+'&ultracache%5fpart_measure='+CONTEXT):
            with self.subTest(parent=invalid):
                self.assertIsNone(self.parse(bound_sample(invalid, child), original_url=invalid))
        value = bound_sample(original, child)
        self.assertIsNone(self.parse(value, original_url=original+'x'))
        for field in ('occurrences', 'url'):
            invalid = copy.deepcopy(value)
            invalid['inlineSelection']['guestComposition']['publicIncludes'][0][field] = (
                1 if field == 'occurrences' else child[:-1]+'d')
            self.assertIsNone(self.parse(invalid, original_url=original))
        invalid = copy.deepcopy(value)
        invalid['inlineSelection']['guestComposition']['publicParent']['generation'] = '0'*64
        self.assertIsNone(self.parse(invalid, original_url=original))
