"""Compile actual URL/context helpers without the full parser's zlib dependency.

These function checks do not qualify JSON parsing or a native HTTP lifecycle.
"""
import ctypes
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CC = shlex.split(os.environ['CC']) if os.environ.get('CC') else (
    [shutil.which('cc') or shutil.which('gcc')] if shutil.which('cc') or shutil.which('gcc') else [])
CONTEXT = 'c3ludGhldGljLWNvbXBhcmlzb24.' + 'c'*64
SELECTOR = 'ultracache_part_measure='
CHILD = '/shop/?ultracache_esi=cHVibGlj.' + 'a'*64


def definition(source, signature):
    start = source.index(signature)
    return source[start:source.index('\n}', start) + 2]


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class SignedGuestContextUrl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        envelope = (ROOT / 'shared/native/delivery_envelope.c').read_text(encoding='utf-8')
        selection = (ROOT / 'shared/native/delivery_selection.c').read_text(encoding='utf-8')
        composition = (ROOT / 'shared/native/delivery_guest_composition.c').read_text(encoding='utf-8')
        source = '#include <ctype.h>\n#include <stddef.h>\n#include <string.h>\n'
        source += definition(envelope, 'int delivery_relative(') + '\n'
        source += definition(selection, 'int delivery_selection_scope_valid(') + '\n'
        source += definition(selection, 'int delivery_selection_scope_matches(') + '\n'
        source += composition[:composition.index('static int composition_includes(')]
        source += '\nint test_url(const char *url, const char *scope, const char *original) {\n'
        source += '    return composition_url(url,scope,original);\n}\n'
        cls.folder = tempfile.TemporaryDirectory(prefix='uc-comparison-url-')
        cls.addClassCleanup(cls.folder.cleanup)
        file = Path(cls.folder.name) / 'context.c'
        library = Path(cls.folder.name) / ('context.dll' if os.name == 'nt' else 'context.so')
        file.write_text(source, encoding='utf-8')
        flags = ['-std=c99', '-Wall', '-Wextra', '-Werror', '-shared']
        if os.name != 'nt':
            flags.append('-fPIC')
        subprocess.run([*CC, *flags, str(file), '-o', str(library)], check=True)
        cls.lib = ctypes.CDLL(str(library))
        cls.lib.test_url.argtypes = [ctypes.c_char_p]*3
        cls.lib.test_url.restype = ctypes.c_int
        if os.name == 'nt':
            import _ctypes
            cls.addClassCleanup(_ctypes.FreeLibrary, cls.lib._handle)

    def accepted(self, child, original, scope='/shop/'):
        return bool(self.lib.test_url(child.encode(), scope.encode(),
                                     original.encode() if original is not None else None))

    def test_exact_context_and_ordinary_scope(self):
        for context in (None, CONTEXT, 'a'*8127 + '.' + 'c'*64):
            original = '/shop/?ref=kept' + ('&'+SELECTOR+context if context else '')
            for scope in ('', '&esi_scope=public'):
                child = CHILD+scope + ('&'+SELECTOR+context if context else '')
                with self.subTest(context_length=len(context or ''), public_scope=scope):
                    self.assertTrue(self.accepted(child, original))
                    self.assertTrue(self.accepted(child, original+'&other=kept'))
                    if context:
                        self.assertTrue(self.accepted(child, '/shop/?'+SELECTOR+context+'&ref=kept'))
        # Native accepts opaque descriptor structure; PHP owns its signature
        # and active-claim verification, independently of this URL helper.
        self.assertTrue(self.accepted(CHILD.replace('cHVibGlj.', 'otherPayload.'), '/shop/'))

    def test_foreign_missing_duplicate_and_noncanonical_context_are_refused(self):
        original = '/shop/?'+SELECTOR+CONTEXT
        child = CHILD+'&esi_scope=public&'+SELECTOR+CONTEXT
        bad_children = (
            CHILD, CHILD+'&esi_scope=public', child+'&extra=1', child+'&'+SELECTOR+CONTEXT,
            child[:-1]+'d', child.replace('esi_scope=public', 'esi_scope=private'),
            child.replace('esi_scope=public', 'esi_scope=public&esi_scope=public'),
            child.replace(SELECTOR, 'ultracache%5fpart_measure='),
            CHILD+'&'+SELECTOR+CONTEXT+'&esi_scope=public',
            child.replace('/shop/', '/shopper/'), 'https://example.test'+child,
            '/'+child, child.replace('cHVibGlj.', 'bad=.'),
        )
        for value in bad_children:
            with self.subTest(child=value):
                self.assertFalse(self.accepted(value, original))
        for value in (None, '/shop/', original+'x', original+'&'+SELECTOR+CONTEXT,
                      '/shop/?'+SELECTOR, '/shop/?'+SELECTOR+'x',
                      '/shop/?ultracache%5fpart_measure='+CONTEXT):
            with self.subTest(original=value):
                self.assertFalse(self.accepted(child, value))
        too_long = 'a'*8128 + '.' + 'c'*64
        self.assertFalse(self.accepted(CHILD+'&'+SELECTOR+too_long, '/shop/?'+SELECTOR+too_long))
