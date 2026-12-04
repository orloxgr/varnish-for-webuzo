"""Portable C byte-view controls; native lookup/encoding proofs are separate."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CC = shutil.which('cc') or shutil.which('gcc')


@unittest.skipUnless(CC, 'C compiler and zlib development files required; skipped is not qualification')
class PublicView(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory(prefix='uc-public-view-')
        cls.executable = Path(cls.folder.name)/('view.exe' if os.name == 'nt' else 'view')
        result = subprocess.run([CC, '-std=c99', '-Wall', '-Wextra', '-Werror', '-O2',
            '-I'+str(ROOT/'shared/native'), str(ROOT/'tests/native/public-view.c'),
            str(ROOT/'shared/native/delivery_public_inventory.c'), str(ROOT/'shared/native/delivery_public_view.c'),
            '-o', str(cls.executable), '-lz', '-lm'], capture_output=True, text=True)
        if result.returncode:
            cls.folder.cleanup()
            raise AssertionError(result.stdout+result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def run_case(self, name):
        result = subprocess.run([str(self.executable), name], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_identity_exact_body_omission_hash_and_ordered_event(self):
        self.run_case('identity')

    def test_gzip_decoded_bytes_and_trailer_tamper_truncation_refusal(self):
        self.run_case('gzip')
