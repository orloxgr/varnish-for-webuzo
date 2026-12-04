"""Portable C state/lifecycle proof; no native lookup or execution qualification."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CC = shutil.which('cc') or shutil.which('gcc')


@unittest.skipUnless(CC, 'C compiler required; a skip is not qualification')
class PublicInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory(prefix='uc-public-inventory-')
        cls.executable = Path(cls.folder.name)/('inventory.exe' if os.name == 'nt' else 'inventory')
        result = subprocess.run([CC, '-std=c99', '-Wall', '-Wextra', '-Werror', '-O2',
            '-I'+str(ROOT/'shared/native'), str(ROOT/'tests/native/public-inventory.c'),
            str(ROOT/'shared/native/delivery_public_inventory.c'), '-o', str(cls.executable), '-lm'],
            capture_output=True, text=True)
        if result.returncode:
            cls.folder.cleanup()
            raise AssertionError(result.stdout+result.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def run_case(self, name):
        result = subprocess.run([str(self.executable), name], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_exact_repeated_nested_occurrences_have_completion_order_independent_context(self):
        self.run_case('tree')

    def test_missing_revoked_expired_and_malformed_acquisition_closes_owned_pins(self):
        self.run_case('lifecycle')
