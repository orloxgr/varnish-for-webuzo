"""Portable owned COPY program; no native, WordPress or browser claim."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
CC=shutil.which('cc') or shutil.which('gcc')

@unittest.skipUnless(CC,'C compiler required; a skip is not qualification')
class CopyProgram(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder=tempfile.TemporaryDirectory(prefix='uc-copy-program-')
        cls.executable=Path(cls.folder.name)/('copy.exe' if os.name=='nt' else 'copy')
        result=subprocess.run([CC,'-std=c99','-Wall','-Wextra','-Werror','-O2',
            '-I'+str(ROOT/'shared/native'),str(ROOT/'tests/native/copy-program.c'),
            str(ROOT/'shared/native/delivery_copy_program.c'),'-o',str(cls.executable)],capture_output=True,text=True)
        if result.returncode:
            cls.folder.cleanup();raise AssertionError(result.stdout+result.stderr)
    @classmethod
    def tearDownClass(cls):cls.folder.cleanup()
    def run_case(self,name):
        result=subprocess.run([str(self.executable),name],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
    def test_exact_owned_public_private_span_order_and_sink_failure(self):self.run_case('compose')
    def test_invalid_span_and_changed_body_generation_context_refuse_before_output(self):self.run_case('tamper')
