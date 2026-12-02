"""Offline source checks; no module build, native process or runtime witness."""
import io
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'shared'))
import parallel_esi


@unittest.skipUnless(os.environ.get('PESI_PATCH_SOURCE_ARCHIVE'),'Explicit pinned upstream source archive required')
class OptionalModulePatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = Path(os.environ['PESI_PATCH_SOURCE_ARCHIVE']).read_bytes()
        if parallel_esi.digest(raw) != parallel_esi.SOURCES['pesi']['sha256']:
            raise ValueError('The test source archive is not the pinned upstream input')
        cls.originals = {}
        top = 'libvdp-pesi-'+parallel_esi.PESI_REVISION+'/'
        with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as archive:
            for source in parallel_esi.MODULE_PATCH_FILES:
                member = archive.getmember(top+source)
                if not member.isfile():raise ValueError('Expected an actual upstream source file')
                cls.originals[source] = archive.extractfile(member).read()

    def populate(self, directory):
        for source, raw in self.originals.items():
            path = directory/source
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(raw)

    def test_exact_upstream_replacement_and_idempotence(self):
        patch = parallel_esi.module_patch()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.populate(directory)
            parallel_esi._apply_module_patch(directory,patch)
            replaced = {name:(directory/name).read_bytes() for name in self.originals}
            for name, raw in replaced.items():
                self.assertEqual(parallel_esi.digest(raw),patch['manifest']['files'][name]['patchedSha256'])
                self.assertNotEqual(raw,self.originals[name])
            parallel_esi._apply_module_patch(directory,patch)
            self.assertEqual(replaced,{name:(directory/name).read_bytes() for name in self.originals})

    def test_unknown_second_source_cannot_partially_replace_first(self):
        patch = parallel_esi.module_patch()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.populate(directory)
            second = directory/'src/vdp_pesi.c'
            second.write_bytes(second.read_bytes()+b'\n/* Altered source rejection fixture. */\n')
            before = {name:(directory/name).read_bytes() for name in self.originals}
            with self.assertRaises(ValueError):
                parallel_esi._apply_module_patch(directory,patch)
            self.assertEqual(before,{name:(directory/name).read_bytes() for name in self.originals})


if __name__ == '__main__':unittest.main()
