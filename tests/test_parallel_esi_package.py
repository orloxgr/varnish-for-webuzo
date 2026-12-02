"""Two offline scenarios against explicitly supplied private qualified artifacts.

No synthetic runtime witness, native process, compiler, VM or activation. Set
PESI_PACKAGE_INPUTS to a private JSON file containing create() keyword arguments.
That file and the actual binaries must remain outside the public repository.
"""
import copy
import io
import json
import os
from pathlib import Path
import stat
import sys
import unittest
import zipfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import parallel_esi_package as package


@unittest.skipUnless(os.environ.get('PESI_PACKAGE_INPUTS'),'Explicit private artifact inputs required')
class OfflineQualifiedPackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs=json.loads(Path(os.environ['PESI_PACKAGE_INPUTS']).read_text())
        names = (
            'shared/parallel_esi.py','shared/parallel_esi_projection.py','shared/parallel_esi_storage.py',
            'shared/parallel_esi_vcl.py','shared/native_build.py','shared/native/cookie_handoff.c',
            'shared/native/cookie_handoff.vcc','shared/native/parallel_esi.c')
        names += tuple('shared/'+package.authority.MODULE_PATCH_ROOT+'/'+name
                       for name in ('patch.json',*package.authority.MODULE_PATCH_FILES.values()))
        cls.frozen={name:package.sha((ROOT/name).read_bytes()) for name in names}
    def test_exact_bytes_and_deterministic_roundtrip(self):
        first=package.create(**self.inputs);second=package.create(**self.inputs)
        self.assertEqual(package.sha(first),package.sha(second));self.assertEqual(first,second)
        result=package.verify(first,expected_sha256=package.sha(first))
        self.assertFalse(result['runtimePermissionGranted']);self.assertFalse(result['publicRelease'])
        with zipfile.ZipFile(io.BytesIO(first)) as archive:
            self.assertEqual(archive.namelist(),sorted(archive.namelist()))
            self.assertEqual(package.sha(archive.read('lib/libvmod_cookie_handoff.so')),result['cookieModuleSha256'])
            self.assertEqual(package.sha(archive.read('lib/libvmod_pesi.so')),result['pesiModuleSha256'])
            self.assertEqual(set(archive.namelist()),package.PAYLOAD|{'manifest.json'})
        self.assertEqual(self.frozen,{name:package.sha((ROOT/name).read_bytes()) for name in self.frozen})
        output=os.environ.get('PESI_PACKAGE_OUTPUT')
        if output:
            target=Path(output)
            with target.open('xb') as stream:stream.write(first)
            target.with_suffix(target.suffix+'.sha256').write_text(package.sha(first)+'\n')
    def test_reject_altered_payload_receipt_and_unsafe_members(self):
        good=package.create(**self.inputs)
        with self.assertRaises(package.PackageError):package.verify(good,expected_sha256='0'*64)
        with zipfile.ZipFile(io.BytesIO(good)) as archive:
            payload={name:archive.read(name) for name in archive.namelist()}
        changed=dict(payload);blob=bytearray(changed['lib/libvmod_pesi.so']);blob[-1]^=1
        changed['lib/libvmod_pesi.so']=bytes(blob)
        tampered=package.zip_bytes(changed)
        with self.assertRaises(package.PackageError):package.verify(tampered,expected_sha256=package.sha(tampered))
        # Recompute the outer manifest to ensure the actual frozen qualification
        # owner rejects a failed witness, rather than only testing ZIP checksums.
        changed=dict(payload);witness=package.parse(changed['receipts/qualification.json'])
        witness['evidence']['scenarioResults'][0]['passed']=False
        witness['identity']=package.authority.identity({k:v for k,v in witness.items() if k!='identity'})
        changed['receipts/qualification.json']=package.canonical(witness)
        manifest=package.parse(changed.pop('manifest.json'))
        manifest['qualificationIdentity']=witness['identity']
        manifest['files']={name:{'sha256':package.sha(raw),'size':len(raw)} for name,raw in sorted(changed.items())}
        manifest['packageIdentity']=package.authority.identity({k:v for k,v in manifest.items() if k!='packageIdentity'})
        changed['manifest.json']=package.canonical(manifest);tampered=package.zip_bytes(changed)
        with self.assertRaises(package.PackageError):package.verify(tampered,expected_sha256=package.sha(tampered))
        for kind in ('traversal','extra','duplicate','symlink'):
            with self.subTest(kind=kind):
                target=io.BytesIO()
                with zipfile.ZipFile(target,'w',compression=zipfile.ZIP_STORED) as archive:
                    for name,raw in sorted(payload.items()):
                        info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.create_system=3
                        info.external_attr=(stat.S_IFREG|0o644)<<16
                        if kind=='symlink' and name=='lib/libvmod_pesi.so':info.external_attr=(stat.S_IFLNK|0o777)<<16
                        archive.writestr(info,raw)
                    if kind!='symlink':
                        name={'traversal':'../escaped.so','extra':'unrequested.txt','duplicate':'manifest.json'}[kind]
                        info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.create_system=3;info.external_attr=(stat.S_IFREG|0o644)<<16
                        archive.writestr(info,b'synthetic rejection fixture')
                raw=target.getvalue()
                with self.assertRaises(package.PackageError):package.verify(raw,expected_sha256=package.sha(raw))


if __name__=='__main__':unittest.main()
