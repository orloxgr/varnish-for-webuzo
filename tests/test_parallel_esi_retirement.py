"""Exactly two filesystem-only cases; these do NOT prove native VMOD unloading.

An explicitly allocated root runner supplies an owned disposable POSIX prefix
and actual archived build/DSO/license/evidence bytes. No compiler, daemon, CLI,
panel, network request, or native module is started by this fixture.
"""
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'shared')]
import parallel_esi_storage as storage
import state


def sha(raw):return hashlib.sha256(raw).hexdigest()


@unittest.skipUnless(os.environ.get('SCP_RETIRE_OWNED_ROOT'),'Allocated owned POSIX fixture required')
class FilesystemRetirement(unittest.TestCase):
    def setUp(self):
        self.root=Path(os.environ['SCP_RETIRE_OWNED_ROOT'])
        self.assertEqual(os.geteuid(),0)
        self.assertEqual(self.root.parent,Path('/var/lib'))
        self.assertTrue(self.root.name.startswith('webuzo-pesi-retire-'))
        self.assertEqual(self.root.resolve(),self.root)
        self.assertEqual((self.root/'.owned-retirement').read_text(),self.root.name)
        state.trusted(self.root,True)
        self.case=self.root/self._testMethodName
        self.case.mkdir(mode=0o700)
        self.private=self.case/'state'/'parallel-esi'
        self.runtime=self.case/'config'/'parallel-esi'
        self.private.mkdir(parents=True,mode=0o700)
        self.runtime.mkdir(parents=True,mode=0o755)
        self.inputs=json.loads((self.root/'inputs.json').read_text())
        self.syncs=[];self.callbacks=[]
        self.neighbor=self.case/'unrelated'
        self.neighbor.mkdir(mode=0o750)
        self.write(self.neighbor/'keep.bin',b'fixture-owned unrelated bytes\x00\xff',0o640)
        self.neighbor_before=self.snapshot(self.neighbor)

    def write(self,path,raw,mode=0o600):
        with path.open('xb') as stream:
            os.fchmod(stream.fileno(),mode)
            stream.write(raw);stream.flush();os.fsync(stream.fileno())

    def snapshot(self,root):
        result={}
        for path in [root,*sorted(root.rglob('*'))]:
            info=path.lstat()
            self.assertFalse(stat.S_ISLNK(info.st_mode))
            record=dict(mode=stat.S_IMODE(info.st_mode),uid=info.st_uid,gid=info.st_gid,
                        device=info.st_dev,inode=info.st_ino)
            if path.is_file():record.update(bytes=info.st_size,sha256=sha(path.read_bytes()))
            result[str(path.relative_to(root))]=record
        return result

    def install(self,kind):
        item=self.inputs[kind]
        source=self.root/'inputs'/kind
        raw={name:(source/name).read_bytes() for name in item['files']}
        self.assertEqual({name:sha(data) for name,data in raw.items()},item['files'])
        record=json.loads(raw['build.json']);build=record['buildIdentity']
        self.assertEqual(record['inputs']['recipe'],item['recipe'])
        self.assertEqual(sha(raw['libvmod_pesi.so']),record['moduleSha256'])
        for parent in (self.private,self.runtime):
            folder=parent/build;folder.mkdir(mode=0o700 if parent==self.private else 0o755)
            for name in ('build.json','libvmod_pesi.so','LICENSE') if parent==self.private else ('libvmod_pesi.so','LICENSE'):
                self.write(folder/name,raw[name],0o600 if name=='build.json' else 0o644)
        if kind=='current':
            self.write(self.private/'current.json',raw['current.json'])
            evidence=json.loads(raw['qualification.json'])
            q=self.private/'qualifications';q.mkdir(mode=0o700)
            self.write(q/(evidence['fingerprint']+'.json'),raw['qualification.json'])
        return build

    def retire(self):
        sync_directory=storage._sync_directory
        def sync(path):
            record=dict(directory=str(path.relative_to(self.case)),completed=False)
            self.syncs.append(record)
            sync_directory(path)
            record['completed']=True
        def fixture_unloaded(candidates):
            self.callbacks.append(candidates)
            return None  # Fixture ONLY: never a native unload observation.
        with patch.object(storage,'_sync_directory',side_effect=sync):
            return storage.retire(self.private.parent,self.runtime,
                                  trusted=state.trusted,assert_unloaded=fixture_unloaded)

    def evidence(self,**results):
        self.assertEqual(self.snapshot(self.neighbor),self.neighbor_before)
        self.assertTrue(self.syncs)
        self.assertTrue(all(item['completed'] for item in self.syncs))
        self.write(self.case/'filesystem-evidence.json',json.dumps(dict(
            scope='filesystem-only',fixtureUnloadCallback=True,nativeUnloadProved=False,
            inputFiles=self.inputs,actualDirectoryFsyncs=self.syncs,
            actualCallbacks=self.callbacks,neighborBefore=self.neighbor_before,
            neighborAfter=self.snapshot(self.neighbor),**results),indent=2).encode())

    def test_known_current_historical_cleanup_and_repeat(self):
        current=self.install('current');historical=self.install('historical')
        missing=self.private/historical/'libvmod_pesi.so'
        missing.unlink();storage._sync_directory(missing.parent)
        before=dict(private=self.snapshot(self.private),runtime=self.snapshot(self.runtime))
        first=self.retire()
        self.assertTrue(first['complete'],first)
        self.assertIn(str(missing),first['already_absent'])
        self.assertFalse(self.private.exists());self.assertFalse(self.runtime.exists())
        repeat=self.retire()
        self.assertTrue(repeat['complete'],repeat)
        self.assertEqual(repeat['removed'],[])
        self.assertEqual([len(candidates) for candidates in self.callbacks],[2,0])
        self.evidence(builds=[current,historical],before=before,first=first,repeat=repeat)

    def test_real_rmdir_failure_preserves_proof_and_retries(self):
        build=self.install('current');folder=self.private/build
        original=(folder/'build.json').read_bytes()
        blocker=folder/'.fixture-rmdir-blocker'
        actual_rmdir=Path.rmdir;injected=[];failures=[]
        def rmdir(path):
            if path==folder and not injected:
                self.assertFalse((folder/'build.json').exists())
                proof=self.private/('.'+build+'.retiring.json')
                self.assertEqual(proof.read_bytes(),original)
                self.write(blocker,b'fixture-owned real ENOTEMPTY blocker')
                storage._sync_directory(folder);injected.append(True)
            try:return actual_rmdir(path)
            except OSError as error:
                if path==folder:failures.append(error.errno)
                raise
        with patch.object(Path,'rmdir',rmdir):partial=self.retire()
        self.assertEqual(injected,[True])
        self.assertEqual(failures,[errno.ENOTEMPTY])
        self.assertFalse(partial['complete'],partial)
        proof=self.private/('.'+build+'.retiring.json')
        self.assertEqual(proof.read_bytes(),original)
        self.assertIn(str(proof),partial['retained'])
        partial_state=self.snapshot(self.private)
        unknown=self.private/'unproved-neighbor';unknown.mkdir(mode=0o700)
        self.write(unknown/'keep.bin',b'fixture-owned unproved bytes')
        before_refusal=self.snapshot(self.private)
        with self.assertRaises(ValueError) as refused:self.retire()
        self.assertIn('Unknown optional ESI state was retained',str(refused.exception))
        self.assertEqual(self.snapshot(self.private),before_refusal)
        self.assertEqual(proof.read_bytes(),original)
        self.assertEqual((unknown/'keep.bin').read_bytes(),b'fixture-owned unproved bytes')
        (unknown/'keep.bin').unlink();actual_rmdir(unknown);blocker.unlink()
        storage._sync_directory(folder);storage._sync_directory(self.private)
        retry=self.retire()
        self.assertTrue(retry['complete'],retry)
        self.assertFalse(self.private.exists());self.assertFalse(self.runtime.exists())
        self.assertEqual(len(self.callbacks),2)
        self.evidence(partial=partial,partialState=partial_state,
                      unknownRefusalState=before_refusal,unknownRefusal=str(refused.exception),proofSha256=sha(original),
                      actualRmdirErrnos=failures,retry=retry)


if __name__=='__main__':unittest.main()
