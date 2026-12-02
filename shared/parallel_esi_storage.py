"""Publish verified optional code where the existing cache identity can read it.

Private build receipts and compatibility evidence stay with the native owner.
Only the immutable DSO and required license are published, never credentials.
The caller supplies its addon-owned runtime directory and existing path checker.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets

HEX = re.compile('[0-9a-f]{64}')
NOTICE_SHA = 'afa17e49cefe460b805ca24fac491e530d840f97c705abdb0b0cd27f9f4fd233'


def _write(path, raw):
    with path.open('xb') as output:
        os.fchmod(output.fileno(),0o644)
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def _sync_directory(path):
    descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(descriptor)
    finally:os.close(descriptor)


def runtime_module(module, runtime_root, *, trusted, publish=False):
    result = dict(module)
    if module.get('available') is not True:
        return result
    build_id, expected = module.get('buildIdentity'), module.get('moduleSha256')
    if any(not isinstance(value, str) or not HEX.fullmatch(value) for value in (build_id, expected)):
        raise ValueError('A verified optional module identity is required')
    runtime_root = Path(runtime_root)
    target = runtime_root/build_id
    library = target/'libvmod_pesi.so'
    if publish and not runtime_root.exists():
        trusted(runtime_root.parent, True)
        runtime_root.mkdir(mode=0o755)
        runtime_root.chmod(0o755)
    if not runtime_root.exists() and not runtime_root.is_symlink():
        result.update(available=False, module=None, reason='Parallel ESI has not been published for the cache service')
        return result
    trusted(runtime_root, True)
    if publish and not target.exists():
        source = Path(module['module'])
        trusted(source)
        trusted(source.parent/'LICENSE')
        raw = source.read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError('The verified optional library changed before publication')
        notice = (source.parent/'LICENSE').read_bytes()
        stage = runtime_root/('.publish-'+secrets.token_hex(16))
        stage.mkdir(mode=0o700)
        try:
            _write(stage/'libvmod_pesi.so',raw)
            _write(stage/'LICENSE',notice)
            stage.chmod(0o755)
            _sync_directory(stage)
            stage.rename(target)
            _sync_directory(runtime_root)
        finally:
            if stage.exists():
                for name in ('libvmod_pesi.so','LICENSE'):
                    path = stage/name
                    if path.exists():path.unlink()
                stage.rmdir()
    if not target.exists() and not target.is_symlink():
        result.update(available=False, module=None, reason='The optional cache-service library is absent')
        return result
    trusted(target, True)
    if not library.exists() and not library.is_symlink():
        result.update(available=False, module=None, reason='The optional cache-service library is absent')
        return result
    trusted(library)
    trusted(target/'LICENSE')
    if hashlib.sha256(library.read_bytes()).hexdigest() != expected:
        raise ValueError('The published optional library differs from its verified build')
    result['module'] = str(library)
    return result


def retire(state_root, runtime_root, *, trusted, assert_unloaded):
    """Remove only proved optional files after the existing caller unloads them.

    The caller holds its normal operation lock. Missing known payload is a
    successful no-op; ownership receipts survive any earlier removal failure.
    No pointer, disk receipt or request-supplied Boolean proves VMOD unloading.
    """
    import parallel_esi as authority
    private, runtime = Path(state_root)/'parallel-esi', Path(runtime_root)
    if (runtime.name != 'parallel-esi' or private == runtime or not callable(assert_unloaded) or
        any(not p.is_absolute() or '..' in p.parts for p in (private,runtime))):
        raise ValueError('Invalid optional ESI retirement roots or native owner')
    report = dict(complete=False, removed=[], already_absent=[], retained=[])
    snapshots = {}
    def present(path):
        return path.exists() or path.is_symlink()
    def check(path, directory=False):
        trusted(path,directory)
        info=path.lstat()
        snapshots[path]=(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_size,info.st_mtime_ns)
    def payload(path, expected):
        if not present(path):
            report['already_absent'].append(str(path));return
        check(path)
        if hashlib.sha256(path.read_bytes()).hexdigest()!=expected:
            raise ValueError('An optional ESI payload differs from its owned receipt')
    def exact(folder, names):
        check(folder,True)
        if {p.name for p in folder.iterdir()}-set(names):
            raise ValueError('Unknown files were retained in an optional ESI directory')
    for root in (private,runtime):
        ancestor=root
        while not present(ancestor):ancestor=ancestor.parent
        trusted(ancestor,True)
    def ownership(receipt, build_id):
        check(receipt);record=json.loads(receipt.read_text())
        if (not isinstance(record,dict) or set(record)!={'schemaVersion','buildIdentity','inputs','moduleSha256','vccSha256'} or
            type(record['schemaVersion']) is not int or record['schemaVersion']!=1 or
            record['buildIdentity']!=build_id or not isinstance(record['inputs'],dict) or
            authority.identity(record['inputs'])!=build_id or
            any(not isinstance(record[k],str) or not HEX.fullmatch(record[k]) for k in ('moduleSha256','vccSha256'))):
            raise ValueError('Invalid optional ESI ownership receipt')
        inputs=record['inputs']
        fields={'schemaVersion','sources','pesiRevision','runtime','recipe','portabilityPatch',
                'builderSha256','dependencyClosure','vmodIdentity','buildTools','buildEnvironment','compiler'}
        legacy=inputs.get('recipe')=='varnish-9.1-generated-headers-offline-v1'
        if not legacy:fields.add('modulePatch')
        if (set(inputs)!=fields or type(inputs['schemaVersion']) is not int or inputs['schemaVersion']!=1 or
            inputs['sources']!=authority.SOURCES or inputs['pesiRevision']!=authority.PESI_REVISION or
            inputs['portabilityPatch']!=authority.CONFIGURE_PATCHED_SHA or
            (not legacy and (inputs['recipe']!=authority.RECIPE or inputs['modulePatch']!=authority.module_patch()))):
            raise ValueError('Unknown optional ESI build provenance was retained')
        return record
    builds={};witnesses=[];runtime_dirs=[]
    if present(private):
        check(private,True)
        entries={path.name:path for path in private.iterdir()}
        pending={}
        for name,path in entries.items():
            match=re.fullmatch(r'\.([0-9a-f]{64})\.retiring\.json',name)
            if match:pending[match[1]]=path
            elif name not in ('current.json','qualifications') and not HEX.fullmatch(name):
                raise ValueError('Unknown optional ESI state was retained')
        for build_id in sorted({name for name in entries if HEX.fullmatch(name)}|set(pending)):
            folder=private/build_id
            retiring=build_id in pending
            if retiring:
                # The SAME receipt was moved out before rmdir. Only an empty
                # remaining folder is compatible with that finalization step.
                receipt=pending[build_id]
                if present(folder):exact(folder,())
            else:
                exact(folder,('build.json','libvmod_pesi.so','LICENSE'))
                receipt=folder/'build.json'
            record=ownership(receipt,build_id)
            payload(folder/'libvmod_pesi.so',record['moduleSha256'])
            payload(folder/'LICENSE',NOTICE_SHA)
            builds[build_id]=dict(buildIdentity=build_id,moduleSha256=record['moduleSha256'],
                                 paths=[folder/'libvmod_pesi.so'],receipt=receipt,folder=folder,retiring=retiring)
        pointer=private/'current.json'
        if present(pointer):
            check(pointer);selected=json.loads(pointer.read_text())
            if (not isinstance(selected,dict) or set(selected)!={'buildIdentity'} or
                not isinstance(selected['buildIdentity'],str) or selected['buildIdentity'] not in builds or
                builds[selected['buildIdentity']]['retiring']):
                raise ValueError('An unknown optional ESI pointer was retained')
        qroot=private/'qualifications'
        if present(qroot):
            check(qroot,True)
            for path in qroot.iterdir():
                if path.suffix!='.json' or not HEX.fullmatch(path.stem):raise ValueError('Unknown optional ESI evidence was retained')
                check(path);record=json.loads(path.read_text())
                if (not isinstance(record,dict) or set(record)!={'schemaVersion','fingerprint','evidence','identity'} or
                    type(record['schemaVersion']) is not int or record['schemaVersion']!=1 or record['fingerprint']!=path.stem or
                    not authority._evidence_valid(record['evidence']) or
                    record['identity']!=authority.identity({k:v for k,v in record.items() if k!='identity'})):
                    raise ValueError('Invalid optional ESI ownership evidence')
                witnesses.append(path)
    if present(runtime):
        check(runtime,True)
        for folder in runtime.iterdir():
            if folder.name not in builds:raise ValueError('An unproved optional ESI publication was retained')
            if builds[folder.name]['retiring']:
                raise ValueError('An optional ESI publication remains after receipt finalization began')
            exact(folder,('libvmod_pesi.so','LICENSE'))
            build=builds[folder.name]
            payload(folder/'libvmod_pesi.so',build['moduleSha256']);payload(folder/'LICENSE',NOTICE_SHA)
            build['paths'].append(folder/'libvmod_pesi.so');runtime_dirs.append(folder)
    candidates=[]
    for build in builds.values():
        candidates.append(dict(buildIdentity=build['buildIdentity'],moduleSha256=build['moduleSha256'],
                               paths=[str(p) for p in build['paths']],
                               inodes=[snapshots[p][:2] for p in build['paths'] if p in snapshots]))
    if assert_unloaded(tuple(candidates)) is not None:
        raise ValueError('The native retirement owner must assert completion, not return a Boolean')
    def unchanged(path, directory=False):
        trusted(path,directory);info=path.lstat()
        observed=(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_size,info.st_mtime_ns)
        # A directory's size/mtime changes when its own planned files vanish.
        if observed[:5]!=snapshots[path][:5] or (not directory and observed!=snapshots[path]):
            raise ValueError('An owned optional ESI path changed during retirement')
    def remove(path, directory=False):
        if path not in snapshots:return
        unchanged(path,directory)
        path.rmdir() if directory else path.unlink()
        report['removed'].append(str(path))
        _sync_directory(path.parent)
    try:
        remove(private/'current.json')
        for folder in runtime_dirs:
            remove(folder/'libvmod_pesi.so');remove(folder/'LICENSE');remove(folder,True)
        for build in builds.values():
            remove(build['folder']/'libvmod_pesi.so');remove(build['folder']/'LICENSE')
        for path in witnesses:remove(path)
        remove(private/'qualifications',True)
        remove(runtime,True)
        # Preserve the actual proof across rmdir failure or interruption. The
        # root operation lock and trusted private root serialize proof moves.
        # No new record is written and no receiptless orphan is adopted.
        for build in builds.values():
            receipt,folder=build['receipt'],build['folder']
            if not build['retiring']:
                target=private/('.'+build['buildIdentity']+'.retiring.json')
                if present(target):raise ValueError('An existing optional ESI proof was retained')
                unchanged(receipt)
                receipt.rename(target)
                snapshots[target]=snapshots[receipt]
                report.setdefault('relocated',[]).append(dict(source=str(receipt),target=str(target)))
                receipt=target
                _sync_directory(private);_sync_directory(folder)
            remove(folder,True)
            # Also sync on retry when the folder was already absent. Its
            # removal must be durable before the last ownership proof goes.
            _sync_directory(private)
            remove(receipt)
        remove(private,True)
        report['complete']=True
    except (OSError,ValueError) as error:
        report['error']=str(error)
        report['retained']=[str(p) for p in snapshots if present(p)]
    return report
