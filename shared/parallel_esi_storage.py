"""Publish verified optional code where the existing cache identity can read it.

Private build receipts and compatibility evidence stay with the native owner.
Only the immutable DSO and required license are published, never credentials.
The caller supplies its addon-owned runtime directory and existing path checker.
"""
import hashlib
import os
from pathlib import Path
import re
import secrets

HEX = re.compile('[0-9a-f]{64}')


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
