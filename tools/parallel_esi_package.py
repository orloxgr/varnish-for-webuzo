#!/usr/bin/env python3
"""Deterministically repackage exact private lab artifacts, without activation.

No compiler, VM, network, extraction, installation or witness admission. A pinned
input archive is read through explicit member selectors; unrelated forensic data
is never copied. Verification establishes format/integrity, not provenance trust.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import sys
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'shared'))
import parallel_esi as authority

VERSION = 1
PACKAGE_VERSION = 2
KIND = 'private-lab-exact-parallel-esi'
HEX = re.compile('[0-9a-f]{64}')
COMMIT = re.compile('[0-9a-f]{40}')
PESI_LICENSE_SHA = 'afa17e49cefe460b805ca24fac491e530d840f97c705abdb0b0cd27f9f4fd233'
INPUT = {
    'cookie': 'qualified-native/cookie/libvmod_cookie_handoff.so',
    'cookie_receipt': 'qualified-native/cookie/cookie_handoff.build.json',
    'pesi': 'qualified-native/pesi/libvmod_pesi.so',
    'pesi_license': 'qualified-native/pesi/LICENSE',
}
PAYLOAD = frozenset((
    'lib/libvmod_cookie_handoff.so', 'lib/libvmod_pesi.so',
    'licenses/addon-GPL.txt', 'licenses/pesi-BSD.txt',
    'receipts/cookie-build.json', 'receipts/pesi-build.json',
    'receipts/qualification.json', 'source-attribution.json',
    'patches/serial-error-parity-v1/patch.json',
    'patches/serial-error-parity-v1/pesi.h',
    'patches/serial-error-parity-v1/vdp_pesi.c',
))
PRIVATE_PATH = re.compile(r'(?i)(?:/(?:home|root|Users)/|(?<![A-Za-z0-9])[A-Z]:[\\/]|-----BEGIN .*PRIVATE KEY-----)')


class PackageError(ValueError):
    pass


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                       allow_nan=False)+'\n').encode()


def keys(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected):
        raise PackageError('Unexpected metadata schema')


def digest(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        raise PackageError('Expected a SHA-256 identity')


def public_strings(value):
    if isinstance(value, dict):
        for key, item in value.items(): public_strings(key); public_strings(item)
    elif isinstance(value, list):
        for item in value: public_strings(item)
    elif isinstance(value, str) and PRIVATE_PATH.search(value):
        raise PackageError('Private paths or key material are not receipt metadata')


def object_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value: raise PackageError('Duplicate JSON member')
        value[key] = item
    return value


def parse(raw):
    try:
        return json.loads(raw, object_pairs_hook=object_pairs,
                          parse_constant=lambda value: (_ for _ in ()).throw(PackageError('Non-finite JSON value')))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise PackageError('Invalid JSON metadata') from error


def member_name(name):
    if (not isinstance(name, str) or not name or '\\' in name or ':' in name or '\x00' in name or
        PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts or
        str(PurePosixPath(name)) != name):
        raise PackageError('Noncanonical archive member')


def qualification(record):
    keys(record, ('schemaVersion', 'fingerprint', 'evidence', 'identity'))
    if type(record['schemaVersion']) is not int or record['schemaVersion'] != VERSION:
        raise PackageError('Unsupported qualification schema')
    digest(record['fingerprint']); digest(record['identity'])
    if (not authority._evidence_valid(record['evidence']) or
        record['identity'] != authority.identity({key:value for key,value in record.items() if key != 'identity'})):
        raise PackageError('Invalid existing qualification record')


def receipts(cookie, pesi):
    keys(cookie, ('signature', 'library', 'fragmentBatchCompression', 'privateReuseEngine'))
    digest(cookie['signature']); digest(cookie['library'])
    compression = cookie['fragmentBatchCompression']
    keys(compression, ('format', 'zlibVersion', 'compileFlags', 'linkFlags'))
    if (compression['format'] != 'deflate-v1' or not isinstance(compression['zlibVersion'], str) or
        not re.fullmatch('[0-9][A-Za-z0-9.+_-]*', compression['zlibVersion']) or
        any(not isinstance(compression[key], list) or
            any(not isinstance(flag, str) for flag in compression[key]) for key in ('compileFlags','linkFlags'))):
        raise PackageError('Invalid existing compression receipt')
    engine = parse((ROOT/'shared/native/engine'/authority.ENGINE_REVISION/'engine.json').read_bytes())
    if cookie['privateReuseEngine'] != engine:
        raise PackageError('The cookie engine receipt differs from the bundled public authority')
    keys(pesi, ('schemaVersion', 'buildIdentity', 'inputs', 'vccSha256', 'moduleSha256'))
    for field in ('buildIdentity','vccSha256','moduleSha256'): digest(pesi[field])
    if type(pesi['schemaVersion']) is not int or pesi['schemaVersion'] != VERSION:
        raise PackageError('Unsupported build receipt schema')
    inputs = pesi['inputs']
    keys(inputs, ('schemaVersion','sources','pesiRevision','runtime','recipe','portabilityPatch',
                 'modulePatch','builderSha256','dependencyClosure','vmodIdentity','buildTools','buildEnvironment','compiler'))
    if (type(inputs['schemaVersion']) is not int or inputs['schemaVersion'] != VERSION or
        inputs['sources'] != authority.SOURCES or inputs['pesiRevision'] != authority.PESI_REVISION or
        inputs['recipe'] != authority.RECIPE or inputs['portabilityPatch'] != authority.CONFIGURE_PATCHED_SHA or
        inputs['modulePatch'] != authority.module_patch() or
        inputs['vmodIdentity'] != 'module-description-build-identity-v1' or
        pesi['buildIdentity'] != authority.identity(inputs)):
        raise PackageError('The existing build identity or source pins do not match')
    for key in ('builderSha256','dependencyClosure','buildEnvironment'): digest(inputs[key])
    tools = inputs['buildTools']
    keys(tools, ('cc','make','autoconf','automake','aclocal','libtoolize','python3','rst2man'))
    for value in tools.values(): digest(value)
    if not isinstance(inputs['compiler'], str) or not inputs['compiler']:
        raise PackageError('Missing compiler attribution')
    runtime = inputs['runtime']
    keys(runtime, ('engineRevision','engineSha256','sdkVersion','sdkHeaders','sdkTools','sdkMacro','engineLayouts','abi'))
    if (runtime['engineRevision'] != authority.ENGINE_REVISION or runtime['sdkVersion'] != '9.1.0' or
        runtime['abi'] != 'Varnish 9.1.0 '+authority.ENGINE_REVISION):
        raise PackageError('The existing runtime ABI is not the pinned qualification target')
    keys(runtime['sdkTools'], ('vmodtool','vsctool'))
    for value in runtime['sdkTools'].values(): digest(value)
    for key in ('engineSha256','sdkHeaders','sdkMacro','engineLayouts'): digest(runtime[key])
    public_strings(cookie); public_strings(pesi)
    return runtime


def elf(raw, abi):
    if (len(raw) < 64 or raw[:7] != b'\x7fELF\x02\x01\x01' or
        struct.unpack_from('<HHI', raw, 16) != (3, 62, 1) or abi.encode() not in raw):
        raise PackageError('Expected the existing x86-64 ELF shared module with its exact ABI')


def patch_payload():
    """Preserve reviewed module modifications separately from upstream sources."""
    authority.module_patch()
    root = ROOT/'shared'/authority.MODULE_PATCH_ROOT
    return {'patches/'+authority.MODULE_PATCH_ID+'/'+name:(root/name).read_bytes()
            for name in ('patch.json',*authority.MODULE_PATCH_FILES.values())}


def payload_valid(payload):
    if set(payload) != PAYLOAD: raise PackageError('Unexpected package payload')
    cookie, pesi, witness, source = (parse(payload[name]) for name in (
        'receipts/cookie-build.json','receipts/pesi-build.json','receipts/qualification.json','source-attribution.json'))
    runtime = receipts(cookie, pesi); qualification(witness)
    keys(source, ('schemaVersion','addon','sourceCommit','engine','pesi','modulePatch','licenses'))
    if (type(source['schemaVersion']) is not int or source['schemaVersion'] != PACKAGE_VERSION or
        source['addon'] not in ('hestia','webuzo') or not isinstance(source['sourceCommit'],str) or
        not COMMIT.fullmatch(source['sourceCommit']) or source['engine'] != authority.SOURCES['engine'] or
        source['pesi'] != dict(authority.SOURCES['pesi'],revision=authority.PESI_REVISION) or
        source['modulePatch'] != pesi['inputs']['modulePatch'] or
        source['licenses'] != {'cookie_handoff':'GPL-3.0-or-later','pesi':'BSD-2-Clause'}):
        raise PackageError('Invalid source attribution')
    if any(payload[name] != raw for name,raw in patch_payload().items()):
        raise PackageError('The package module patch differs from its reviewed provenance')
    for name in ('receipts/cookie-build.json','receipts/pesi-build.json','receipts/qualification.json','source-attribution.json'):
        if payload[name] != canonical(parse(payload[name])): raise PackageError('Noncanonical JSON payload')
    for key, name, expected in (
        ('cookie','lib/libvmod_cookie_handoff.so',cookie['library']),
        ('pesi','lib/libvmod_pesi.so',pesi['moduleSha256'])):
        if sha(payload[name]) != expected: raise PackageError('Existing binary differs from its receipt')
        elf(payload[name], runtime['abi'])
    if cookie['signature'].encode() not in payload['lib/libvmod_cookie_handoff.so']:
        raise PackageError('The cookie module build identity is absent')
    # vmodtool derives a file identity from the VCC declaration; its descriptive
    # build string need not survive literally in the ELF. Preserve vccSha256 and
    # the existing build/DSO receipt rather than inventing another ABI authority.
    if sha(payload['licenses/pesi-BSD.txt']) != PESI_LICENSE_SHA:
        raise PackageError('The pinned BSD notice changed')
    if payload['licenses/addon-GPL.txt'] != (ROOT/'LICENSE').read_bytes().replace(b'\r\n',b'\n'):
        raise PackageError('The addon license changed')
    return cookie, pesi, witness, source


def zip_bytes(payload):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name, raw in sorted(payload.items()):
            member_name(name)
            info = zipfile.ZipInfo(name, (1980,1,1,0,0,0)); info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16; info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, raw)
    return output.getvalue()


def create(artifact_archive, *, archive_sha256, build_member, build_pointer,
           qualification_member, addon, source_commit):
    digest(archive_sha256)
    raw = Path(artifact_archive).read_bytes()
    if sha(raw) != archive_sha256: raise PackageError('Input archive differs from its pinned digest')
    for name in (*INPUT.values(), build_member, qualification_member): member_name(name)
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as archive:
        members = {}
        for item in archive.getmembers():
            member_name(item.name)
            if item.name in members: raise PackageError('Duplicate input member')
            members[item.name] = item
        def read(name):
            item = members.get(name)
            if item is None or not item.isreg(): raise PackageError('Required regular input member is absent')
            return archive.extractfile(item).read()
        cookie = parse(read(INPUT['cookie_receipt']))
        record = parse(read(build_member))
        if build_pointer == '/nativeBuild/pesiReceipt':
            try: pesi = record['nativeBuild']['pesiReceipt']
            except (KeyError,TypeError) as error: raise PackageError('Explicit build selector is absent') from error
        elif build_pointer == '': pesi = record
        else: raise PackageError('Unsupported explicit build selector')
        witness = parse(read(qualification_member))
        payload = {
            'lib/libvmod_cookie_handoff.so': read(INPUT['cookie']),
            'lib/libvmod_pesi.so': read(INPUT['pesi']),
            'licenses/pesi-BSD.txt': read(INPUT['pesi_license']),
            'licenses/addon-GPL.txt': (ROOT/'LICENSE').read_bytes().replace(b'\r\n',b'\n'),
            'receipts/cookie-build.json': canonical(cookie),
            'receipts/pesi-build.json': canonical(pesi),
            'receipts/qualification.json': canonical(witness),
            'source-attribution.json': canonical(dict(schemaVersion=PACKAGE_VERSION,addon=addon,sourceCommit=source_commit,
                engine=authority.SOURCES['engine'],pesi=dict(authority.SOURCES['pesi'],revision=authority.PESI_REVISION),
                modulePatch=authority.module_patch(),
                licenses={'cookie_handoff':'GPL-3.0-or-later','pesi':'BSD-2-Clause'})),
            **patch_payload(),
        }
    payload_valid(payload)
    manifest = dict(schemaVersion=PACKAGE_VERSION,kind=KIND,runtimePermissionGranted=False,publicRelease=False,
        inputArchiveSha256=archive_sha256,sourceCommit=source_commit,addon=addon,
        platform={'class':'ELF64','machine':'x86_64','abi':pesi['inputs']['runtime']['abi']},
        cookieModuleSha256=cookie['library'],pesiModuleSha256=pesi['moduleSha256'],
        pesiBuildIdentity=pesi['buildIdentity'],qualificationFingerprint=witness['fingerprint'],
        pesiModulePatchIdentity=pesi['inputs']['modulePatch']['identity'],
        qualificationIdentity=witness['identity'],
        containsEmbeddedBuildPaths=any(PRIVATE_PATH.search(blob.decode('latin1')) for name,blob in payload.items() if name.startswith('lib/')),
        files={name:{'sha256':sha(blob),'size':len(blob)} for name,blob in sorted(payload.items())})
    manifest['packageIdentity'] = authority.identity(manifest)
    payload['manifest.json'] = canonical(manifest)
    packed = zip_bytes(payload)
    verify(packed, expected_sha256=sha(packed))
    return packed


def verify(raw, *, expected_sha256):
    digest(expected_sha256)
    if sha(raw) != expected_sha256: raise PackageError('Package differs from its externally pinned digest')
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            names = archive.namelist()
            if len(names) != len(set(names)) or set(names) != PAYLOAD | {'manifest.json'}:
                raise PackageError('Unexpected or duplicate package member')
            for item in archive.infolist():
                member_name(item.filename)
                if (item.flag_bits or item.compress_type != zipfile.ZIP_STORED or item.create_system != 3 or
                    item.date_time != (1980,1,1,0,0,0) or item.external_attr != (stat.S_IFREG | 0o644) << 16 or
                    item.extra or item.comment):
                    raise PackageError('Noncanonical or linked package member')
            payload = {name:archive.read(name) for name in names}
    except (zipfile.BadZipFile,RuntimeError) as error:
        raise PackageError('Invalid package archive') from error
    if zip_bytes(payload) != raw: raise PackageError('Noncanonical archive structure')
    manifest_raw = payload.pop('manifest.json'); manifest = parse(manifest_raw)
    keys(manifest, ('schemaVersion','kind','runtimePermissionGranted','publicRelease','inputArchiveSha256',
        'sourceCommit','addon','platform','cookieModuleSha256','pesiModuleSha256','pesiBuildIdentity',
        'pesiModulePatchIdentity','qualificationFingerprint','qualificationIdentity','containsEmbeddedBuildPaths','files','packageIdentity'))
    if (type(manifest['schemaVersion']) is not int or manifest['schemaVersion'] != PACKAGE_VERSION or
        manifest['kind'] != KIND or manifest['runtimePermissionGranted'] is not False or
        manifest['publicRelease'] is not False or type(manifest['containsEmbeddedBuildPaths']) is not bool):
        raise PackageError('This is not a private non-activating package')
    digest(manifest['inputArchiveSha256']); digest(manifest['packageIdentity'])
    if (manifest_raw != canonical(manifest) or manifest['packageIdentity'] != authority.identity(
        {key:value for key,value in manifest.items() if key != 'packageIdentity'}) or
        manifest['files'] != {name:{'sha256':sha(blob),'size':len(blob)} for name,blob in sorted(payload.items())}):
        raise PackageError('Package manifest or payload digests changed')
    cookie,pesi,witness,source = payload_valid(payload)
    expected = dict(sourceCommit=source['sourceCommit'],addon=source['addon'],cookieModuleSha256=cookie['library'],
        pesiModuleSha256=pesi['moduleSha256'],pesiBuildIdentity=pesi['buildIdentity'],
        pesiModulePatchIdentity=pesi['inputs']['modulePatch']['identity'],
        qualificationFingerprint=witness['fingerprint'],qualificationIdentity=witness['identity'],
        platform={'class':'ELF64','machine':'x86_64','abi':pesi['inputs']['runtime']['abi']},
        containsEmbeddedBuildPaths=any(PRIVATE_PATH.search(blob.decode('latin1')) for name,blob in payload.items() if name.startswith('lib/')))
    if any(manifest[key] != value for key,value in expected.items()):
        raise PackageError('Package attribution differs from its existing receipts')
    public_strings(manifest); public_strings(source)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='operation',required=True)
    build = commands.add_parser('build')
    for name in ('artifact-archive','archive-sha256','build-member','qualification-member','source-commit','output'):
        build.add_argument('--'+name,required=True)
    build.add_argument('--build-pointer',choices=('', '/nativeBuild/pesiReceipt'),required=True)
    build.add_argument('--addon',choices=('hestia','webuzo'),required=True)
    check = commands.add_parser('verify');check.add_argument('package',type=Path);check.add_argument('--sha256',required=True)
    args = parser.parse_args()
    try:
        if args.operation == 'build':
            packed = create(args.artifact_archive,archive_sha256=args.archive_sha256,build_member=args.build_member,
                build_pointer=args.build_pointer,qualification_member=args.qualification_member,
                addon=args.addon,source_commit=args.source_commit)
            with os.fdopen(os.open(args.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as output:output.write(packed)
            result = verify(packed,expected_sha256=sha(packed))
        else:
            packed = args.package.read_bytes();result = verify(packed,expected_sha256=args.sha256)
        print(json.dumps({'sha256':sha(packed),'packageIdentity':result['packageIdentity'],'kind':result['kind'],
            'runtimePermissionGranted':False,'publicRelease':False,'containsEmbeddedBuildPaths':result['containsEmbeddedBuildPaths']}))
    except (PackageError,OSError,tarfile.TarError,KeyError,TypeError) as error:
        parser.exit(1,'Private artifact packaging failed; no runtime configuration was changed.\n')


if __name__ == '__main__': main()
