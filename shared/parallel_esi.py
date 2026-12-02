"""Optional, offline pESI builds and exact qualification identities.

This module never installs an engine, fetches sources, edits panel files or
changes an active VCL. Its caller owns the existing transaction and path checks.
Build availability is deliberately separate from a qualified configuration.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

VERSION = 1
ENGINE_REVISION = 'ffd36e9db9a1ec2bf6637deda180a87d40a13d0f'
PESI_REVISION = '5125576556da4cb2f9a0be68bafdd003a877aecc'
CONFIGURE_ORIGINAL_SHA = 'c3fe2dcd86ecfe5ec92924fa73a0d9da1ed1260be0d6445ee6b1e42db08cdb52'
CONFIGURE_PATCHED_SHA = '2e36574b3587f58688bf823a94ecb2190e0281913d447d003c3d2ff4eef48858'
RECIPE = 'varnish-9.1-generated-headers-serial-error-parity-v2'
MODULE_PATCH_ROOT = 'native/pesi-patches/serial-error-parity-v1'
MODULE_PATCH_ID = 'serial-error-parity-v1'
MODULE_PATCH_SHA = 'c4d07e49f3956a3efd120bb22858d0ac0f95b0718d514f4693b52c79b633f053'
MODULE_PATCH_FILES = {'src/pesi.h': 'pesi.h', 'src/vdp_pesi.c': 'vdp_pesi.c'}
COUNTER_INPUT_SHA = 'c958384b6cc3ee12b4a9d6375615bbe0beaa0932799d8205ae664a758cba0b5b'
COUNTER_TOOL_SHA = 'a3cb3172158eda97ddff28fa1074d92f20b5b464085e238b2defde4e1a63fffa'
COUNTER_HEADER_SHA = '1e875f4479e5cc10820686bbfc00277590a5ed05a1850cc5fe593b52d5753158'
SOURCES = {
    'engine': {
        'name': 'varnish-9.1.0.tar.gz',
        'sha256': 'fe615fa024c801d12928e7eea0e822ba93ab625a585841143c36ae02d5bcc37a',
        'url': 'https://github.com/varnish/varnish/releases/download/varnish-9.1.0/varnish-9.1.0.tar.gz',
    },
    'pesi': {
        'name': 'libvdp-pesi-'+PESI_REVISION+'.tar.gz',
        'sha256': 'f2fafd8e4463360ff9335c029ca8ffebc47495af4ee83f5a3cc27470be90746b',
        'url': 'https://gitlab.com/uplex/varnish/libvdp-pesi/-/archive/'+PESI_REVISION+'/libvdp-pesi-'+PESI_REVISION+'.tar.gz',
    },
}
HEX = re.compile(r'[0-9a-f]{64}')
SCENARIOS = frozenset(('parallel-public-siblings-v1', 'prepared-private-owners-v1'))


def digest(value):
    return hashlib.sha256(value).hexdigest()


def identity(value):
    return digest(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode())


def source_identity():
    root = Path(__file__).parent
    result = {name:digest((root/name).read_bytes().replace(b'\r\n', b'\n'))
              for name in ('parallel_esi.py', 'parallel_esi_vcl.py') if (root/name).is_file()}
    patch, assets = _module_patch_assets()
    result[MODULE_PATCH_ROOT+'/patch.json'] = patch['manifestSha256']
    result.update({MODULE_PATCH_ROOT+'/'+name:digest(raw) for name,raw in assets.items()})
    return result


def _module_patch_assets():
    """Verify the one bundled optional-module patch, without changing sources."""
    root = Path(__file__).parent/MODULE_PATCH_ROOT
    paths = [root/'patch.json', *(root/name for name in MODULE_PATCH_FILES.values())]
    if root.is_symlink() or any(path.is_symlink() or not path.is_file() for path in paths):
        raise ValueError('The pinned optional-module patch is missing or linked')
    raw = paths[0].read_bytes()
    if digest(raw) != MODULE_PATCH_SHA:
        raise ValueError('The pinned optional-module patch manifest changed')
    manifest = json.loads(raw)
    if (not isinstance(manifest, dict) or
        set(manifest) != {'schemaVersion','targetRevision','patchId','license','upstream','files'} or
        type(manifest['schemaVersion']) is not int or manifest['schemaVersion'] != VERSION or
        manifest['targetRevision'] != PESI_REVISION or manifest['patchId'] != MODULE_PATCH_ID or
        manifest['license'] != 'BSD-2-Clause' or
        manifest['upstream'] != 'https://gitlab.com/uplex/varnish/libvdp-pesi' or
        raw != (json.dumps(manifest,sort_keys=True,separators=(',', ':'),ensure_ascii=True)+'\n').encode() or
        not isinstance(manifest['files'], dict) or set(manifest['files']) != set(MODULE_PATCH_FILES)):
        raise ValueError('Invalid pinned optional-module patch schema')
    assets = {}
    for source, name in MODULE_PATCH_FILES.items():
        row = manifest['files'][source]
        if (not isinstance(row, dict) or set(row) != {'asset','originalSha256','patchedSha256'} or
            row['asset'] != name or any(not isinstance(row[key], str) or not HEX.fullmatch(row[key])
                                      for key in ('originalSha256','patchedSha256'))):
            raise ValueError('Invalid pinned optional-module patch file')
        payload = (root/name).read_bytes()
        if digest(payload) != row['patchedSha256']:
            raise ValueError('A pinned optional-module replacement changed')
        assets[name] = payload
    return dict(manifest=manifest,manifestSha256=MODULE_PATCH_SHA,identity=identity(manifest)), assets


def module_patch():
    """Public provenance of the exact bundled optional-module source patch."""
    return _module_patch_assets()[0]


def _apply_module_patch(directory, expected):
    """Verify every original and replacement before writing either module file."""
    patch, assets = _module_patch_assets()
    if patch != expected:
        raise ValueError('Optional-module patch identity changed before its build')
    writes = []
    directory = Path(directory)
    for source, name in MODULE_PATCH_FILES.items():
        path = directory/source
        if path.is_symlink() or not path.is_file():
            raise ValueError('A pinned optional-module source is missing or linked')
        row = patch['manifest']['files'][source]
        current = digest(path.read_bytes())
        if current == row['patchedSha256']:
            continue
        if current != row['originalSha256']:
            raise ValueError('A pinned optional-module source differs from its original')
        writes.append((path,assets[name]))
    for path, raw in writes:
        path.write_bytes(raw)


def _evidence_valid(evidence):
    if not isinstance(evidence, dict) or set(evidence) != {'scenarioResults'}:
        return False
    rows = evidence['scenarioResults']
    if not isinstance(rows, list) or len(rows) != len(SCENARIOS):
        return False
    names = set()
    for row in rows:
        if (not isinstance(row, dict) or
            set(row) != {'id','passed','inputsDigest','observationsDigest'} or
            not isinstance(row['id'], str) or row['id'] not in SCENARIOS or
            row['id'] in names or row['passed'] is not True):
            return False
        names.add(row['id'])
        if any(not isinstance(row[k], str) or not HEX.fullmatch(row[k])
               for k in ('inputsDigest','observationsDigest')):
            return False
    return names == SCENARIOS


def _run(args, *, cwd=None, env=None):
    # No addon command deadline or command-output truncation.
    result = subprocess.run([str(x) for x in args], cwd=cwd, env=env,
                            capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError('Parallel ESI build command failed: '+result.stderr.strip()+result.stdout.strip())
    return result.stdout.strip()


def runtime_identity():
    """Installed engine/SDK identity, without loading or compiling a module."""
    engine = shutil.which('varnishd')
    if not engine:
        raise ValueError('Varnish is not installed')
    engine = Path(engine).resolve(strict=True)
    include = Path(_run(['pkg-config', '--variable=includedir', 'varnishapi']))
    if not (include/'vmod_abi.h').is_file():
        include = include/'varnish'
    abi = (include/'vmod_abi.h').read_text()
    match = re.search(r'^\s*#define\s+VMOD_ABI_Version\s+"([^"\r\n]+)"', abi, re.M)
    if not match or not match[1].endswith(' '+ENGINE_REVISION):
        raise ValueError('No pinned pESI source is qualified for this engine ABI')
    version = subprocess.run([str(engine), '-V'], capture_output=True, text=True)
    if version.returncode or ENGINE_REVISION not in version.stdout+version.stderr:
        raise ValueError('The installed engine and SDK revisions do not match')
    headers = {str(x.relative_to(include)): digest(x.read_bytes())
               for x in sorted(include.rglob('*.h')) if x.is_file()}
    if not headers:
        raise ValueError('Varnish development headers are missing')
    # Keep one authority for the private engine layouts used by our native VMOD.
    from native_build import native_reuse_source
    native_interface = native_reuse_source(include)
    if native_interface is None:
        raise ValueError('The installed engine layouts are not recognized')
    macro = Path(_run(['pkg-config', '--variable=datarootdir', 'varnishapi']))/'aclocal/varnish.m4'
    tools = {}
    for key in ('vmodtool', 'vsctool'):
        path = Path(_run(['pkg-config', '--variable='+key, 'varnishapi']))
        if not path.is_file():
            raise ValueError('A matching Varnish development tool is missing')
        tools[key] = digest(path.read_bytes())
    return {
        'engineRevision': ENGINE_REVISION,
        'engineSha256': digest(engine.read_bytes()),
        'sdkVersion': _run(['pkg-config', '--modversion', 'varnishapi']),
        'sdkHeaders': identity(headers),
        'sdkTools': tools,
        'sdkMacro': digest(macro.read_bytes()),
        'engineLayouts': identity(native_interface[1]),
        'abi': match[1],
    }


def _read(path, trusted):
    trusted(path)
    return json.loads(path.read_text())


def inspect(state_root, *, trusted, runtime=None):
    """Inspect an owned immutable candidate; no writes or implicit installation."""
    root = Path(state_root)/'parallel-esi'
    result = dict(installed=False, available=False, module=None, buildIdentity=None,
                  reason='Parallel ESI is not installed', _root=root)
    pointer = root/'current.json'
    if not pointer.exists() and not pointer.is_symlink():
        return result
    try:
        selected = _read(pointer, trusted)
        if not isinstance(selected, dict):
            raise ValueError('Invalid parallel ESI build reference')
        build_id = selected.get('buildIdentity')
        if not isinstance(build_id, str) or not HEX.fullmatch(build_id):
            raise ValueError('Invalid parallel ESI build reference')
        folder = root/build_id
        library = folder/'libvmod_pesi.so'
        trusted(library)
        result['installed'] = True
        record = _read(folder/'build.json', trusted)
        if not isinstance(record, dict):
            raise ValueError('Invalid parallel ESI build receipt')
        content = record.get('inputs')
        if record.get('schemaVersion') != VERSION or not isinstance(content, dict):
            raise ValueError('Invalid parallel ESI build receipt')
        if identity(content) != build_id or record.get('buildIdentity') != build_id:
            raise ValueError('Parallel ESI build identity changed')
        if (content.get('sources') != SOURCES or content.get('pesiRevision') != PESI_REVISION or
            content.get('portabilityPatch') != CONFIGURE_PATCHED_SHA or
            content.get('recipe') != RECIPE or content.get('modulePatch') != module_patch()):
            raise ValueError('Parallel ESI source pins changed')
        runtime = runtime_identity() if runtime is None else runtime
        if content.get('runtime') != runtime:
            raise ValueError('Parallel ESI no longer matches the engine or SDK')
        sha = digest(library.read_bytes())
        if record.get('moduleSha256') != sha:
            raise ValueError('Parallel ESI library changed after its build')
        result.update(available=True, module=str(library), buildIdentity=build_id,
                      moduleSha256=sha, runtime=runtime, reason='Parallel ESI build is available')
    except (OSError, ValueError, RuntimeError, TypeError) as error:
        result['reason'] = str(error)
    return result


def fingerprint(module, cookie_module_sha, policy_source, site_config):
    """Hash the neutral semantic candidate, never its derived verdict literals."""
    if not module.get('available'):
        return None
    if not isinstance(cookie_module_sha, str) or not HEX.fullmatch(cookie_module_sha):
        raise ValueError('A current cookie module identity is required')
    if not isinstance(policy_source, str) or not policy_source:
        raise ValueError('The canonical managed policy is required')
    return identity(dict(schemaVersion=VERSION, build=module['buildIdentity'],
                         module=module['moduleSha256'], runtime=module['runtime'],
                         implementation=source_identity(),
                         cookieModule=cookie_module_sha, policy=digest(policy_source.encode()),
                         site=site_config))


def qualification_record(fingerprint_value, evidence):
    """Serialize an admitted runner's evidence; callers must actually run it.

    Not exposed through panel settings or HTTP. This function is not itself a
    test, runtime proof, publisher, or permission to enable parallel processing.
    """
    if not isinstance(fingerprint_value, str) or not HEX.fullmatch(fingerprint_value):
        raise ValueError('Invalid parallel ESI qualification fingerprint')
    if not _evidence_valid(evidence):
        raise ValueError('Actual parallel ESI qualification evidence is required')
    record = dict(schemaVersion=VERSION, fingerprint=fingerprint_value, evidence=evidence)
    return dict(record, identity=identity(record))


def resolve(module, fingerprint_value, site, *, qualification=None):
    """Resolve candidate state. The active generation proves its runtime binding.

    An owned runner receipt can qualify a new candidate before activation. The
    adapter must compare its active generation with the final rendered candidate
    before presenting this state as current runtime state in the panel.
    """
    enabled = site.get('parallel_esi', False)
    if type(enabled) is not bool:
        raise ValueError('Parallel ESI must be a checkbox value')
    verified = False
    witness = None
    if isinstance(qualification, dict) and module.get('available') and fingerprint_value:
        expected = {k:v for k,v in qualification.items() if k != 'identity'}
        if (type(qualification.get('schemaVersion')) is int and qualification['schemaVersion'] == VERSION and
            qualification.get('fingerprint') == fingerprint_value and
            _evidence_valid(qualification.get('evidence')) and
            qualification.get('identity') == identity(expected)):
            witness = qualification['identity']
            verified = True
    installed = module.get('installed') is True
    available = module.get('available') is True
    effective = (enabled and available and verified and site.get('enabled') is True and
                 site.get('profile') == 'ultracache' and not site.get('error'))
    return dict(schemaVersion=VERSION, installed=installed, available=available,
                enabled=enabled, verified=verified, effective=bool(effective),
                fingerprint=fingerprint_value, qualification=witness)


def witness(module, fingerprint_value, *, trusted):
    if not fingerprint_value or not module.get('available'):
        return None
    path = module['_root']/'qualifications'/(fingerprint_value+'.json')
    if not path.exists() and not path.is_symlink():
        return None
    return _read(path, trusted)


def _extract(archive, directory):
    with tarfile.open(archive, 'r:gz') as package:
        tops = {Path(x.name).parts[0] for x in package.getmembers() if Path(x.name).parts}
        if len(tops) != 1:
            raise ValueError('Expected one pinned source directory')
        package.extractall(directory, filter='data')
    return directory/tops.pop()


def build(cache_root, state_root, *, trusted, build_env=None):
    """Build cached, hash-pinned sources; return a candidate without selecting it.

    No downloads, dependency installation, engine installation, service actions,
    hidden tests or current-pointer writes. Existing VCLs keep their old DSO.
    """
    cache_root, state_root = Path(cache_root), Path(state_root)
    trusted(cache_root, True)
    trusted(state_root, True)
    for source in SOURCES.values():
        archive = cache_root/source['name']
        trusted(archive)
        if digest(archive.read_bytes()) != source['sha256']:
            raise ValueError('Cached parallel ESI source differs from its pinned digest')
    runtime = runtime_identity()
    patch = module_patch()
    env = dict(os.environ, LC_ALL='C', SOURCE_DATE_EPOCH='0')
    if build_env is not None:
        env.update(build_env)
    dependency_closure = env.get('PARALLEL_ESI_DEPENDENCY_CLOSURE')
    if not isinstance(dependency_closure, str) or not HEX.fullmatch(dependency_closure):
        raise ValueError('A verified build dependency closure digest is required')
    tools = {}
    for name in ('cc','make','autoconf','automake','aclocal','libtoolize','python3','rst2man'):
        path = shutil.which(name, path=env.get('PATH'))
        if not path:
            raise ValueError('A real parallel ESI build tool is missing: '+name)
        tools[name] = digest(Path(path).resolve(strict=True).read_bytes())
    inputs = dict(schemaVersion=VERSION, sources=SOURCES, pesiRevision=PESI_REVISION,
                  runtime=runtime, recipe=RECIPE,
                  portabilityPatch=CONFIGURE_PATCHED_SHA,
                  modulePatch=patch,
                  builderSha256=source_identity()['parallel_esi.py'],
                  dependencyClosure=dependency_closure,
                  vmodIdentity='module-description-build-identity-v1',
                  buildTools=tools,
                  buildEnvironment=identity({k:env.get(k) for k in
                      ('PATH','PYTHONPATH','CC','CFLAGS','CPPFLAGS','LDFLAGS','PKG_CONFIG_PATH','ACLOCAL_PATH')}),
                  compiler=_run(['cc', '--version'], env=env))
    build_id = identity(inputs)
    root = state_root/'parallel-esi'
    if not root.exists(): root.mkdir(mode=0o700)
    trusted(root, True)
    target = root/build_id
    if target.exists() or target.is_symlink():
        trusted(target, True)
        record = _read(target/'build.json', trusted)
        trusted(target/'libvmod_pesi.so')
        if (record.get('inputs') != inputs or record.get('buildIdentity') != build_id or
            record.get('moduleSha256') != digest((target/'libvmod_pesi.so').read_bytes())):
            raise ValueError('An existing immutable parallel ESI build was changed')
        return dict(buildIdentity=build_id, module=str(target/'libvmod_pesi.so'), receipt=record)
    with tempfile.TemporaryDirectory(prefix='.build-', dir=root) as temporary:
        work = Path(temporary)
        engine = _extract(cache_root/SOURCES['engine']['name'], work)
        module = _extract(cache_root/SOURCES['pesi']['name'], work)
        _apply_module_patch(module, patch)
        if digest((engine/'varnish.m4').read_bytes()) != runtime['sdkMacro']:
            raise ValueError('The installed Varnish build macros differ from the pinned source')
        # Portability edits are confined to the pinned optional module. Engine
        # source, installed files, core libraries and global settings stay intact.
        configure = module/'configure.ac'
        raw = configure.read_bytes()
        if digest(raw) != CONFIGURE_ORIGINAL_SHA:
            raise ValueError('The pinned pESI configure source changed')
        obsolete = (b'PKG_CHECK_VAR([LIBVCACHEAPI_LIBDIR], [vinylapi], [libdir])\n'
                    b'AC_SUBST([VCACHE_LIBRARY_PATH],\n'
                    b'\t[$LIBVCACHEAPI_LIBDIR:$LIBVCACHEAPI_LIBDIR/vinyl])\n')
        if raw.count(obsolete) != 1:
            raise ValueError('The pinned pESI portability patch did not match')
        patched = raw.replace(obsolete, b'')
        if digest(patched) != CONFIGURE_PATCHED_SHA:
            raise ValueError('The pESI portability patch identity changed')
        configure.write_bytes(patched)
        # Varnish caches imported VMODs by their generated identity as well as
        # their path. Give each exact optional build a distinct VCC identity,
        # just as our cookie module does, even for C-only/toolchain changes.
        vcc = module/'src/vdp_pesi.vcc'
        vcc_source = vcc.read_text()
        vcc_source, count = re.subn(r'^(\$Module\s+pesi\s+\d+\s+"[^"]*)(".*)$',
                                   r'\g<1> build '+build_id+r'\2', vcc_source, flags=re.M)
        if count != 1:
            raise ValueError('The pinned pESI module declaration changed')
        vcc.write_text(vcc_source)
        # The release already contains the matching ABI and public generated
        # headers. Generate the one private counter header with its real pinned
        # generator; no core configure, core build, stubs or engine installation.
        counters = engine/'lib/libvsc'
        if (digest((counters/'VSC_main.vsc').read_bytes()) != COUNTER_INPUT_SHA or
            digest((counters/'vsctool.py').read_bytes()) != COUNTER_TOOL_SHA):
            raise ValueError('The pinned engine counter sources changed')
        _run(['python3', 'vsctool.py', '-h', 'VSC_main.vsc'], cwd=counters, env=env)
        if digest((counters/'VSC_main.h').read_bytes()) != COUNTER_HEADER_SHA:
            raise ValueError('Generated engine counters do not match the installed ABI')
        env['VINYLSRC'] = str(engine)
        env['ACLOCAL_PATH'] = str(engine/'m4')+(os.pathsep+env['ACLOCAL_PATH'] if env.get('ACLOCAL_PATH') else '')
        _run(['./bootstrap', '--with-vcache=varnish', '--prefix=/usr',
              '--libdir='+_run(['pkg-config', '--variable=libdir', 'varnishapi'])], cwd=module, env=env)
        _run(['make', '-j'+str(os.cpu_count() or 1)], cwd=module, env=env)
        libraries = list(module.glob('src/.libs/libvmod_pesi.so'))
        if len(libraries) != 1:
            raise ValueError('The optional pESI build produced no unique module')
        stage = work/'publish'
        stage.mkdir(mode=0o700)
        library = stage/'libvmod_pesi.so'
        shutil.copyfile(libraries[0], library)
        library.chmod(0o644)
        # Preserve upstream redistribution notices beside the native binary.
        shutil.copyfile(module/'LICENSE', stage/'LICENSE')
        record = dict(schemaVersion=VERSION, buildIdentity=build_id, inputs=inputs,
                      vccSha256=digest(vcc.read_bytes()),
                      moduleSha256=digest(library.read_bytes()))
        receipt = stage/'build.json'
        receipt.write_text(json.dumps(record, sort_keys=True, indent=2)+'\n')
        receipt.chmod(0o600)
        stage.rename(target)
    return dict(buildIdentity=build_id, module=str(target/'libvmod_pesi.so'), receipt=record)
