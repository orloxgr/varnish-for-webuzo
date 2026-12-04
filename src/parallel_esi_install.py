"""Explicit optional build/qualification through the root maintenance owner.

No installed daemon, website route, application or saved site switch is changed.
Only actual passing native scenarios can publish a compatibility witness.
"""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1]/"shared")]

from state import trusted, save as write_json
import state
import native
import routing
import profiles
import parallel_esi
import parallel_esi_projection as projection
import parallel_esi_state
import parallel_esi_storage

INSTALL = Path('/usr/local/webuzo/plugins/varnish-for-webuzo')
CACHE = Path('/var/cache/varnish-for-webuzo')

def stage(message):
    print(message, file=sys.stderr, flush=True)



def install_dependencies(run, engine_version):
    """Install missing tools through APT, preserving the actual native engine."""
    names = ('build-essential', 'autoconf', 'automake', 'libtool', 'pkg-config', 'python3-docutils')
    missing = []
    for name in names:
        status = subprocess.run(['dpkg-query', '-W', '-f=${db:Status-Status}', name],
                                capture_output=True, text=True)
        if status.returncode or status.stdout.strip() != 'installed': missing.append(name)
    if not missing: return
    env = dict(os.environ, DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l')
    packages = ('varnish='+engine_version, *missing)
    stage('Installing missing parallel ESI build dependencies')
    preview = run('apt-get', '-s', '--no-remove', 'install', *packages, env=env).stdout.decode()
    if any(line.startswith('Remv ') or re.match(r'Inst varnish(?:-dev)?(?::[^ ]+)? ', line)
           for line in preview.splitlines()):
        raise ValueError('Optional build dependencies would replace the native engine or SDK')
    run('apt-get', 'install', '-y', '--no-remove', *packages, env=env)


def owned_directory(path, mode=0o700):
    path = Path(path)
    if not path.exists():
        trusted(path.parent, True)
        path.mkdir(mode=mode)
    trusted(path, True)
    return path


def sources(cache):
    """Fetch only the two pinned upstream archives, checking bytes before use."""
    for row in parallel_esi.SOURCES.values():
        target = cache/row['name']
        if target.exists() or target.is_symlink():
            trusted(target)
            if parallel_esi.digest(target.read_bytes()) != row['sha256']:
                raise ValueError('A cached optional source differs from its pinned SHA-256')
            continue
        stage('Downloading pinned optional source: '+row['name'])
        descriptor, name = tempfile.mkstemp(prefix='.download-', dir=cache)
        temporary = Path(name)
        try:
            digest = hashlib.sha256()
            with os.fdopen(descriptor, 'wb') as output:
                with urllib.request.urlopen(row['url']) as response:
                    while chunk := response.read(1024*1024):
                        output.write(chunk); digest.update(chunk)
                output.flush(); os.fsync(output.fileno())
            if digest.hexdigest() != row['sha256']:
                raise ValueError('Downloaded optional source differs from its pinned SHA-256')
            temporary.rename(target)
        finally:
            temporary.unlink(missing_ok=True)


def dependencies():
    for name in ('cc', 'make', 'autoconf', 'automake', 'aclocal', 'libtoolize', 'pkg-config', 'python3', 'rst2man'):
        if not shutil.which(name):
            raise ValueError('Install the documented optional build dependencies; missing '+name)
    # Actual installed package closure, not an operator-supplied digest.
    packages = subprocess.check_output(['dpkg-query', '-W',
        '-f=${binary:Package}\t${Version}\t${db:Status-Status}\n'])
    extra = {}
    for folder in filter(None, os.environ.get('PYTHONPATH', '').split(os.pathsep)):
        root = Path(folder).resolve(strict=True); trusted(root, True)
        extra[str(root)] = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(root.rglob('*')) if path.is_file() and path.suffix != '.pyc'}
    return parallel_esi.identity(dict(packages=sorted(packages.decode().splitlines()), pythonDependencies=extra))


def selected_configuration(config, sid):
    selected = {'aggressive': False, 'recv_vcl': '', 'backend_vcl': ''}
    if sid is not None:
        state.identity(sid)
        site = config.get('sites', {}).get(sid)
        if not site or site.get('error') or profiles.selected(site) != 'ultracache':
            raise ValueError('Choose an existing UltraCache site ID')
        selected.update({key: copy.deepcopy(site.get(key, selected[key])) for key in selected})
    selected.update(id='a'*32, domain='example.test', names=['example.test'], profile='ultracache',
                    token='b'*64, enabled=True, error='', bypass=[])
    return dict(sites={selected['id']: selected}, profile_rules=copy.deepcopy(config.get('profile_rules', {})))


def qualify(source, module, cookie, fixture, output):
    """Run the existing two public scenarios once, with the normal native jail."""
    fixture_path = source/'src/parallel_esi_qualification.py'
    descriptor = native.open_native(fixture_path); os.close(descriptor)
    names = ('SCP_TEST_COOKIE_MODULE', 'SCP_TEST_PESI_MODULE', 'SCP_PESI_EVIDENCE_DIRECTORY')
    previous = {name: os.environ.get(name) for name in names}
    os.environ.update(dict(zip(names, (str(cookie), module['module'], str(output)))))
    imported = None
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location('webuzo_owned_pesi_qualification', fixture_path)
        imported = importlib.util.module_from_spec(spec); spec.loader.exec_module(imported)
        import policy
        def program(profile):
            if profile != 'ultracache': raise ValueError('Unexpected qualification profile')
            text = policy.render(fixture['sites'], 'e'*64, 'f'*64, fixture,
                                 cookie_module=cookie)
            marker = '.host = "127.0.0.1"; .port = "82";'
            if text.count(marker) != 2: raise ValueError('Unexpected Webuzo qualification origin')
            return text.replace(marker, '.host = "127.0.0.1"; .port = "${s1_port}";')
        imported.program = program
        suite = unittest.TestSuite(imported.ParallelESIQualification(name) for name in
            ('test_public_siblings', 'test_prepared_private_owners'))
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
        if result.testsRun != 2 or not result.wasSuccessful() or result.skipped:
            raise RuntimeError('Optional native qualification failed; serial ESI retained\n'+stream.getvalue())
        rows = [json.loads((output/(name+'.json')).read_text()) for name in sorted(parallel_esi.SCENARIOS)]
        for row in rows:
            inputs = row['inputs']
            if (inputs['cookieModuleSha256'] != parallel_esi.digest(cookie.read_bytes()) or
                inputs['pesiModuleSha256'] != module['moduleSha256'] or
                inputs['fixtureSha256'] != parallel_esi.digest((fixture_path).read_bytes()) or
                row['result']['inputsDigest'] != hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest() or
                row['result']['observationsDigest'] != hashlib.sha256(json.dumps(row['events']).encode()).hexdigest()):
                raise RuntimeError('Native qualification evidence does not match the actual inputs')
        return {'scenarioResults': [row['result'] for row in rows]}
    finally:
        for name, value in previous.items():
            if value is None: os.environ.pop(name, None)
            else: os.environ[name] = value


def configuration_semantics(fixture):
    site = next(iter(fixture['sites'].values()))
    # Match the production apply projection, including the actual validated VCL.
    return projection.semantics(fixture, site, transport=parallel_esi_state.TRANSPORT)


def configuration_fingerprint(source, module, cookie, fixture):
    semantics = configuration_semantics(fixture)
    policy = projection.policy_source(projection.code_manifest(source, parallel_esi_state.ADAPTER_SOURCES))
    return parallel_esi.fingerprint(module, parallel_esi.digest(cookie.read_bytes()), policy, semantics)


def prepare(source, sid=None):
    """Caller holds the normal lock; saved switches are never changed here."""
    if os.geteuid() != 0: raise ValueError("Run optional preparation as root")
    source = Path(source).resolve(strict=True)
    descriptor = native.open_native(source, True); os.close(descriptor)
    stage('Checking the installed addon, native ABI and maintenance state')
    for name in ('transaction.json', 'resize.json'):
        if (state.ROOT/name).exists() or (state.ROOT/name).is_symlink():
            raise ValueError('Finish pending addon maintenance before optional ESI preparation')
    config = state.read(state.ROOT/'settings.json', {})
    if config.get('installed') is not True:
        raise ValueError('Complete the ordinary addon installation first')
    installed = INSTALL.resolve(strict=True)
    descriptor = native.open_native(installed, True); os.close(descriptor)
    if projection.code_manifest(source, parallel_esi_state.ADAPTER_SOURCES) != projection.code_manifest(installed, parallel_esi_state.ADAPTER_SOURCES):
        raise ValueError('Install this addon source through Webuzo before optional preparation')
    fixture = selected_configuration(config, sid)
    for row in fixture["sites"].values():
        profiles.rules(fixture, row["profile"])
        from fragments import validate
        validate(row["recv_vcl"], "recv"); validate(row["backend_vcl"], "backend_response")
    runtime = parallel_esi.runtime_identity()
    folder = Path(subprocess.check_output(['pkg-config', '--variable=vmoddir', 'varnishapi'], text=True).strip())
    cookie = folder/'libvmod_cookie_handoff.so'; trusted(cookie)
    receipt = folder/'cookie_handoff.build.json'; trusted(receipt)
    if json.loads(receipt.read_text()).get('library') != parallel_esi.digest(cookie.read_bytes()):
        raise ValueError('Run the ordinary installer to repair the native cookie module')
    module = parallel_esi.inspect(state.ROOT, trusted=trusted, runtime=runtime)
    reused_build = module['available']
    if not reused_build:
        version = subprocess.check_output(['dpkg-query', '-W', '-f=${Version}', 'varnish'], text=True).strip()
        install_dependencies(command, version)
        closure = dependencies()
        cache = owned_directory(owned_directory(CACHE)/'parallel-esi')
        sources(cache)
        stage('Building the optional module against the installed Varnish SDK')
        # No global installation of upstream pESI and no core configure/build/patch.
        built = parallel_esi.build(cache, state.ROOT, trusted=trusted,
            build_env={'PARALLEL_ESI_DEPENDENCY_CLOSURE': closure, 'CFLAGS': '-O2 -g0'})
        module = dict(installed=True, available=True, module=built['module'],
            buildIdentity=built['buildIdentity'], moduleSha256=built['receipt']['moduleSha256'],
            runtime=runtime, _root=state.ROOT/'parallel-esi')
    else:
        stage('Reusing the verified parallel ESI build for the installed engine/SDK')
    module = parallel_esi_storage.runtime_module(module, routing.CONFIG/'parallel-esi', trusted=trusted, publish=True)
    # The existing compatibility owner computes the exact same fingerprint as
    # panel/apply, including custom VCL and the actual immutable native libraries.
    fingerprint = configuration_fingerprint(source, module, cookie, fixture)
    try: witness = parallel_esi.witness(module, fingerprint, trusted=trusted)
    except (OSError, ValueError, TypeError): witness = None
    selected = next(iter(fixture['sites'].values()))
    reused_qualification = parallel_esi.resolve(module, fingerprint, selected, qualification=witness)['verified']
    if not reused_qualification:
        stage('Qualifying public sibling assembly and separate private owners (two scenarios)')
        with tempfile.TemporaryDirectory(prefix='.qualification-', dir=module['_root']) as output:
            evidence = qualify(source, module, cookie, fixture, Path(output))
        witness = parallel_esi.qualification_record(fingerprint, evidence)
        qualifications = owned_directory(module['_root']/'qualifications')
        write_json(qualifications/(fingerprint+'.json'), witness)
    else:
        stage('Reusing current parallel ESI qualification; no repeated native scenarios')
    # Last: a failed build or failed actual scenario never selects a candidate.
    write_json(module['_root']/'current.json', {'buildIdentity': module['buildIdentity']})
    return dict(ok=True, operation='prepare-parallel-esi', scenarios_passed=0 if reused_qualification else 2,
        reused_build=reused_build, reused_qualification=reused_qualification,
        build_identity=module['buildIdentity'], module_sha256=module['moduleSha256'],
        fingerprint=fingerprint, qualification=witness['identity'],
        enabled=False, running_service_changed=False,
        next_step='Enable parallel ESI for the intended UltraCache website in Webuzo and Save & Apply; confirm Active, then Redetect capabilities in UltraCache')


def command(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError('Optional build command failed: '+result.stderr.decode(errors='replace'))
    return result


def run(sid=None):
    if os.geteuid() != 0: raise ValueError('Run optional preparation as root')
    with state.locked():
        return prepare(Path(__file__).resolve().parents[1], sid)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Build and qualify optional parallel ESI; preserve site choices')
    parser.add_argument('--site', help='Existing UltraCache site ID; omit for the central default pipeline')
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.site)))
    except Exception as error:
        print(json.dumps(dict(ok=False, error=str(error)))); raise SystemExit(1)
