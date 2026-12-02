"""Build compatibility inputs, separate from a site's loaded configuration.

This projection grants no cookie, fragment, cache or purge authority. Existing
native owners keep all their normal admission and private-state checks. A full
active generated-VCL identity is checked separately by the panel adapter.
"""
import hashlib
import json
from pathlib import Path

VERSION = 1
# These operational identities/values do not change the qualified ESI assembly
# algorithm. In particular a new domain or a normal restart needs no new test.
OMITTED_FIELDS = (
    'host/domain/alias/account/site identifiers', 'tokens and credentials',
    'listener and backend port numbers', 'inventory membership',
    'requested/effective parallel switch bits', 'ordinary TTL/grace/retention values',
    'browser cache settings', 'cache memory budget', 'CMS discoveries and bypass URL data',
    'cookie selector values and per-site admission choices',
)


def code_manifest(root, adapter_files=()):
    """Hash executable template/native contracts, with anonymous relative names.

    Recognition descriptions, documentation, tests, UI and installed state are
    absent. Reviewed executable cookie rules and their compiler are included;
    actual cookie values/choices remain governed by their independent owner.
    """
    root = Path(root)
    shared = root/'shared'
    paths = [shared/name for name in (
        'cache-policy.vcl', 'vcl_source.py', 'native_build.py',
        'parallel_esi.py', 'parallel_esi_vcl.py', 'parallel_esi_projection.py', 'parallel_esi_storage.py',
        'cookie_catalogue.py', 'cookie_admin.py', 'cookie_defaults.py',
        'cookie_control.py', 'public_selection.py', 'cms_routes.py',
        'cms_metadata.py', 'cms_discovery.py', 'cms_cookies.py', 'aggressive.py',
    )]
    paths.extend((shared/'vcl').glob('*.vcl'))
    paths.extend(p for p in (shared/'native').rglob('*')
                 if p.is_file() and p.suffix in ('.c','.h','.vcc','.json'))
    for name in adapter_files:
        path = Path(name)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('Adapter source names must be relative to the addon')
        paths.append(root/path)
    result = {}
    for path in sorted(set(paths)):
        if path.is_symlink() or not path.is_file():
            raise ValueError('A parallel ESI compatibility source is missing or linked')
        relative = path.relative_to(root).as_posix()
        result[relative] = hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
    # Use the existing policy owners' executable projections. Editorial names,
    # IDs, versions, explanations and provider descriptions are not algorithms.
    import cookie_defaults
    from cookie_catalogue import CONSUMERS, cookie_pattern, load_catalogue
    result['execution/cookie-defaults'] = hashlib.sha256(json.dumps(
        cookie_defaults.profile_digests(), sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    catalogue = load_catalogue()
    result['execution/cookie-patterns'] = hashlib.sha256(json.dumps(
        {name:cookie_pattern(catalogue,name) for name in CONSUMERS},
        sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return result


def semantics(config, site, *, transport):
    """Project only configurable changes to the ESI control/assembly pipeline.

    Ordinary URL exclusions and cookie choices exercise already-qualified owner
    code; they do not constitute permission to expose private state. Custom VCL
    and aggressive/profile changes can change the pipeline and are retained.
    Transport is an adapter-supplied description of the actual transport and
    preparation/header/storage contracts, never a request header or address.
    """
    profile = site.get('profile', 'basic')
    if profile not in ('basic', 'ultracache'):
        raise ValueError('Unknown parallel ESI compatibility profile')
    aggressive = site.get('aggressive', False)
    if type(aggressive) is not bool:
        raise ValueError('Invalid aggressive caching mode')
    central = config.get('profile_rules', {}).get(profile, {})
    if not isinstance(central, dict) or not isinstance(transport, dict) or not transport:
        raise ValueError('Actual ESI pipeline semantics are required')
    additional = {}
    for field in ('recv_vcl', 'backend_vcl'):
        values = [central.get(field, ''), site.get(field, '')]
        if any(not isinstance(value, str) for value in values):
            raise ValueError('Invalid additional VCL source')
        additional[field] = [value.replace('\r\n', '\n') for value in values]
    return dict(schemaVersion=VERSION, profile=profile, aggressive=aggressive,
                additionalVCL=additional, transport=json.loads(json.dumps(transport, sort_keys=True)))


def policy_source(manifest):
    """Canonical semantic code input to parallel_esi.fingerprint()."""
    return json.dumps(manifest, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
