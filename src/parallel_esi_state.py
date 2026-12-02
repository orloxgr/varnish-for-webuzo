"""Webuzo's optional ESI compatibility state and loaded-generation observation."""
import copy
import hashlib
from pathlib import Path
import native
import profiles
import state
import parallel_esi
import parallel_esi_projection
import parallel_esi_storage
import routing

ROOT = Path(__file__).resolve().parents[1]
ADAPTER_SOURCES = (
    'src/policy.py', 'src/profiles.py', 'src/fragments.py', 'src/timeouts.py', 'src/cookie_policy.py',
    'src/prepare_cookie_module.py',
    'src/cookie_views.py', 'src/cookie_bridge.py', 'src/parallel_esi_state.py',
    'src/connections.py', 'src/routing.py', 'src/origin_bridge.py',
    'profiles/control.vcl',
)
TRANSPORT = {
    'frontend': 'nginx-owned-unix-listener',
    'origin': 'authenticated-loopback-nginx-http-and-https-apache',
    'preparation': 'existing-native-root-continuation-and-batches',
    'headers': 'request-task-owned-storage',
    'storage': 'existing-public-seeds-and-owner-bound-private-cas',
    'delivery': 'native-esi-vfp-and-optional-pesi-vdp',
}


def candidate(sites, config, *, publish=False, cookie_module=None, _retiring=False):
    """Resolve a candidate; never write receipts or query a website."""
    if _retiring and (publish or any(site.get('parallel_esi') is not False for site in sites.values())):
        raise ValueError('Optional retirement requires unpublished serial delivery for every stored site')
    module = parallel_esi.inspect(state.ROOT, trusted=state.trusted)
    try:
        module = parallel_esi_storage.runtime_module(module,routing.CONFIG/'parallel-esi',
                                                    trusted=state.trusted,publish=publish)
    except (OSError,ValueError) as error:
        # A missing or untrusted optional DSO is never imported. It must not
        # prevent the ordinary serial candidate from serving the application.
        module=dict(module,available=False,module=None,reason=str(error))
    states = {}
    semantic_source = cookie_sha = None
    qualify = module['available'] and not _retiring
    if qualify:
        manifest = parallel_esi_projection.code_manifest(ROOT, ADAPTER_SOURCES)
        semantic_source = parallel_esi_projection.policy_source(manifest)
        folder = Path(native.run('pkg-config','--variable=vmoddir','varnishapi').strip()) if cookie_module is None else None
        library = folder/'libvmod_cookie_handoff.so' if cookie_module is None else Path(cookie_module)
        state.trusted(library)
        cookie_sha = hashlib.sha256(library.read_bytes()).hexdigest()
    for sid, site in sites.items():
        if site.get('error'):continue
        selected = dict(site, profile=profiles.selected(site))
        fingerprint = None
        receipt = None
        if qualify:
            projection = parallel_esi_projection.semantics(config, selected, transport=TRANSPORT)
            fingerprint = parallel_esi.fingerprint(module, cookie_sha, semantic_source, projection)
            try:receipt = parallel_esi.witness(module, fingerprint, trusted=state.trusted)
            except (OSError,ValueError):receipt=None
        states[sid] = parallel_esi.resolve(module, fingerprint, selected, qualification=receipt)
    return dict(module=module, states=states)


def observed(context, expected_source, active_source, running):
    """Compatibility survives restart; effective activation must be loaded now.

    The caller obtains active_source through service.current_source(), which
    verifies the generation returned by the existing authenticated native CLI.
    A file receipt alone is not a loaded-activation observation.
    """
    matches = bool(running and active_source is not None and
                   expected_source.rstrip('\n') == active_source.rstrip('\n'))
    states = copy.deepcopy(context['states'])
    if not matches:
        for value in states.values():value['effective'] = False
    return states
