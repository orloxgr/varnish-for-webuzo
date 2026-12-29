"""Compile the addon-owned VMOD for the installed engine before native startup."""
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'shared')]
import repository


def prepare_parallel_policy():
    """Re-render only committed optional state before the managed daemon boots.

    A missing/changed optional library selects the ordinary serial program.
    Installation/apply/restore owners may already hold the same operation lock;
    do not wait on them or rewrite their in-flight program from a prestart hook.
    """
    import state
    import engine
    import service
    import cache_size
    if not state.ROOT.exists() or not service.ACTIVE.exists():return False
    with state.locked(blocking=False) as acquired:
        if not acquired:return False
        if engine.JOURNAL.exists() or cache_size.journal_path().exists():return False
        return prepare_parallel_policy_locked()


def prepare_parallel_policy_locked(*, retiring=False):
    """Use committed state under the caller's existing lock, without starting it."""
    import re
    import state
    import engine
    import service
    import policy
    import parallel_esi_state
    if not service.ACTIVE.exists() and not service.ACTIVE.is_symlink():return False
    config=state.read(engine.SETTINGS,{})
    if not retiring and not config.get('installed'):return False
    state.trusted(service.ACTIVE);active=service.ACTIVE.read_text()
    if retiring:
        if not all(key in config for key in ('sites','gateway','origin')):
            raise RuntimeError('The startup policy has no committed settings to prove serial retirement')
        if any(site.get('parallel_esi',False) for site in config['sites'].values()):
            raise ValueError('Commit serial delivery for every owned site before optional retirement')
        # Presence/availability remain factual even if cleanup only partly
        # completes. Forced serial retirement needs no qualification lookup or
        # reconstruction of a missing optional payload merely to delete it.
        context=parallel_esi_state.candidate(config['sites'],config,publish=False,_retiring=True)
        source=policy.render(config['sites'],config['gateway'],config['origin'],config,parallel=context)
    else:
        pointer=state.ROOT/'parallel-esi/current.json'
        if not pointer.exists() and not pointer.is_symlink() and not re.search(r'^\s*import\s+pesi\b',active,re.M):return False
        context=parallel_esi_state.candidate(config.get('sites',{}),config,publish=True)
        source=policy.render(config['sites'],config['gateway'],config['origin'],config,parallel=context)
    if source.rstrip('\n')==active.rstrip('\n'):return False
    service.write_vcl(service.ACTIVE,source)
    return True


def main():
    """A deterministic preparation error skips startup, never a rebuild loop."""
    try:
        repository.ensure_cookie_handoff(install_dependencies=False)
        prepare_parallel_policy()
    except Exception:
        # ExecCondition exit 1 deliberately leaves the unit inactive. Details
        # may contain policy source and belong only in the existing root store.
        import traceback
        import time
        try:
            import state
            state.save(state.ROOT/'last-startup-error.json',dict(time_utc=time.time(),diagnostic=traceback.format_exc()))
        except Exception:
            print('Varnish preparation failed; root-private diagnostics could not be saved.',file=sys.stderr)
        else:
            print('Varnish preparation failed; see /var/lib/varnish-for-webuzo/last-startup-error.json.',file=sys.stderr)
        return 1
    return 0


if __name__=='__main__':raise SystemExit(main())
