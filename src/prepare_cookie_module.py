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
    import re
    import state
    import engine
    import service
    import cache_size
    import policy
    import parallel_esi_state
    if not state.ROOT.exists() or not service.ACTIVE.exists():return False
    with state.locked(blocking=False) as acquired:
        if not acquired:return False
        if engine.JOURNAL.exists() or cache_size.journal_path().exists():return False
        config=state.read(engine.SETTINGS,{})
        if not config.get('installed'):return False
        state.trusted(service.ACTIVE)
        active=service.ACTIVE.read_text()
        pointer=state.ROOT/'parallel-esi/current.json'
        if not pointer.exists() and not pointer.is_symlink() and not re.search(r'^\s*import\s+pesi\b',active,re.M):return False
        context=parallel_esi_state.candidate(config.get('sites',{}),config,publish=True)
        source=policy.render(config['sites'],config['gateway'],config['origin'],config,parallel=context)
        if source.rstrip('\n')==active.rstrip('\n'):return False
        service.write_vcl(service.ACTIVE,source)
        return True


if __name__=='__main__':
    repository.ensure_cookie_handoff()
    prepare_parallel_policy()
