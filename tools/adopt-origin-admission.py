"""Explicit settings-only handover before a coordinated addon routing update.

Default is a preview. This command never renders live files or reloads services.
It is a maintenance command, not an automatic migration or startup hook.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'shared')]


def adopt(settings_path,sid,origin,cart,*,apply=False,expected=None):
    import connections,origin_admission,origin_bridge,routing,state
    origin_admission.limit(origin);origin_admission.limit(cart)
    if origin is None or cart is not None and cart>origin:raise ValueError('Provide an aggregate budget no smaller than the cart budget')
    settings_path=Path(settings_path)
    if not settings_path.is_absolute():raise ValueError('Use an absolute settings path')
    state.ROOT=settings_path.parent
    state.trusted(settings_path)
    state.identity(sid)
    with state.locked():
        raw=settings_path.read_bytes();digest=hashlib.sha256(raw).hexdigest()
        if expected is not None and expected!=digest:raise ValueError('Settings changed; preview the handover again')
        if apply and expected is None:raise ValueError('Applying requires the settings SHA256 from the preview')
        current=json.loads(raw);candidate=copy.deepcopy(current)
        site=candidate.get('sites',{}).get(sid)
        if not current.get('installed') or site is None or not site.get('enabled') or site.get('error'):
            raise ValueError('Select an installed, enabled and eligible site')
        before={key:site.get(key) for key in ('origin_concurrency','origin_cart_concurrency')}
        site.update(origin_concurrency=origin,origin_cart_concurrency=cart)
        origin_text=connections.render(candidate)
        domain_text=routing.domain(site,candidate['gateway'],config=candidate)
        guards=('limit_conn wv_origin_'+sid+' '+str(origin)+';' in origin_text and
                (cart is None or 'limit_conn wv_origin_cart_'+sid+' '+str(cart)+';' in origin_text))
        fallback=domain_text.split('location @wv_outage {',1)[1]
        guarded_fallback=('proxy_pass http://127.0.0.1:'+str(candidate['control_port'])+';' in fallback and
                          'proxy_pass $wv_native_origin;' not in fallback)
        if not guards or not guarded_fallback:raise ValueError('The candidate routing does not retain origin and fallback admission')
        origin_path=routing.CONFIG/'origins.conf'
        state.trusted(origin_path)
        transition=origin_bridge.plan([dict(path=str(origin_path),before=origin_path.read_text(),after=origin_text,mode=0o600)],candidate,candidate)
        report=dict(applied=False,settings_sha256=digest,site_id=sid,before=before,
                    after={key:site[key] for key in before},origin_guard_present=guards,
                    fallback_uses_guarded_origin=guarded_fallback,
                    transition_plan_sha256=hashlib.sha256((transition['change']['staged'] if transition else origin_text).encode()).hexdigest(),
                    candidate_plan_sha256=hashlib.sha256((origin_text+domain_text).encode()).hexdigest())
        if apply:
            backup=settings_path.parent/('origin-admission-before-'+secrets.token_hex(8)+'.json')
            state.write(backup,raw)
            if backup.read_bytes()!=raw:raise RuntimeError('Handover backup could not be verified')
            state.save(settings_path,candidate)
            report.update(applied=True,backup=str(backup),after_settings_sha256=hashlib.sha256(settings_path.read_bytes()).hexdigest())
        return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--settings',type=Path,default=Path('/var/lib/varnish-for-webuzo/settings.json'))
    parser.add_argument('--site-id',required=True)
    parser.add_argument('--origin-concurrency',required=True,type=int)
    parser.add_argument('--cart-concurrency',type=int)
    parser.add_argument('--expect-sha256')
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    if getattr(os,'geteuid',lambda:-1)()!=0:parser.error('Run this settings-only maintenance command as root')
    print(json.dumps(adopt(args.settings,args.site_id,args.origin_concurrency,args.cart_concurrency,
                           apply=args.apply,expected=args.expect_sha256),indent=2))
