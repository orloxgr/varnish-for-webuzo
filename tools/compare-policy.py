"""Explicit development check; never called by the plugin or installer."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--other',type=Path,required=True)
    parser.add_argument('--left-report',type=Path)
    parser.add_argument('--right-report',type=Path)
    parser.add_argument('--source-only',action='store_true',help='Compare product sources without historical test fixtures')
    args=parser.parse_args()
    if bool(args.left_report)!=bool(args.right_report):parser.error('Supply both parity reports together')
    root=Path(__file__).resolve().parents[1]
    digests={}
    for name in ('shared/native/cookie_handoff.c','shared/native/cookie_handoff.vcc','shared/native/delivery_continuation.c','shared/native/delivery_snapshot_backend.c','shared/native_build.py',
                 'shared/native/parallel_esi.c','shared/parallel_esi.py','shared/parallel_esi_vcl.py','shared/parallel_esi_projection.py','shared/parallel_esi_storage.py',
                 'shared/native/delivery_envelope.c','shared/native/delivery_envelope.h',
                 'shared/native/delivery_selection.c','shared/native/public_selection_registry.c','shared/native/selection_digest.c',
                 'shared/native/delivery_public_seed_wire.c','shared/native/delivery_public_seed_runtime.c','shared/native/delivery_fragments_wire.c','shared/native/delivery_fragments_wire.h','shared/native/delivery_fragments_runtime.c',
                 'shared/native/delivery_reuse_runtime.c','shared/native/delivery_request_stash.c','shared/native/reuse_authority.c','shared/native/mutation_backend.c',
                 'shared/native/engine/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/cache_req_stash.h',
                 'shared/native/engine/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/engine.json',
                 'shared/cache-policy.vcl','shared/vcl/core.vcl','shared/vcl/cookies.vcl',
                 'shared/vcl/cookie-delivery.vcl','shared/vcl/fragment-delivery.vcl','shared/vcl/http-cache.vcl',
                 'shared/vcl/aggressive.vcl','shared/vcl/cms-routes.vcl',
                 'shared/aggressive.py','shared/cms_routes.py','shared/cms_discovery.py','shared/cms_metadata.py','shared/cms_cookies.py',
                 'shared/vcl/representations.vcl','shared/public_selection.py','shared/vcl/public-selection.vcl','shared/vcl/ultracache-esi.vcl','shared/vcl/ultracache-private.vcl',
                 'shared/vcl_source.py','shared/VCL-ARCHITECTURE.md',
                 'shared/cookie_admin.py','shared/cookie_defaults.py','shared/cookie-defaults.json','shared/cookie_control.py','shared/cookie-assessments.json',
                 'shared/cookie-policies.json','shared/cookie_catalogue.py',
                 'shared/CONTRACT.md','shared/FRAGMENT-DELIVERY.md','shared/PUBLIC-FRAGMENT-SEED.md','shared/PUBLIC-SELECTION.md','shared/ESI-DELIVERY-DRAFT.md','shared/ESI-VALIDATION.md','shared/PRIVATE-TTL-DRAFT.md','shared/COOKIE-CONTROL.md','shared/cookie-recognition/recognition.json',
                 'shared/cookie-recognition/Open-Cookie-Database-LICENSE.txt',
                 'tests/shared_policy_cases.json','tests/shared_policy_parity.py','tests/test_cookie_wire_contract.py',
                 'tests/test_fragment_batch_wire.py','tests/test_public_seed_wire.py','tests/test_public_seed_runtime.py','tests/fixtures/fragment-delivery-wire-v1.json',
                 'tests/cookie_upgrade_case.py','tests/fixtures/cookie-defaults-2026.11.20.9.json','tests/fixtures/cookie-defaults-2026.11.20.10.json',
                 'tests/test_delivery_continuation.py','tests/test_delivery_envelope.py','tests/test_public_selection.py','tests/test_public_selection_runtime.py','tests/test_delivery_authorization.py','tests/test_private_fragment_ttl.py','tests/test_cold_personal_delivery.py','tests/test_private_document.py','tests/test_public_fragment_ttl.py','tests/test_fragment_http_failures.py','tests/test_recently_viewed_defaults.py',
                 'tests/test_request_no_store.py','tests/test_comment_cookie_defaults.py','tests/test_wcml_cookie_defaults.py','tests/test_aelia_cookie_defaults.py','tests/test_yith_cookie_defaults.py','tests/test_woocommerce_cart_defaults.py','tests/test_user_switching_defaults.py','tests/test_cookie_profiles.py','tests/cookie_profile_ui.mjs','tools/build-cookie-assessments.py'):
        if args.source_only and name.startswith('tests/'):
            continue
        left=(root/name).read_bytes();right=(args.other/name).read_bytes()
        if left!=right:raise SystemExit('Different shared content: '+name)
        digests[name]=hashlib.sha256(left).hexdigest()
    result=dict(identical_files=digests)
    if args.left_report:
        left=json.loads(args.left_report.read_text(encoding='utf-8'))
        right=json.loads(args.right_report.read_text(encoding='utf-8'))
        if left!=right:raise SystemExit('Native parity reports differ')
        if any(left.get(field)!=digests[name] for field,name in (
            ('policy_sha256','shared/cache-policy.vcl'),('cases_sha256','tests/shared_policy_cases.json'),
            ('catalogue_sha256','shared/cookie-policies.json'),('compiler_sha256','shared/cookie_catalogue.py'),
            ('source_loader_sha256','shared/vcl_source.py'),('admin_module_sha256','shared/cookie_admin.py'),('defaults_sha256','shared/cookie-defaults.json'),
            ('defaults_module_sha256','shared/cookie_defaults.py'))):
            raise SystemExit('The reports do not test these source files')
        modules = {name.removeprefix('shared/'): value for name, value in digests.items()
                   if name == 'shared/cache-policy.vcl' or name.startswith('shared/vcl/')}
        if left.get('policy_modules') != modules:
            raise SystemExit('The reports do not test all current VCL source modules')
        handoff={name.removeprefix('shared/'):value for name,value in digests.items()
                 if name.startswith('shared/native/') or name=='shared/native_build.py'}
        if left.get('handoff_sources') != handoff:
            raise SystemExit('The reports do not test the current native cookie handoff')
        cms={name.removeprefix('shared/'):value for name,value in digests.items() if name in
             ('shared/aggressive.py','shared/cms_routes.py','shared/cms_discovery.py','shared/cms_metadata.py','shared/cms_cookies.py')}
        if left.get('cms_sources')!=cms:raise SystemExit('The reports do not test the current CMS policy sources')
        cases=json.loads((root/'tests/shared_policy_cases.json').read_text(encoding='utf-8'))
        expected=[dict(case=case['name'],profile=profile,result='passed') for profile in ('basic','ultracache')
            for case in cases if profile in case.get('profiles',['basic','ultracache'])]
        if left['results']!=expected:raise SystemExit('The reports do not cover the complete shared suite')
        result['matching_native_runs']=len(expected)
    print(json.dumps(result,indent=2))


if __name__=='__main__':main()
