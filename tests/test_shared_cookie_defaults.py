"""Shared UltraCache fallback, explicit choices and exact legacy transactions."""
import copy
import hashlib
import shutil
import unittest
from unittest.mock import Mock, patch

import test_profiles as http
import test_cookie_bridge as bridge_tests
from test_cookie_wire_contract import choices
import cookie_admin
import cookie_defaults
import cookie_control


class SharedDefaults(unittest.TestCase):
    def test_projection_preserves_basic_explicit_choices_and_signed_legacy_rules(self):
        self.assertEqual(cookie_defaults.fingerprint('basic'),
                         '369a1ae0eed8c42679f879b586b850178a8a655d814134a55a2a64438ca6c836')
        rules = cookie_admin.materialize(profile='ultracache')['rules']
        self.assertEqual({(r['match']['kind'], r['match']['value'], r['action']) for r in rules},
                         {('prefix', name, 'private') for name in
                          ('wordpress_logged_in_', 'wordpress_sec_', 'wp-postpass_')})
        central = choices(('exact', 'unknown_currency', 'variant'))
        site = choices(('exact', 'unknown_currency', 'shared'), ('exact', 'private_app', 'private'))
        wire = cookie_admin.response_rules(central, site, profile='ultracache')
        self.assertIn('shared\texact\tunknown_currency\n', wire)
        self.assertIn('private\texact\tprivate_app\n', wire)
        self.assertEqual(cookie_defaults.assessment({'kind': 'exact', 'value': 'unlisted_cookie'}, 'ultracache'), 'shared')
        from cookie_catalogue import load_catalogue
        rows=cookie_admin.table({'records':[{'id':'fixture','name':'unlisted_cookie',
            'provider':'Fixture','description':'Synthetic recognition entry'}]},load_catalogue(),profile='ultracache')
        row=next(r for r in rows if r['name']=='unlisted_cookie')
        self.assertEqual((row['action'],row['inherited_action'],row['active_rule']),('shared','shared',True))
        self.assertNotIn('separates',row['reason'])
        auth=next(r for r in rows if r['match']=={'kind':'prefix','value':'wordpress_logged_in_'})
        self.assertEqual(auth['inherited_action'],'private')
        self.assertIsNone(auth['mode_default_action'])
        rows=cookie_admin.table({'records':[]},load_catalogue(),central,site,profile='ultracache')
        currency=next(r for r in rows if r['match']=={'kind':'exact','value':'unknown_currency'})
        self.assertEqual(currency['inherited_action'],'variant')
        self.assertIsNone(currency['mode_default_action'])
        # Legacy schema-1 wire/journal rules remain literal, independent of the
        # current defaults. An old Variant is never changed during recovery.
        legacy = cookie_control.snapshot(choices(('exact', 'old_consent', 'variant')))
        expected = hashlib.sha256(cookie_control.canonical({'host': 'example.test', 'rules': [
            {'scope': 'central', 'match': {'kind': 'exact', 'value': 'old_consent'}, 'action': 'variant'}]})).hexdigest()
        self.assertEqual(cookie_control.effective_digest('example.test', legacy), expected)
        self.assertEqual(cookie_control.snapshot(legacy['central'], legacy['site']), legacy)

    def test_new_uc_apply_requires_authenticated_mode_but_legacy_and_basic_do_not(self):
        bridge = bridge_tests.bridge
        entry = dict(bridge_tests.site(True), profile='ultracache')
        operation = bridge.operation(entry, entry['cookie_integration'], bridge.snapshot({}, entry))
        self.assertEqual(operation['required_cookie_defaults_mode'], cookie_defaults.MODE)
        self.assertNotIn('required_cookie_defaults_mode', bridge.operation(
            entry, entry['cookie_integration'], cookie_control.snapshot(), kind='disconnect'))
        capabilities = {'scopedCookiePolicies': True}
        client = Mock(base_digest='a' * 64)
        client.call.return_value = {'capabilities': capabilities}
        with patch.object(bridge, 'client_for', return_value=client):
            with self.assertRaisesRegex(cookie_control.ControlError, 'Update UltraCache'):
                bridge.prepare_item(copy.deepcopy(operation), {}, lambda value: None)
            self.assertEqual(client.call.call_args_list, [unittest.mock.call('status')])
            capabilities['cookieDefaultsMode'] = cookie_defaults.MODE
            bridge.prepare_item(copy.deepcopy(operation), {}, lambda value: None)
            legacy = copy.deepcopy(operation); legacy.pop('required_cookie_defaults_mode')
            capabilities.pop('cookieDefaultsMode')
            bridge.prepare_item(legacy, {}, lambda value: None)
        basic = dict(entry, profile='basic')
        self.assertNotIn('required_cookie_defaults_mode', bridge.operation(
            basic, basic['cookie_integration'], bridge.snapshot({}, basic)))


@unittest.skipUnless(shutil.which('varnishtest'), 'Native Varnish required')
class NativeSharedDefaults(unittest.TestCase):
    run_policy = http.NativeProfiles.run_policy

    def test_unknown_cookies_share_html_without_replaying_origin_set_cookie(self):
        self.run_policy('ultracache', [http.origin('/public', 'shared',
            headers=['Vary: Cookie', 'Set-Cookie: unlisted_provider=first; Path=/; HttpOnly'],
            expect=['expect req.http.Cookie == <undef>'])], [
            http.get('/public', 'shared', cache='MISS'),
            'expect resp.http.Set-Cookie == "unlisted_provider=first; Path=/; HttpOnly"',
            http.get('/public', 'shared', ['Cookie: unlisted_provider=second; unknown_consent=no'], cache='HIT'),
            'expect resp.http.Set-Cookie == <undef>',
            http.get('/public', 'shared', ['Cookie: unlisted_provider=third; unknown_consent=yes'], cache='HIT'),
            'expect resp.http.Set-Cookie == <undef>'], tail='varnish v1 -expect MAIN.backend_req == 1')

    def test_basic_variants_explicit_overrides_and_application_privacy_remain(self):
        self.run_policy('basic', [http.origin('/vary', 'A', ['Vary: Cookie']),
                                 http.origin('/vary', 'B', ['Vary: Cookie'])], [
            http.get('/vary', 'A', ['Cookie: unlisted=A'], cache='MISS'),
            http.get('/vary', 'B', ['Cookie: unlisted=B'], cache='MISS'),
            http.get('/vary', 'A', ['Cookie: unlisted=A'], cache='HIT')])
        settings = choices(('exact', 'tier', 'variant'), ('exact', 'app_private', 'private'))
        self.run_policy('ultracache', [
            http.origin('/variant', 'A'), http.origin('/variant', 'B'),
            http.origin('/private', 'private'), http.origin('/login', 'logged-in'),
            http.origin('/origin-private', 'private-origin', cache='private, no-store'),
            http.origin('/response-private', 'private-A', ['Set-Cookie: app_private=A']),
            http.origin('/response-private', 'private-B', ['Set-Cookie: app_private=B']),
            http.origin('/response-variant', 'variant-A', ['Set-Cookie: tier=A']),
            http.origin('/response-variant', 'variant-B', ['Set-Cookie: tier=B'])], [
            http.get('/variant', 'A', ['Cookie: tier=A; unknown=A'], cache='MISS'),
            http.get('/variant', 'B', ['Cookie: tier=B; unknown=B'], cache='MISS'),
            http.get('/variant', 'A', ['Cookie: tier=A; unknown=C'], cache='HIT'),
            http.get('/private', 'private', ['Cookie: app_private=1'], cache='PASS'),
            http.get('/login', 'logged-in', ['Cookie: wordpress_logged_in_fixture=1'], cache='PASS'),
            http.get('/origin-private', 'private-origin', cache='PASS'),
            http.get('/response-private', 'private-A', cache='PASS'),
            'expect resp.http.Set-Cookie == "app_private=A"',
            http.get('/response-private', 'private-B', cache='PASS'),
            'expect resp.http.Set-Cookie == "app_private=B"',
            http.get('/response-variant', 'variant-A', cache='PASS'),
            'expect resp.http.Set-Cookie == "tier=A"',
            http.get('/response-variant', 'variant-B', cache='PASS'),
            'expect resp.http.Set-Cookie == "tier=B"'],
            config={'cookie_policies': settings})


if __name__ == '__main__':
    unittest.main()
