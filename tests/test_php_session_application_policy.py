"""PHP session defaults defer to application admission and explicit choices."""
import copy
import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'shared'), str(ROOT/'src')]
import cookie_admin as admin
import cookie_defaults as defaults
from cookie_catalogue import load_catalogue
from test_cookie_profiles import dual
from test_cookie_wire_contract import compiled_selectors, selected_action, response_action
from test_cookie_delivery import proxy
from test_cms_cookie_choices import cache

NAMES = ('PHPSESSID', '__Secure-PHPSESSID')
FIXTURE = json.loads((ROOT/'tests/fixtures/php-session-defaults-2026.11.28.json').read_text(encoding='utf-8'))


class PhpSessionDefaults(unittest.TestCase):
    def test_only_two_bundled_execution_decisions_change(self):
        rows = defaults.defaults()['rules']
        rest = sorted((r['match']['kind'], r['match']['value'], r['actions']['basic'], r['actions']['ultracache'])
                      for r in rows if r['match']['value'] not in NAMES)
        digest = hashlib.sha256(json.dumps(rest,ensure_ascii=True,separators=(',',':')).encode()).hexdigest()
        self.assertEqual(len(rows), FIXTURE['baselineRuleCount'])
        self.assertEqual(digest, FIXTURE['unaffectedExecutionSha256'])
        for name in NAMES:
            self.assertEqual(defaults.rule_for(dict(kind='exact',value=name))['actions'],
                             dict(basic='shared',ultracache='shared'))

    def test_generated_snapshot_and_inference_keep_application_authority(self):
        expected = dict(defaults.defaults(), version=defaults.bundle()[1]['version'],
                        sourceRevision=defaults.bundle()[1]['sourceRevision'])
        self.assertEqual(json.loads((ROOT/'shared/cookie-defaults.json').read_text(encoding='utf-8')), expected)
        for name in NAMES:
            result = defaults.infer(name, 'PHP.net', 'Session identifier used by an application for login state')
            self.assertEqual(result['proposal'], 'shared')
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)/'synthetic.csv'; output = Path(folder)/'generated.json'
            fields = ['ID','Cookie / Data Key name','Platform','Domain','Description','Wildcard match','Data Controller']
            with source.open('w',newline='',encoding='utf-8') as stream:
                writer = csv.writer(stream); writer.writerow(fields)
                for index,name in enumerate(NAMES):
                    writer.writerow([str(index),name,'PHP.net','','Session identifier for application login',0,''])
            result = subprocess.run([sys.executable,str(ROOT/'tools/build-cookie-assessments.py'),
                '--source',str(source),'--revision','0'*40,'--output',str(output)],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            generated = json.loads(output.read_text(encoding='utf-8'))
        for row in generated['records'].values():
            self.assertEqual(row['actions'],dict(basic='shared',ultracache='shared'))
            self.assertEqual(row['method'],'existing-reviewed-execution-policy')

    def test_saved_site_and_central_actions_remain_authoritative_and_unchanged(self):
        for name in NAMES:
            for action in ('shared','variant','private'):
                central = dual(action,action,name=name)
                site = dual('private' if action!='private' else 'shared',
                            'variant' if action!='variant' else 'private',name=name)
                before = copy.deepcopy((central,site))
                for profile in ('basic','ultracache'):
                    self.assertEqual(response_action(admin.response_rules(central,profile=profile),name),action)
                    selected = site['rules'][0]['actions'][profile]
                    self.assertEqual(response_action(admin.response_rules(central,site,profile=profile),name),selected)
                    self.assertEqual(selected_action(compiled_selectors(admin.compile_vcl(central,site,profile=profile)),name),selected)
                self.assertEqual((central,site),before)


@unittest.skipUnless(shutil.which('varnishd'),'Native Varnish required; skip is not acceptance')
class NativePhpSessionPolicy(unittest.TestCase):
    def test_site_choices_override_central_choices_for_each_session_name(self):
        def origin(path,headers):
            return '<html>public parent</html>', [('Cache-Control','public, max-age=120'),('Vary','Cookie')]
        for profile in ('basic','ultracache'):
            for name in NAMES:
                for action in ('private','variant'):
                    with self.subTest(profile=profile,cookie=name,central=action), proxy(profile,origin,
                            policies=dual(action,action,name=name),
                            site_settings={'cookie_policies':dual('shared','shared',name=name)}) as get:
                        self.assertEqual(cache(get('/public',name+'=A')[1]),'MISS')
                        self.assertEqual(cache(get('/public',name+'=B')[1]),'HIT')
                    with self.subTest(profile=profile,cookie=name,site=action), proxy(profile,origin,
                            policies=dual('shared','shared',name=name),
                            site_settings={'cookie_policies':dual(action,action,name=name)}) as get:
                        expected=('PASS','PASS','PASS') if action=='private' else ('MISS','MISS','HIT')
                        for value,wanted in zip(('A','B','A'),expected):
                            self.assertEqual(cache(get('/public',name+'='+value)[1]),wanted)

    def test_public_html_has_one_object_across_session_values_and_absence(self):
        for profile in ('basic','ultracache'):
            calls=[]
            def origin(path,headers):
                calls.append(headers.get('Cookie'))
                return '<html>public parent</html>', [('Cache-Control','public, max-age=120'),('Vary','Cookie')]
            with self.subTest(profile=profile), proxy(profile,origin) as get:
                for name in NAMES:
                    path='/public-'+name
                    self.assertEqual(cache(get(path,name+'=A')[1]),'MISS')
                    self.assertEqual(cache(get(path,name+'=B')[1]),'HIT')
                    self.assertEqual(cache(get(path)[1]),'HIT')
                self.assertEqual(calls,[name+'=A' for name in NAMES])

    def test_real_response_cookie_goes_only_to_fetching_visitor(self):
        for profile in ('basic','ultracache'):
            def origin(path,headers):
                name=path.removeprefix('/')
                return '<html>public parent</html>', [('Cache-Control','public, max-age=120'),
                    ('Set-Cookie',name+'=issued-by-application; Path=/; HttpOnly')]
            with self.subTest(profile=profile), proxy(profile,origin) as get:
                for name in NAMES:
                    result=get('/'+name)
                    self.assertEqual(cache(result[1]),'MISS')
                    self.assertEqual(dict(result[1]).get('Set-Cookie'),name+'=issued-by-application; Path=/; HttpOnly')
                    for cookie in ('',name+'=another-visitor'):
                        result=get('/'+name,cookie)
                        self.assertEqual(cache(result[1]),'HIT')
                        self.assertNotIn('Set-Cookie',dict(result[1]))

    def test_origin_privacy_remains_authoritative_with_bundled_shared_sessions(self):
        signals = [('Cache-Control','private'),('Cache-Control','no-store'),
                   ('Cache-Control','no-cache'),('Surrogate-Control','no-store')]
        for profile in ('basic','ultracache'):
            def origin(path,headers):
                signal=signals[int(path.rsplit('-',1)[1])]
                fields=[signal] if signal[0]=='Cache-Control' else [('Cache-Control','public, max-age=120'),signal]
                return '<html>application private</html>', fields
            with self.subTest(profile=profile), proxy(profile,origin) as get:
                for name in NAMES:
                    for index in range(len(signals)):
                        for value in ('A','B'):
                            self.assertEqual(cache(get('/'+name+'-'+str(index),name+'='+value)[1]),'PASS')


if __name__=='__main__':
    unittest.main()
