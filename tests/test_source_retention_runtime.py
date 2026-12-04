"""Synthetic native transport cases; not WordPress/provider or browser proof."""
import copy
import contextlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import select
import socket
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from test_cookie_delivery import proxy, cookies
from test_cold_public_selection import Application, choices
from test_inline_selection_runtime import InlineApplication
from test_delivery_continuation import envelope
from test_guest_publication import GUEST_POLICY
from test_public_selection_runtime import control


class RetentionApplication(InlineApplication):
    def __init__(self):
        super().__init__()
        self.actual = []
        self.before_emit = None
        self.source_ttl = None

    def __call__(self, path, headers):
        self.actual.append(dict(headers))
        if headers.get('X-UltraCache-Delivery-Phase') == 'prepare':
            return Application.__call__(self,path,headers)
        actual = dict(headers)
        encoding_headers = dict(headers)
        encoding_headers['X-UltraCache-Delivery-Inline-Selection-Version'] = '1'
        raw, response = super().__call__(path,encoding_headers)
        self.wire[-1] = actual
        self.assert_retention = actual.get('X-UltraCache-Delivery-Source-Retention-Version')
        if actual.get('X-UltraCache-Delivery-Inline-Selection-Version') != '2':
            return raw,response
        value = json.loads(raw)
        parts = value.pop('inlineSelection')
        selected = copy.deepcopy(parts['sourcePublic'])
        selected.pop('publicSource')
        selected['cookieUpdates'] = []
        selected['renderedFragments'] = json.loads(envelope(actual,actual.get('X-Test-Visitor','guest')))['renderedFragments']
        value['personalSelection'] = dict(selectedPublic=selected,sourcePublic=parts['sourcePublic'],
                                         guestPublic=parts['guestPublic'])
        if self.source_ttl is not None:
            value['personalSelection']['sourcePublic']['publicParent']['freshRemaining'] = self.source_ttl
        if self.before_emit:
            callback,self.before_emit = self.before_emit,None
            callback()
        response = [(k,v) for k,v in response if k != 'X-UltraCache-Delivery-Inline-Selection-Version']
        return json.dumps(value),response+[('X-UltraCache-Delivery-Inline-Selection-Version','2')]


@unittest.skipUnless(shutil.which('varnishd'),'Native Varnish required; skipped is not qualification')
class SourceRetentionRuntime(unittest.TestCase):
    @contextlib.contextmanager
    def observed(self,app,**kwargs):
        with proxy('ultracache',app,policies=choices(('actual_session','shared')),**kwargs) as get:
            try: yield get
            finally:
                output = os.environ.get('OWNED_ASSESSMENT_OUTPUT')
                if output:
                    result = subprocess.run(['varnishlog','-n',str(get.instance),'-d','-g','request'],capture_output=True,text=True)
                    Path(output,self._testMethodName+'.vsl').write_text(result.stdout+result.stderr)
                    Path(output,self._testMethodName+'.requests.json').write_text(json.dumps([
                        {k:r.get(k) for k in ('X-UltraCache-Delivery-Phase','X-UltraCache-Delivery-Public-Source-Role',
                            'X-UltraCache-Delivery-Inline-Selection-Version','X-UltraCache-Delivery-Source-Retention-Version')}
                        for r in app.actual],indent=2))

    def declare(self,get,retention='1',fragment_caching=None):
        extra = {
            'X-UltraCache-Public-Selection-Public-Source-Version':'1',
            'X-UltraCache-Public-Selection-Public-Source-Projection-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Version':'1',
            'X-UltraCache-Public-Selection-Guest-Policy':GUEST_POLICY,
            'X-UltraCache-Public-Selection-Inline-Version':'1',
            'X-UltraCache-Public-Selection-Inline-Cookie-Version':'1',
            'X-UltraCache-Public-Selection-Reuse-Version':'1',
            'X-UltraCache-Public-Selection-Reuse-Policy':'c'*64}
        if retention is not None:extra['X-UltraCache-Public-Selection-Source-Retention-Version'] = retention
        if fragment_caching is not None:
            extra.update({'X-UltraCache-Fragment-Delivery-Version':'1',
                'X-UltraCache-Fragment-Delivery-Route':'/index.php',
                'X-UltraCache-Fragment-Caching-Enabled':str(int(fragment_caching))})
        self.declaration_headers = extra
        response = control(get,enabled=True,names='',extra=extra)
        self.assertEqual(response[0],200,response)
        self.assertEqual(response[1].get('X-UltraCache-VCL-Public-Selection-Source-Retention-Version'),retention)

    def test_invalid_version_does_not_replace_the_accepted_retention_declaration(self):
        app = RetentionApplication()
        with self.observed(app) as get:
            self.declare(get)
            invalid = dict(self.declaration_headers)
            invalid['X-UltraCache-Public-Selection-Source-Retention-Version'] = '2'
            self.assertEqual(control(get,enabled=True,names='',extra=invalid)[0],400)
            probe = control(get)
            self.assertEqual(probe[0],200,probe)
            self.assertEqual(probe[1].get('X-UltraCache-VCL-Public-Selection-Source-Retention-Version'),'1')

    def test_browser_copy_cannot_request_retention_without_an_accepted_declaration(self):
        app = RetentionApplication()
        with self.observed(app) as get:
            self.declare(get,retention=None)
            first = get('/source-spoof',extra={'X-UltraCache-Delivery-Source-Retention-Version':'1'})
            self.assertEqual((first[0],first[2]),(200,'<html>complete public guest</html>'))
            self.assertIsNone(app.assert_retention)
            self.assertEqual(len(app.calls),1)

    def test_fragment_storage_off_does_not_disable_pure_raw_parent_retention(self):
        app = RetentionApplication()
        with self.observed(app) as get:
            self.declare(get,fragment_caching=False)
            first = get('/source-fragments-off',cookie='actual_session=A',extra={'X-Test-Visitor':'A'})
            self.assertEqual((first[0],first[2]),(200,'<html>parent[private:A][private:A][nonce:A]</html>'))
            second = get('/source-fragments-off',cookie='actual_session=B',extra={'X-Test-Visitor':'B'})
            self.assertEqual((second[0],second[2]),(200,'<html>parent[private:B][private:B][nonce:B]</html>'))
            self.assertEqual([r.get('X-UltraCache-Delivery-Phase') for r in app.actual],['public-select','prepare'])

    def test_negotiated_v1_late_source_refusal_keeps_existing_private_fallback(self):
        class LateRefusal(RetentionApplication):
            def __call__(self,path,headers):
                raw,fields = super().__call__(path,headers)
                if headers.get('X-UltraCache-Delivery-Inline-Selection-Version') == '1':
                    value = json.loads(raw);source = value['inlineSelection']['sourcePublic']
                    selected = copy.deepcopy(source);selected.pop('publicSource')
                    selected.update(cookieUpdates=[],renderedFragments=json.loads(envelope(headers,'guest'))['renderedFragments'])
                    selected['publicParent']['freshRemaining'] = 0
                    value['inlineSelection'] = dict(selectedPublic=selected)
                    raw = json.dumps(value)
                return raw,fields
        app = LateRefusal()
        with self.observed(app) as get:
            self.declare(get)
            first = get('/source-late-refusal')
            self.assertEqual((first[0],first[2]),(200,'<html>parent[private:guest][private:guest][nonce:guest]</html>'))
            self.assertEqual(len(app.calls),1);self.assertEqual(len(cookies(first[1])),2)
            second = get('/source-late-refusal',cookie='actual_session=A',extra={'X-Test-Visitor':'A'})
            self.assertEqual((second[0],second[2]),(200,'<html>parent[private:A][private:A][nonce:A]</html>'))
            self.assertEqual([r.get('X-UltraCache-Delivery-Phase') for r in app.actual],['public-select','public-select'])

    def test_v1_guest_also_retains_raw_parent_without_another_origin_render(self):
        app = RetentionApplication()
        with self.observed(app) as get:
            self.declare(get)
            first = get('/retained-source')
            self.assertEqual((first[0],first[2]),(200,'<html>complete public guest</html>'))
            self.assertEqual(app.assert_retention,'1')
            self.assertEqual(len(app.calls),1)
            self.assertEqual(len(cookies(first[1])),2)
            personal = get('/retained-source',cookie='actual_session=A',extra={'X-Test-Visitor':'A'})
            self.assertEqual(personal[0],200,personal)
            self.assertEqual(personal[2],'<html>parent[private:A][private:A][nonce:A]</html>')
            self.assertEqual([r.get('X-UltraCache-Delivery-Phase') for r in app.actual],['public-select','prepare'])
            self.assertIsNone(app.actual[0].get('X-UltraCache-Delivery-Reuse-Candidate-Version'))
            self.assertEqual(app.actual[1].get('X-UltraCache-Delivery-Reuse-Candidate-Version'),'1')
            self.assertEqual(cookies(personal[1]),[])

    def test_v2_guest_refusal_retains_pure_source_and_preserves_original_owner_once(self):
        app = RetentionApplication()
        with self.observed(app) as get:
            self.declare(get)
            first = get('/retained-personal',cookie='actual_session=A',extra={'X-Test-Visitor':'A'})
            self.assertEqual(first[0],200,first)
            self.assertEqual(first[2],'<html>parent[private:A][private:A][nonce:A]</html>')
            self.assertEqual(app.assert_retention,'1')
            self.assertEqual(len(app.calls),1)
            self.assertEqual(len(cookies(first[1])),2)
            second = get('/retained-personal',cookie='actual_session=B',extra={'X-Test-Visitor':'B'})
            self.assertEqual(second[0],200,second)
            self.assertEqual(second[2],'<html>parent[private:B][private:B][nonce:B]</html>')
            self.assertEqual([r.get('X-UltraCache-Delivery-Phase') for r in app.actual],['public-select','prepare'])
            self.assertIsNone(app.actual[0].get('X-UltraCache-Delivery-Reuse-Candidate-Version'))
            self.assertEqual(app.actual[1].get('X-UltraCache-Delivery-Reuse-Candidate-Version'),'1')
            self.assertEqual(cookies(second[1]),[])

    def test_real_public_purge_denies_raw_admission_without_repeating_the_selected_owner(self):
        app = RetentionApplication()
        with self.observed(app,management=True) as get:
            self.declare(get)
            def purge():
                result = control(get,'host-ban',scope=None,extra={'X-UltraCache-Object-Expression':
                    'obj.http.X-Cache-Object-Host == "example.test" && obj.http.X-Cache-Object-URL ~ ".*"'})
                self.assertEqual(result[0],200,result)
            app.before_emit = purge
            first = get('/source-purge',cookie='actual_session=A',extra={'X-Test-Visitor':'A'})
            self.assertEqual((first[0],first[2]),(200,'<html>parent[private:A][private:A][nonce:A]</html>'))
            self.assertEqual(len(app.calls),1)
            self.assertEqual(len(cookies(first[1])),2)
            second = get('/source-purge',cookie='actual_session=B',extra={'X-Test-Visitor':'B'})
            self.assertEqual((second[0],second[2]),(200,'<html>parent[private:B][private:B][nonce:B]</html>'))
            self.assertEqual([r.get('X-UltraCache-Delivery-Phase') for r in app.actual],['public-select','public-select'])

    def test_source_expires_at_actual_virtual_fetch_before_any_raw_bytes_are_admitted(self):
        app = RetentionApplication(); app.source_ttl = 1
        with socket.socket() as barrier:
            barrier.bind(('127.0.0.1',0)); barrier.listen(1)
            endpoint = '127.0.0.1:'+str(barrier.getsockname()[1])
            def gate(source):
                self.assertEqual(source.count('import std;'),1)
                source = source.replace('import std;','import std;\nimport vtc;')
                needle = 'sub vcl_backend_response {'
                self.assertEqual(source.count(needle),1)
                return source.replace(needle,needle+'\n if (bereq.http.X-UltraCache-Delivery-Phase == "parent-snapshot" && beresp.http.X-SCP-Public-Fill) { vtc.barrier_sync('+json.dumps(endpoint)+',0s); }',1)
            with self.observed(app,transform=gate) as get:
                self.declare(get)
                with ThreadPoolExecutor(max_workers=1) as owner:
                    response = owner.submit(get,'/source-expiry',cookie='actual_session=A',extra={'X-Test-Visitor':'A'})
                    connection = None
                    try:
                        while not response.done():
                            if select.select([barrier],[],[],.01)[0]:
                                connection,_ = barrier.accept(); break
                        self.assertIsNotNone(connection,'Actual virtual source never reached the fetch boundary')
                        # The publication budget is real time; hold this exact
                        # pre-VFP boundary until that one-second budget expires.
                        until = time.monotonic()+1.1
                        while time.monotonic()<until:time.sleep(.02)
                    finally:
                        if connection is not None:connection.close()
                    first = response.result()
                self.assertEqual((first[0],first[2]),(200,'<html>parent[private:A][private:A][nonce:A]</html>'))
                self.assertEqual(len(app.calls),1)
                self.assertEqual(len(cookies(first[1])),2)
                # Omit the next source rather than entering that barrier again.
                app.source_ttl = 0
                second = get('/source-expiry',cookie='actual_session=B',extra={'X-Test-Visitor':'B'})
                self.assertEqual((second[0],second[2]),(200,'<html>parent[private:B][private:B][nonce:B]</html>'))
                self.assertEqual([r.get('X-UltraCache-Delivery-Phase') for r in app.actual],['public-select','public-select'])
