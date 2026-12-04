"""Two explicit native qualification scenarios; no clock-based pass criteria.

These are synthetic origins, not WordPress acceptance. The disposable candidate
uses the product wrapper/native tree selection without publishing a fabricated
qualification receipt. The installed service and administrator settings are never
changed. Cancellation releases fixture gates; no observation deadline is hidden
in a request, future or process wait.
"""
import concurrent.futures
import contextlib
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
import policy

def program(profile):
    site = dict(id='a'*32,domain='example.test',names=['example.test'],enabled=True,
                error='',token='b'*64,bypass=[],recv_vcl='',backend_vcl='',profile=profile)
    source = policy.render({site['id']:site},'e'*64,'f'*64,
                           cookie_module=Path(os.environ['SCP_TEST_COOKIE_MODULE']))
    marker = '.host = "127.0.0.1"; .port = "82";'
    assert source.count(marker) == 2
    return source.replace(marker,'.host = "127.0.0.1"; .port = "${s1_port}";')



@contextlib.contextmanager
def candidate(respond, parallel, after_response=None, cancel=None, evidence=None):
    errors = []
    class Origin(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def do_GET(self):
            try:
                body, fields = respond(self.path, self.headers)
                body = body.encode()
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Connection', 'close')
                self.send_header('Content-Type', 'text/html')
                for key, value in fields: self.send_header(key, value)
                self.end_headers(); self.wfile.write(body); self.wfile.flush()
                if after_response: after_response(self.path)
            except BaseException as error:
                errors.append(repr(error)); self.close_connection = True
                if cancel: cancel()
        def log_message(self, *args): pass
    origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    origin.daemon_threads = False
    thread = threading.Thread(target=origin.serve_forever); thread.start()
    process = None
    clients = {}; client_lock = threading.Lock()
    with tempfile.TemporaryDirectory(prefix='pesi-qualification-', dir='/var/lib') as folder:
        root = Path(folder)
        root.chmod(0o755)  # The ordinary native jail must read this owned policy.
        try:
            source = program('ultracache').replace('${s1_port}', str(origin.server_port))
            if parallel:
                # This is an explicit isolated qualification candidate, before
                # the runner has any evidence to admit a compatibility witness.
                # Its ordinary authenticated capability response remains false.
                module = os.environ['SCP_TEST_PESI_MODULE']
                source = source.replace('import std;', 'import pesi from '+json.dumps(module)+';\nimport std;', 1)
                marker = ' if (req.http.X-WV-Profile == "ultracache") { cookie_handoff.request_storage_managed(); }'
                assert source.count(marker) == 1
                source = source.replace(marker, marker+'\n cookie_handoff.parallel_esi_select(true);', 1)
                marker = '\n}\nsub scp_private_document_diagnostics {'
                assert source.count(marker) == 1
                source = source.replace(marker, '\n if (cookie_handoff.parallel_esi()) { pesi.activate(); }'+marker, 1)
            if evidence:
                evidence.add('candidate-vcl',parallel,hashlib.sha256(source.encode()).hexdigest())
            (root/'policy.vcl').write_text(source)
            with socket.socket() as reservation:
                reservation.bind(('127.0.0.1', 0)); port = reservation.getsockname()[1]
            with (root/'daemon.log').open('w+') as log:
                process = subprocess.Popen(['varnishd', '-F', '-n', str(root/'instance'),
                    '-f', str(root/'policy.vcl'), '-a', '127.0.0.1:'+str(port), '-T', 'none',
                    '-s', 'malloc,16m', '-p', 'feature=+esi_ignore_other_elements'], stdout=log, stderr=log)
                while True:
                    if process.poll() is not None:
                        log.seek(0); raise AssertionError(log.read())
                    try:
                        with socket.create_connection(('127.0.0.1', port)): break
                    except ConnectionRefusedError: time.sleep(.05)
                @contextlib.contextmanager
                def connection():
                    client = http.client.HTTPConnection('127.0.0.1', port, timeout=None)
                    with client_lock: clients[client] = None
                    try: yield client
                    finally:
                        client.close()
                        with client_lock: clients.pop(client, None)
                # Observe the real default-jail worker rather than inferring it
                # from a command-line flag or a successful listener connection.
                children = (Path('/proc')/str(process.pid)/'task'/str(process.pid)/'children').read_text().split()
                assert len(children) == 1
                status = (Path('/proc')/children[0]/'status').read_text()
                assert next(line for line in status.splitlines() if line.startswith('Uid:')).split()[2] != '0'
                if evidence: evidence.add('native-jail', parallel, 'non-root-worker')
                def get(client, path, visitor=None):
                    headers = {'Host':'example.test', 'X-Forwarded-Proto':'https', 'X-WV-Gateway':'e'*64}
                    if visitor: headers['Cookie'] = '_fbp='+visitor
                    try:
                        client.request('GET', path, headers=headers)
                        with client_lock: clients[client] = client.sock
                        response = client.getresponse()
                        return response.status, response.getheaders(), response.read().decode()
                    except BaseException:
                        if cancel: cancel()
                        raise
                def abort():
                    # The executor must not join while its HTTP waits depend on
                    # a later context exit. Release fixture work, close actual
                    # owned sockets and signal our Popen before executor join.
                    if cancel: cancel()
                    with client_lock: sockets = list(clients.values())
                    for sock in sockets:
                        if sock is not None:
                            try: sock.shutdown(socket.SHUT_RDWR)
                            except OSError: pass
                    if process is not None: process.terminate()
                get.cancel = abort
                yield connection, get
                if errors: raise AssertionError(errors)
        finally:
            if cancel: cancel()
            try:
                if process is not None:
                    process.terminate(); process.wait()
                    for child in locals().get('children', []):
                        if (Path('/proc')/child).exists():
                            raise RuntimeError('Qualification native worker remains after manager shutdown')
            finally:
                origin.shutdown(); origin.server_close(); thread.join()


class Evidence:
    def __init__(self):
        self.lock = threading.Lock(); self.events = []
    def add(self, *event):
        with self.lock: self.events.append(list(event))
    def save(self, case, inputs):
        inputs = dict(inputs, fixtureSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            cookieModuleSha256=hashlib.sha256(Path(os.environ['SCP_TEST_COOKIE_MODULE']).read_bytes()).hexdigest(),
            pesiModuleSha256=hashlib.sha256(Path(os.environ['SCP_TEST_PESI_MODULE']).read_bytes()).hexdigest())
        result = dict(id=case, passed=True,
            inputsDigest=hashlib.sha256(json.dumps(inputs,sort_keys=True).encode()).hexdigest(),
            observationsDigest=hashlib.sha256(json.dumps(self.events).encode()).hexdigest())
        output = os.environ.get('SCP_PESI_EVIDENCE_DIRECTORY')
        if output:
            path = Path(output); path.mkdir(exist_ok=True)
            (path/(case+'.json')).write_text(json.dumps(dict(result=result,inputs=inputs,events=self.events),indent=2))
        return result


@unittest.skipUnless(shutil.which('varnishd') and os.environ.get('SCP_TEST_PESI_MODULE') and
                     os.environ.get('SCP_TEST_COOKIE_MODULE'), 'Explicit owned native candidate required')
class ParallelESIQualification(unittest.TestCase):
    def test_public_siblings(self):
        evidence = Evidence()
        expected = '<html>P[A][B]Q</html>'
        for parallel in (False, True):
            entered = set(); lock = threading.Lock()
            both = threading.Event(); b_sent = threading.Event()
            def origin(path, headers):
                if path == '/parent':
                    return '<html>P[<esi:include src="/a"/>][<esi:include src="/b"/>]Q</html>', [
                        ('Cache-Control','public, max-age=120'), ('Surrogate-Control','ESI/1.0')]
                self.assertIn(path, ('/a','/b'))
                evidence.add('enter', parallel, path)
                with lock:
                    entered.add(path)
                    if len(entered) == 2: both.set()
                if parallel:
                    both.wait()
                    if path == '/a': b_sent.wait()
                return path[1:].upper(), [('Cache-Control','public, max-age=120')]
            def sent(path):
                if path not in ('/a','/b'): return
                evidence.add('sent', parallel, path)
                if path == '/b': b_sent.set()
            try:
                with candidate(origin, parallel, sent, lambda: (both.set(),b_sent.set()), evidence) as (connect, get):
                    with connect() as client:
                        status, fields, body = get(client, '/parent')
                    self.assertEqual((status,body),(200,expected))
                    self.assertFalse(any(k.lower()=='set-cookie' for k,v in fields))
                    self.assertFalse(any(k.lower().startswith('x-ultracache-vcl-parallel-esi-') for k,v in fields))
            finally:
                both.set(); b_sent.set()  # Explicit error/cancellation cleanup.
            events = [row for row in evidence.events if row[0] in ('enter','sent') and row[1] == parallel]
            if not parallel:
                self.assertEqual(events, [['enter',False,'/a'],['sent',False,'/a'],
                    ['enter',False,'/b'],['sent',False,'/b']])
            else:
                self.assertEqual({tuple(row) for row in events[:2]},
                    {('enter',True,'/a'),('enter',True,'/b')})
                self.assertEqual(events[2:],[['sent',True,'/b'],['sent',True,'/a']])
        evidence.save('parallel-public-siblings-v1', dict(parent=expected, children=2, overlap='event-gated'))

    def test_prepared_private_owners(self):
        evidence = Evidence(); calls = []; lock = threading.Lock()
        private = '/index.php?ultracache_esi=signed-private&esi_scope=private'
        escaped = private.replace('&','&amp;')
        template = '<html>[<esi:include src="'+escaped+'"/>][<esi:include src="/public-a"/>]['+\
                   '<esi:include src="'+escaped+'"/>][<esi:include src="/public-b"/>]</html>'
        # Fixed owner set exists before any request. Early cancellation releases
        # future handlers too, without racing a lazy dictionary insertion.
        gates = {visitor: threading.Event() for visitor in ('alpha', 'beta')}
        concurrent_phase = threading.Event()
        def origin(path, headers):
            phase = headers.get('X-UltraCache-Delivery-Phase')
            with lock: calls.append((path,phase))
            if phase == 'prepare':
                self.assertEqual(path,'/parent')
                visitor = headers.get('Cookie','').removeprefix('_fbp=')
                self.assertIn(visitor,('alpha','beta'))
                evidence.add('prepare',visitor)
                if concurrent_phase.is_set():
                    gate = gates[visitor]
                    gate.set()
                    other = gates['beta' if visitor=='alpha' else 'alpha']
                    other.wait()
                body = json.dumps(dict(schemaVersion=1,requestId=headers['X-UltraCache-Delivery-Request'],
                    originalUrl=headers['X-UltraCache-Delivery-Original-URL'],renderedFragments=[
                        dict(url=private,html='private:'+visitor,occurrences=2)]))
                return body,[('Cache-Control','private, no-store'),('Set-Cookie','owner='+visitor+'; Path=/; HttpOnly')]
            if path == '/parent':
                return template,[('Cache-Control','public, max-age=120'),('Surrogate-Control','ESI/1.0'),
                    ('X-UltraCache-ESI-Shared-Parent','1'),('X-UltraCache-ESI-Private-Count','2'),
                    ('X-UltraCache-Delivery-Prepare','/index.php?ultracache_delivery=signed'),
                    ('X-UltraCache-Delivery-Parent-Source','public-snapshot-v1')]
            self.assertIn(path,('/public-a','/public-b'))
            self.assertIsNone(headers.get('Cookie'))
            evidence.add('public',path)
            return path.removeprefix('/'),[('Cache-Control','public, max-age=0')]
        def check(get, client, visitor):
            status, fields, body = get(client,'/parent',visitor)
            self.assertEqual(status,200)
            self.assertEqual(body,'<html>[private:'+visitor+'][public-a][private:'+visitor+'][public-b]</html>')
            self.assertEqual([v for k,v in fields if k.lower()=='set-cookie'],['owner='+visitor+'; Path=/; HttpOnly'])
            self.assertEqual(dict(fields)['Cache-Control'],'private, no-store')
            evidence.add('delivered',visitor,hashlib.sha256(body.encode()).hexdigest())
        try:
            with candidate(origin, True, cancel=lambda: [event.set() for event in gates.values()], evidence=evidence) as (connect, get):
                with connect() as warm: check(get,warm,'alpha')
                concurrent_phase.set()
                def visit(visitor):
                    with connect() as client:
                        check(get,client,visitor)
                        check(get,client,visitor)  # Same real HTTP/1 connection.
                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    try:
                        list(pool.map(visit,('alpha','beta')))
                    except BaseException:
                        for event in gates.values(): event.set()
                        get.cancel()
                        raise
        finally:
            for event in gates.values(): event.set()
        self.assertEqual(calls.count(('/parent',None)),1)
        self.assertEqual(sum(phase=='prepare' for path,phase in calls),5)
        self.assertFalse(any(path==private for path,phase in calls))
        evidence.save('prepared-private-owners-v1', dict(owners=2,requests=5,privateOccurrences=2,
            publicChildren=2,privateTTL=0,keepalive=True))
