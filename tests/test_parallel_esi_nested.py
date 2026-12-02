"""Two native Webuzo composition cases with existing qualified binaries.

Only owned paths, loopback origin/admin endpoints and fixture routes relocate.
The real product policy, module publisher, native load/use/current-source owner
and unprivileged manager remain in use. No compiler, new witness, global flag,
core/panel edit or load scenario is part of this fixture. Requests and gates have
no fixture observation deadline. Native CLI connection/framing defaults and the
existing load owner's framing behavior are distinct. Resource data are actual
point snapshots, not peaks.
"""
import concurrent.futures
import contextlib
import copy
import gzip
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pwd
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SOURCE/'shared'), str(SOURCE/'src')]


@unittest.skipUnless(os.environ.get('SCP_NESTED_OWNED_ROOT'), 'Explicit owned native fixture required')
class NestedComposition(unittest.TestCase):
    def test_nested_gzip_onerror_and_resources(self):
        self.composition(False)

    def test_feature_on_all_continue_suppresses_error_bodies(self):
        self.composition(True)

    def composition(self, feature_on):
        import parallel_esi_state
        import routing
        import service
        import state as storage
        import native
        import policy
        import vcl_cli
        root = Path(os.environ['SCP_NESTED_OWNED_ROOT_ON' if feature_on else 'SCP_NESTED_OWNED_ROOT'])
        self.assertEqual(root.parent, Path('/var/lib'))
        self.assertTrue(root.name.startswith('webuzo-pesi-nested-'))
        self.assertEqual((root/'.owned-nested').read_text(), root.name)
        meta = json.loads((root/'fixture.private.json').read_text())
        config, store = root/'config', root/'state'
        cookie = config/'vmods/libvmod_cookie_handoff.so'
        events, snapshots, requests, errors = [], [], [], []
        lock = threading.Lock()
        leaf, sibling, release = threading.Event(), threading.Event(), threading.Event()
        mode = 'serial'
        failure = 'SYNTHETIC-HTTP503-COMPONENT'
        component = '' if feature_on else failure
        continuation = ' onerror="continue"' if feature_on else ''
        expected = '<html>BEGIN[<span>A{LEAF}'+component+'A-END</span>][B]END'+component+'TAIL'+'x'*8192+'</html>'

        def event(*row):
            with lock:
                events.append(list(row))
                with (root/'events.private.jsonl').open('a') as stream:
                    stream.write(json.dumps(list(row))+'\n')

        class Origin(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def do_GET(handler):
                try:
                    pieces = handler.path.strip('/').split('/')
                    self.assertEqual(len(pieces), 2)
                    selected, path = pieces
                    self.assertEqual(selected, mode)
                    event('enter', selected, path)
                    with lock: requests.append([selected, path])
                    prefix = '/'+selected+'/'
                    status = 200
                    if path == 'parent':
                        body = '<html>BEGIN[<esi:include src="'+prefix+'branch-a"'+continuation+'/>]['+\
                            '<esi:include src="'+prefix+'branch-b"'+continuation+'/>]END'+\
                            '<esi:include src="'+prefix+'fail-tail" onerror="continue"/>TAIL'+'x'*8192+'</html>'
                    elif path == 'branch-a':
                        body = '<span>A{<esi:include src="'+prefix+'good-leaf"'+continuation+'/>}'+\
                            '<esi:include src="'+prefix+'fail-leaf" onerror="continue"/>A-END</span>'
                    elif path == 'good-leaf':
                        leaf.set(); release.wait(); body = 'LEAF'
                    elif path == 'branch-b':
                        sibling.set()
                        if mode == 'parallel': release.wait()
                        body = 'B'
                    else:
                        self.assertIn(path, ('fail-leaf', 'fail-tail'))
                        release.wait()
                        status = 503; body = failure
                    raw = gzip.compress(body.encode(), mtime=0)
                    handler.send_response(status)
                    handler.send_header('Content-Type', 'text/html')
                    handler.send_header('Content-Encoding', 'gzip')
                    handler.send_header('Content-Length', str(len(raw)))
                    handler.send_header('Cache-Control', 'public, max-age=120' if status == 200 else 'private, no-store')
                    handler.send_header('Connection', 'close')
                    if path in ('parent', 'branch-a'): handler.send_header('Surrogate-Control', 'ESI/1.0')
                    handler.end_headers(); handler.wfile.write(raw); handler.wfile.flush()
                    event('sent', selected, path, status, len(raw))
                except BaseException as error:
                    errors.append(repr(error)); release.set(); leaf.set(); sibling.set()
                    handler.close_connection = True
            def log_message(handler, *args): pass

        origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
        origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
        origin_thread.start()
        process = None
        account = pwd.getpwnam('webuzo-varnish')
        originals = (service.ACTIVE, service.ADMIN_SECRET, service.CACHE, service.admin,
                     routing.CONFIG, storage.ROOT)
        real_candidate = parallel_esi_state.candidate
        def candidate(sites, cfg, directory, **kwargs):
            return real_candidate(sites, cfg, cookie_module=cookie, **kwargs)
        def port():
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); return sock.getsockname()[1]
        admin_port = port()
        admin_address = '127.0.0.1:'+str(admin_port)
        service.ACTIVE, service.ADMIN_SECRET, service.CACHE = config/'active.vcl', config/'admin.secret', root/'instance'
        routing.CONFIG, storage.ROOT = config, store
        def admin(*args):
            # Relocate the native endpoint only; every reply/load/source is real.
            if args and args[0] == 'vcl.load':
                return vcl_cli.load(admin_address, service.ADMIN_SECRET, *args[1:])
            return native.run('/usr/bin/varnishadm','-T',admin_address,'-S',service.ADMIN_SECRET,*args)
        service.admin = admin
        cfg = {'installed': True, 'control_port': 82, 'memory_mb': 64}
        site = dict(domain='example.test',id='a'*32,names=['example.test'],profile='ultracache',
                    token='b'*64,enabled=True,error='',parallel_esi=False,bypass=[],recv_vcl='',backend_vcl='')
        state = {site['id']:site}
        frontend = root/'listener/frontend.sock'
        def render(sites, cfg, parallel):
            source = policy.render(sites,'e'*64,'f'*64,cfg,parallel=parallel,cookie_module=cookie)
            # The product's control listener validation stays unchanged. Only
            # this fixture's synthetic origin is relocated after rendering.
            marker = '.host = "127.0.0.1"; .port = "82";'
            self.assertEqual(source.count(marker),2)
            return source.replace(marker,'.host = "127.0.0.1"; .port = "'+str(origin.server_port)+'";')
        result = {'passed': False, 'scope': 'native composition, not WordPress acceptance',
                  'nativeFeature': 'explicit isolated esi_include_onerror ON' if feature_on else
                      'unchanged +http2,+esi_ignore_other_elements; esi_include_onerror OFF',
                  'events': events, 'resources': snapshots, 'observations': [], 'requests': requests}

        identities = {}
        def resources(label):
            parent = Path('/proc')/str(process.pid)
            children = (parent/'task'/str(process.pid)/'children').read_text().split()
            processes = []
            for pid in [str(process.pid), *children]:
                proc = Path('/proc')/pid
                first = (proc/'stat').read_text()
                values = first.rsplit(')',1)[1].split()
                fields = dict(line.split(':',1) for line in (proc/'status').read_text().splitlines() if ':' in line)
                second = (proc/'stat').read_text().rsplit(')',1)[1].split()
                self.assertEqual(values[19],second[19], 'PID start time changed during a resource snapshot')
                identity = (int(pid),int(values[19]))
                role = 'manager' if int(pid) == process.pid else 'worker-child'
                self.assertEqual(int(fields['Uid'].split()[0]),account.pw_uid)
                processes.append(dict(pid=identity[0],startTimeTicks=identity[1],ppid=int(values[1]),
                    role=role,userCpuTicks=int(values[11]),systemCpuTicks=int(values[12]),
                    **{key:fields.get(key,'').strip() for key in ('Name','VmRSS','VmHWM','Threads')}))
                if role == 'manager':
                    previous = identities.setdefault(role,identity)
                    self.assertEqual(previous,identity)
            native_result = subprocess.run(['varnishstat','-1','-j','-n',str(root/'instance')],capture_output=True,text=True)
            self.assertEqual(native_result.returncode,0)
            counters = json.loads(native_result.stdout)['counters']
            chosen = ('MAIN.threads','MAIN.thread_queue_len','MAIN.threads_limited',
                      'MAIN.ws_client_overflow','MAIN.ws_backend_overflow')
            cpu = {}
            for line in Path('/proc/stat').read_text().splitlines():
                key,*values = line.split()
                if key == 'cpu' or re.fullmatch('cpu[0-9]+',key):cpu[key]=[int(value) for value in values]
            snapshots.append(dict(label=label,monotonicNs=time.monotonic_ns(),processes=processes,
                cpuClockTicksPerSecond=os.sysconf('SC_CLK_TCK'),systemCpuTicks=cpu,
                counters={key:counters[key]['value'] for key in chosen},
                scope='actual before/held/after point snapshots in the existing request; no extra load or peak/savings claim'))

        def request(path):
            class UnixHTTP(http.client.HTTPConnection):
                def __init__(self):super().__init__('localhost',timeout=None)
                def connect(self):
                    self.sock=socket.socket(socket.AF_UNIX);self.sock.connect(str(frontend))
            with contextlib.closing(UnixHTTP()) as client:
                client.request('GET',path,headers={'Host':'example.test','Accept-Encoding':'gzip','X-Forwarded-Proto':'https','X-WV-Gateway':'e'*64})
                response = client.getresponse(); fields = response.getheaders()
                try: raw, error = response.read(), None
                except http.client.IncompleteRead as incomplete:
                    raw, error = incomplete.partial, type(incomplete).__name__
                return response.status, fields, raw, error
        def private_control_header(name):
            name = name.lower()
            return (name.startswith('x-ultracache-vcl-') or name.startswith('x-scp-') or name in {
                'x-ultracache-token', 'x-ultracache-delivery-authorization',
                'x-ultracache-delivery-manifest', 'x-ultracache-delivery-prepare',
                'x-ultracache-delivery-request', 'x-ultracache-delivery-phase',
                'x-ultracache-delivery-original-url'})
        try:
            context = candidate(state, cfg, store, publish=True)
            self.assertEqual(context['states'][site['id']]['fingerprint'], meta['fingerprint'])
            self.assertTrue(context['states'][site['id']]['verified'])
            self.assertFalse(context['states'][site['id']]['effective'])
            service.write_vcl(config/'active.vcl',render(state,cfg,parallel=context))
            storage.write(config/'admin.secret',(secrets.token_urlsafe(48)+'\n').encode())
            os.chown(config/'admin.secret',0,account.pw_gid);(config/'admin.secret').chmod(0o640)
            log = (root/'native.private.log').open('wb')
            process = subprocess.Popen(['varnishd', '-F', '-j', 'none', '-n', str(root/'instance'), '-f', str(config/'active.vcl'),
                '-a', 'public='+str(frontend)+',mode=0666', '-T', admin_address,
                '-S', str(config/'admin.secret'), '-s', 'malloc,64m',
                '-p', 'feature=+http2,+esi_ignore_other_elements'+(',+esi_include_onerror' if feature_on else '')],
                stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                user=account.pw_uid,group=account.pw_gid,extra_groups=[],env=dict(os.environ,TMPDIR=str(root/'instance')))
            log.close()
            while True:
                if process.poll() is not None: self.fail('Owned native startup failed; inspect private log')
                try:
                    with socket.socket(socket.AF_UNIX) as probe:probe.connect(str(frontend))
                    if 'running' in admin('status'):break
                except (ConnectionRefusedError,FileNotFoundError,RuntimeError):pass
                time.sleep(.05)
            _,initial = service.load(render(state,cfg,parallel=context));admin('vcl.use',initial)
            self.assertEqual(service.current_source()[1].rstrip('\n'),render(state,cfg,parallel=context).rstrip('\n'))
            flags = admin('param.show','feature')
            active_flags = re.search(r'(?m)^\s*Value is:\s*([^\r\n]+)', flags)
            self.assertIsNotNone(active_flags)
            result['actualFeatureValue'] = active_flags[1]
            self.assertEqual('+esi_include_onerror' in active_flags[1], feature_on)
            for mode in ('serial', 'parallel'):
                if mode == 'parallel':
                    site['parallel_esi'] = True
                    selected = candidate(state,cfg,store)
                    rendered = render(state,cfg,parallel=selected)
                    _,generation = service.load(rendered);admin('vcl.use',generation)
                    self.assertEqual(service.current_source()[1].rstrip('\n'),rendered.rstrip('\n'))
                context = candidate(state, cfg, store)
                self.assertEqual(context['states'][site['id']]['fingerprint'], meta['fingerprint'])
                self.assertEqual(context['states'][site['id']]['effective'], mode == 'parallel')
                leaf.clear(); sibling.clear(); release.clear()
                resources(mode+'-before')
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(request, '/'+mode+'/parent')
                    # A terminal HTTP/native error must wake the observer even
                    # if no origin leaf was reached. This is not a watchdog.
                    future.add_done_callback(lambda completed: (leaf.set(),sibling.set()))
                    def require_held_request():
                        if future.done():
                            early = future.result()  # Preserve the actual error.
                            self.fail('Native request completed before the held origin stage: '+
                                      str(dict(status=early[0],wireError=early[3])))
                    try:
                        leaf.wait()
                        require_held_request()
                        if mode == 'parallel':
                            sibling.wait()
                            require_held_request()
                        self.assertFalse(errors)
                        self.assertFalse(future.done())
                        resources(mode+'-held')
                    finally: release.set()
                    status, fields, raw, wire_error = future.result()
                resources(mode+'-after')
                headers = {key.lower(): value for key, value in fields}
                try: html, gzip_error = gzip.decompress(raw).decode(), None
                except (OSError, EOFError, UnicodeError) as error:
                    html, gzip_error = None, type(error).__name__
                result['observations'].append({'mode': mode, 'status': status, 'encoding': headers['content-encoding'],
                    'wireSha256': hashlib.sha256(raw).hexdigest(), 'wireBytes': len(raw),
                    'wireError': wire_error, 'gzipError': gzip_error,
                    'htmlSha256': hashlib.sha256(html.encode()).hexdigest() if html is not None else None,
                    'completeOrderedHTML': html == expected,
                    'errorComponentOccurrences': html.count(failure) if html is not None else None,
                    'setCookieAbsent': not any(key.lower() == 'set-cookie' for key, value in fields),
                    'controlHeadersAbsent': not any(private_control_header(key) for key, value in fields),
                    'publicDiagnosticHeaderNames': sorted(key for key, value in fields
                        if key.lower().startswith('x-ultracache-') and not private_control_header(key))})
                (root/(mode+'-response.private.bin')).write_bytes(raw)
                self.assertEqual(status, 200)
                self.assertEqual(headers.get('content-encoding'), 'gzip')
                if mode == 'serial':
                    self.assertEqual(html, expected)
                    for path in ('parent', 'branch-a', 'branch-b', 'good-leaf', 'fail-leaf', 'fail-tail'):
                        self.assertEqual(requests.count([mode, path]), 1)
                self.assertTrue(result['observations'][-1]['setCookieAbsent'])
                self.assertTrue(result['observations'][-1]['controlHeadersAbsent'])
                self.assertIsNone(wire_error, 'Parallel wire delivery must preserve complete serial response')
                self.assertIsNone(gzip_error, 'Parallel gzip must remain complete')
                self.assertEqual(html, expected, 'Parallel error behavior must match the serial control')
            self.assertFalse(errors)
            result['passed'] = True
        finally:
            release.set(); leaf.set(); sibling.set()
            if process is not None: process.terminate(); process.wait()
            origin.shutdown(); origin.server_close(); origin_thread.join()
            (service.ACTIVE,service.ADMIN_SECRET,service.CACHE,service.admin,routing.CONFIG,storage.ROOT) = originals
            result['nativeStopped'] = process is None or process.poll() is not None
            result['errors'] = errors
            (root/'evidence.private.json').write_text(json.dumps(result, indent=2))


if __name__ == '__main__': unittest.main()
