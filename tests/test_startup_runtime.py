"""Isolated Linux SDK/startup and saturated-origin qualification.

No installed module, unit, route or application is modified. Run only on an
explicitly selected stage with WV_STARTUP_QUALIFICATION=1.
"""
import concurrent.futures
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT=Path(os.environ.get('WV_QUALIFIED_PACKAGE_ROOT',Path(__file__).resolve().parents[1]))
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'shared')]


def endpoint():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));return sock.getsockname()[1]


@unittest.skipUnless(sys.platform.startswith('linux') and os.environ.get('WV_STARTUP_QUALIFICATION')=='1',
                     'Explicit isolated Linux SDK stage required')
class StartupRuntime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import native_build
        cls.temp=tempfile.TemporaryDirectory(prefix='wvs-',dir=os.environ.get('WV_QUALIFICATION_ROOT','/var/lib'))
        cls.addClassCleanup(cls.temp.cleanup);cls.root=Path(cls.temp.name)
        cls.target=cls.root/'vmods';cls.target.mkdir()
        installed=Path(native_build.command('pkg-config','--variable=vmoddir','varnishapi'))
        cls.installed=[installed/'libvmod_cookie_handoff.so',installed/'cookie_handoff.build.json']
        cls.before={str(p):hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None for p in cls.installed}
        cls.library=native_build.build(target=cls.target,force=True)
        cls.build=json.loads((cls.target/'cookie_handoff.build.json').read_text())
        cls.nginx=('/usr/local/apps/nginx/sbin/nginx' if Path('/usr/local/apps/nginx/sbin/nginx').is_file() else shutil.which('nginx'))

    @classmethod
    def tearDownClass(cls):
        after={str(p):hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None for p in cls.installed}
        if after!=cls.before:raise AssertionError('Installed native outputs changed during isolated qualification')

    def spawn(self,args,log):
        handle=log.open('w+')
        process=subprocess.Popen([str(x) for x in args],stdout=handle,stderr=handle)
        def stop():
            if process.poll() is None:process.terminate()
            process.wait(timeout=15);handle.close()
        self.addCleanup(stop)
        return process

    def test_actual_cold_module_policy_and_http_readiness(self):
        import policy,startup
        folder=self.root/'startup';folder.mkdir()
        active=folder/'active.vcl';secret=folder/'secret';secret.write_text('synthetic-stage-secret')
        disabled=dict(id='a'*32,domain='disabled.test',names=['disabled.test'],enabled=False,error='',token='b'*64,profile='basic',bypass=[])
        with patch('connections.port',side_effect=lambda n:n):
            active.write_text(policy.render({disabled['id']:disabled},'e'*64,'f'*64,dict(control_port=endpoint()),cookie_module=self.library))
        # Compile the actual complete generated VCL before daemon startup.
        compiled=subprocess.run(['varnishd','-j','none','-C','-n',str(folder/'compile-cache'),'-f',str(active)],capture_output=True,text=True)
        self.assertEqual(compiled.returncode,0,compiled.stderr)
        port=endpoint();front=folder/'frontend.sock'
        process=self.spawn(['varnishd','-j','none','-F','-a','public='+str(front)+',mode=0600',
            '-T','127.0.0.1:'+str(port),'-S',secret,'-n',folder/'cache','-f',active,'-s','malloc,16m'],folder/'daemon.log')
        def managed():
            return dict(LoadState='loaded',ActiveState='activating' if process.poll() is None else 'failed',
                        SubState='start-post',MainPID=str(process.pid))
        import service
        class Unavailable(RuntimeError):pass
        def admin(*args):
            result=subprocess.run(['varnishadm','-T','127.0.0.1:'+str(port),'-S',str(secret),*args],capture_output=True,text=True)
            if result.returncode:raise Unavailable('Isolated CLI not ready')
            return result.stdout
        startup.wait(managed,service._process,admin,Unavailable,front)
        self.assertTrue(front.is_socket());self.assertIsNone(process.poll())
        self.assertEqual(admin('status').strip(),'Child in state running')
        self.assertTrue(startup.frontend_ready(front))
        self.assertIn('signature',self.build)

    def test_saturated_origin_isolates_sites_hits_static_aliases_and_fallback(self):
        import browser_cache,connections,policy,routing,startup
        folder=self.root/'admission';folder.mkdir();(folder/'static.css').write_text('/* stage static */')
        admitted=threading.Condition();release=threading.Event();calls=[];entered=[]
        self.addCleanup(release.set)
        class Origin(BaseHTTPRequestHandler):
            def do_GET(handler):
                with admitted:
                    calls.append((handler.headers.get('Host'),handler.path))
                    if handler.path.startswith('/hold'):
                        entered.append(handler.path);admitted.notify_all()
                if handler.path.startswith('/hold'):release.wait(20)
                body=('stage:'+handler.path).encode()
                handler.send_response(200)
                handler.send_header('Cache-Control','public, max-age=120' if handler.path=='/cached' else 'private, no-store')
                handler.send_header('Content-Type','text/html');handler.send_header('Content-Length',str(len(body)))
                handler.end_headers();handler.wfile.write(body)
            def do_POST(handler):
                calls.append(('POST',handler.path));handler.do_GET()
            def log_message(handler,*args):pass
        origin=ThreadingHTTPServer(('127.0.0.1',0),Origin)
        origin_thread=threading.Thread(target=origin.serve_forever,daemon=True);origin_thread.start()
        self.addCleanup(origin.server_close);self.addCleanup(origin.shutdown)
        def site(identity,name,guard=None):
            return dict(id=identity*32,domain=name,names=[name,'www.'+name],enabled=True,error='',token='b'*64,
                        profile='basic',bypass=[],origin_concurrency=guard)
        first=site('a','first.test',2);second=site('c','second.test')
        first['origin_cart_concurrency']=1
        config=dict(sites={first['id']:first,second['id']:second},origin='f'*64,gateway='e'*64,
                    control_port=endpoint(),control_marker='d'*32)
        front=folder/'frontend.sock';admin_port=endpoint();secret=folder/'secret';secret.write_text('stage-only-secret')
        with patch.object(connections,'port',side_effect=lambda n:n):
            source=policy.render(config['sites'],config['gateway'],config['origin'],config,cookie_module=self.library)
            active=folder/'active.vcl';active.write_text(source)
            backend='http://127.0.0.1:'+str(origin.server_port)
            with patch.object(connections,'HTTP_ORIGIN',backend),patch.object(connections,'HTTPS_ORIGIN',backend):
                origins=connections.render(config)
            port=endpoint();text=''
            for site_row in (first,second):
                text+='server { listen 127.0.0.1:'+str(port)+'; server_name '+' '.join(site_row['names'])+'; root '+str(folder)+';\n'
                text+=routing.domain(site_row,config['gateway'],config=config).replace('/run/varnish-for-webuzo-cache/frontend.sock',str(front))+'}\n'
        conf=folder/'nginx.conf'
        conf.write_text('user root;\nworker_processes 2;\npid '+str(folder/'nginx.pid')+';\nerror_log '+str(folder/'nginx.log')+' notice;\n'
            'events { worker_connections 128; }\nhttp { access_log off; '+origins+browser_cache.maps(config['sites'],config)+text+'}\n')
        checked=subprocess.run([self.nginx,'-t','-c',str(conf),'-p',str(folder)],capture_output=True,text=True)
        self.assertEqual(checked.returncode,0,checked.stderr)
        varnish=self.spawn(['varnishd','-j','none','-F','-a','public='+str(front)+',mode=0600','-T','127.0.0.1:'+str(admin_port),
            '-S',secret,'-n',folder/'cache','-f',active,'-s','malloc,16m'],folder/'varnish.log')
        nginx=self.spawn([self.nginx,'-c',conf,'-p',folder,'-g','daemon off;'],folder/'nginx-daemon.log')
        def request(path,host='first.test',method='GET',origin_direct=False):
            client=http.client.HTTPConnection('127.0.0.1',config['control_port'] if origin_direct else port,timeout=10)
            headers={'Host':host}
            if origin_direct:headers.update({'X-WV-Origin':config['origin'],'X-Forwarded-Proto':'http'})
            try:
                client.request(method,path,headers=headers);response=client.getresponse();body=response.read()
                return response.status,dict((k.lower(),v) for k,v in response.getheaders()),body
            finally:client.close()
        deadline=time.monotonic()+15
        while True:
            if nginx.poll() is not None or varnish.poll() is not None:self.fail('An isolated daemon exited before readiness')
            try:
                if front.exists() and startup.frontend_ready(front) and request('/ready')[0]==200:break
            except (OSError,http.client.HTTPException):pass
            if time.monotonic()>deadline:self.fail('Isolated HTTP pipeline never became ready')
            time.sleep(.025)
        self.assertEqual(request('/cached')[0],200)
        self.assertEqual(request('/cached')[1].get('x-webuzo-varnish'),'HIT')
        def blocked_pair(prefix):
            pool=concurrent.futures.ThreadPoolExecutor(max_workers=2)
            futures=[pool.submit(request,'/hold-'+prefix+'-'+str(i),host) for i,host in enumerate(('first.test','www.first.test'))]
            with admitted:self.assertTrue(admitted.wait_for(lambda:len(entered)>=2,timeout=5),'Both synthetic origin slots must be occupied')
            return pool,futures
        pool,futures=blocked_pair('active')
        try:
            before=len(calls)
            self.assertEqual(request('/overflow')[0],503)
            self.assertEqual(len(calls),before,'Rejected work escaped into the origin')
            self.assertEqual(request('/healthy','second.test')[0],200)
            self.assertEqual(request('/cached')[1].get('x-webuzo-varnish'),'HIT')
            self.assertEqual(request('/static.css')[1].get('x-webuzo-varnish'),'STATIC')
        finally:
            release.set()
            for future in futures:self.assertEqual(future.result(timeout=10)[0],200)
            pool.shutdown()
        # A cart flood must not consume the aggregate budget's remaining slot.
        release.clear();entered.clear()
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as cart_pool:
            cart=cart_pool.submit(request,'/hold-cart?add-to-cart=123')
            try:
                with admitted:self.assertTrue(admitted.wait_for(lambda:len(entered)==1,timeout=5))
                self.assertEqual(request('/cart?add-to-cart=456','www.first.test')[0],503)
                self.assertEqual(request('/legitimate-uncached')[0],200)
                self.assertEqual(request('/healthy-again','second.test')[0],200)
            finally:release.set();self.assertEqual(cart.result(timeout=10)[0],200)
        varnish.terminate();varnish.wait(timeout=15)
        self.assertEqual(request('/fallback')[1].get('x-webuzo-varnish'),'FALLBACK')
        release.clear();entered.clear();pool,futures=blocked_pair('fallback')
        try:
            before=len(calls)
            self.assertEqual(request('/fallback-overflow')[0],503)
            self.assertEqual(request('/write',method='POST')[0],503)
            self.assertEqual(len(calls),before,'Outage bypassed admission or replayed a write')
            self.assertEqual(request('/fallback-healthy','second.test')[0],200)
            self.assertEqual(request('/static.css')[0],200)
        finally:
            release.set()
            for future in futures:self.assertEqual(future.result(timeout=10)[0],200)
            pool.shutdown()
        self.assertFalse(any(host=='POST' for host,path in calls))


if __name__=='__main__':unittest.main(verbosity=2)
