"""Real Nginx/Varnish overlap and rollback with traffic; no installed services."""
import copy
import http.client
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch
from test_backend import Boundaries
from test_cookie_delivery import proxy
import connections
import engine
import native
import routing
import service


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid()==0 and
                    native.NGINX.exists() and shutil.which('varnishd'),'Native Webuzo Linux/root required')
class OriginBridgeRuntime(unittest.TestCase):
    setUp=Boundaries.setUp
    tearDown=Boundaries.tearDown

    def exercise(self,fail,change_port=False):
        for value in range(900,1024):
            with socket.socket() as available:
                try:available.bind(('127.0.0.1',value))
                except OSError:continue
                port=value;break
        else:self.fail('No disposable privileged listener available')
        source_paths={name:str(self.config/('origin-'+name+'.sock')) for name in ('http','https')}
        def legacy(source):
            return re.sub(r'backend (plain|secure) \{ \.host = "127[.]0[.]0[.]1"; \.port = "[0-9]+";',
                lambda m:'backend '+m[1]+' { .path = "'+source_paths['http' if m[1]=='plain' else 'https']+'";',source)
        writes=[]
        def origin(path,headers,body):
            if body:writes.append(body.decode())
            return 'origin:'+path+':'+body.decode(),[('Cache-Control','public, max-age=60')]
        with proxy('basic',origin,transform=legacy,management=True,allow_post=True,request_body=True) as get:
            previous=dict(installed=True,sites={},gateway='e'*64,origin='f'*64,control_port=port,
                control_marker='a'*32,proxy_timeouts=dict(connect=300000,read=300000,send=300000))
            updated=copy.deepcopy(previous)
            if change_port:
                for candidate in range(port+1,1024):
                    with socket.socket() as available:
                        try:available.bind(('127.0.0.1',candidate))
                        except OSError:continue
                        updated['control_port']=candidate;break
                else:self.fail('No second disposable privileged listener available')
            backend='http://127.0.0.1:'+str(get.origin_endpoint[1])
            path=self.config/'origins.conf';old=''
            for scheme in ('http','https'):
                old+='server { listen unix:'+source_paths[scheme]+'; server_name _;\n'
                old+='if ($http_x_wv_origin != "'+previous['origin']+'") { return 403; }\nlocation / {\n'
                old+=routing.proxy(backend,origin=True,allowances=previous['proxy_timeouts'])+'}\n}\n'
            old+=connections.control(previous);path.write_text(old)
            service.ACTIVE.write_text(get.source)
            conf=self.config/'nginx.conf';pid=self.config/'nginx.pid'
            conf.write_text('worker_processes 1;\npid '+str(pid)+';\nerror_log '+str(self.config/'nginx.log')+' notice;\n'
                'events { worker_connections 128; }\nhttp { access_log off; include '+str(path)+'; }\n')
            log=(self.config/'daemon.log').open('w+')
            process=subprocess.Popen([str(native.NGINX),'-c',str(conf),'-g','daemon off;'],stdout=log,stderr=log)
            def stop():
                process.terminate();process.wait(timeout=10);log.close()
            try:
                until=time.monotonic()+5
                while not pid.exists() or not pid.read_text().strip():
                    if process.poll() is not None:self.fail('Owned Nginx exited: '+(self.config/'daemon.log').read_text())
                    if time.monotonic()>until:self.fail('Owned master not ready')
                    time.sleep(.025)
                def request(method,path,body=None):
                    c=http.client.HTTPConnection(*get.endpoint,timeout=5)
                    try:
                        c.request(method,path,body,headers=get.request_headers)
                        r=c.getresponse();return r.status,r.read().decode()
                    finally:c.close()
                first=request('GET','/initial')
                self.assertEqual(first,(200,'origin:/initial:'))
                new=get.source
                for address in source_paths.values():
                    new=new.replace('.path = "'+address+'";','.host = "127.0.0.1"; .port = "'+str(updated['control_port'])+'";')
                errors=[];checks=[];done=threading.Event();started=threading.Event()
                def traffic():
                    serial=0
                    while not done.is_set():
                        serial+=1;url='/during?visit='+str(serial)
                        body='write-'+str(serial) if serial%2 else None
                        try:
                            actual=request('POST' if body else 'GET',url,body)
                            if actual!=(200,'origin:'+url+':'+(body or '')):errors.append(actual)
                        except Exception as error:errors.append(type(error).__name__)
                        checks.append(serial);started.set();time.sleep(.005)
                thread=threading.Thread(target=traffic);thread.start();started.wait(timeout=5)
                failed=[False]
                def load(content):
                    candidate='owned_'+secrets.token_hex(6);vcl=self.config/(candidate+'.vcl');vcl.write_text(content)
                    current=next(line.split()[-1] for line in get.adm('vcl.list').splitlines() if line.strip().startswith('active'))
                    get.adm('vcl.load',candidate,str(vcl));return current,candidate
                def final_reload():
                    native.reload_nginx();connections.wait(updated)
                    if fail and not failed[0]:
                        failed[0]=True
                        until=time.monotonic()+5
                        while any(Path(p).exists() for p in source_paths.values()):
                            if time.monotonic()>until:self.fail('Old listeners not retired')
                            time.sleep(.025)
                        raise RuntimeError('Injected failure after native final reload')
                try:
                    with (patch.object(connections,'HTTP_ORIGIN',backend),patch.object(connections,'HTTPS_ORIGIN',backend),
                          patch.object(native,'NGINX_PID',pid),patch.object(native,'NGINX_CONFIG',conf),
                          patch.object(engine,'plans',side_effect=lambda a,b:[dict(path=str(path),before=path.read_text(),after=connections.render(b),mode=0o600)]),
                          patch.object(engine.policy,'render',return_value=new),
                          patch.object(service,'load',side_effect=load),patch.object(service,'admin',side_effect=get.adm),
                          patch.object(service,'running',return_value=True),patch.object(service,'prune'),
                          patch.object(engine,'reload_servers',side_effect=final_reload)):
                        expected_after=connections.render(updated)
                        if fail:
                            with self.assertRaisesRegex(RuntimeError,'Injected failure'):engine.apply(previous,updated)
                        else:engine.apply(previous,updated)
                finally:done.set();thread.join(timeout=10)
                self.assertFalse(thread.is_alive());self.assertTrue(checks);self.assertEqual(errors,[])
                self.assertEqual(len(writes),len(set(writes)),'POSTs must never be replayed')
                self.assertEqual(request('POST','/after','after'),(200,'origin:/after:after'))
                self.assertEqual(request('GET','/cached'),(200,'origin:/cached:'))
                cached=get('/cached');self.assertEqual(cached[0],200)
                self.assertEqual(dict(cached[1]).get('X-Webuzo-Varnish'),'HIT')
                self.assertFalse(engine.JOURNAL.exists())
                self.assertEqual(path.read_text(),old if fail else expected_after)
            finally:stop()

    def test_transition_serves_uncached_reads_and_writes_without_replay(self):self.exercise(False)
    def test_post_reload_failure_restores_old_transport_before_old_vcl(self):self.exercise(True)
    def test_connection_port_change_keeps_inflight_origin_traffic_serving(self):self.exercise(False,change_port=True)


if __name__=='__main__':unittest.main()
