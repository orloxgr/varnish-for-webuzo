"""Readiness needs serving HTTP and a stable manager, not just systemd active."""
import ast
import os
import http.client
import importlib.util
from pathlib import Path
import socket
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(os.environ.get('WV_QUALIFIED_PACKAGE_ROOT',Path(__file__).resolve().parents[1]))
sys.path.insert(0,str(ROOT/'src'))
import startup


class Startup(unittest.TestCase):
    @unittest.skipUnless(hasattr(socket,'AF_UNIX'),'Unix sockets require the Linux qualification stage')
    def test_real_socket_refusal_and_observed_child_failures(self):
        managed=dict(LoadState='loaded',ActiveState='activating',SubState='start-post',MainPID='123')
        process=lambda pid:dict(pid=pid,start=100)
        with tempfile.TemporaryDirectory(prefix='wvs-') as folder:
            path=str(Path(folder)/'http.sock')
            for status,cache,accepted in ((403,'no-store',True),(200,'no-store',False),(403,'public',False)):
                with self.subTest(status=status,cache=cache),socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
                    listener.bind(path);listener.listen(1);requests=[]
                    def serve():
                        peer,_=listener.accept()
                        with peer:
                            requests.append(peer.recv(4096))
                            peer.sendall(('HTTP/1.1 '+str(status)+' Test\r\nCache-Control: '+cache+'\r\nContent-Length: 0\r\n\r\n').encode())
                    thread=threading.Thread(target=serve);thread.start()
                    try:
                        if accepted:startup.wait(lambda:managed,process,lambda *args:'Child in state running',ConnectionError,path)
                        else:
                            with self.assertRaisesRegex(RuntimeError,'HTTP socket'):
                                startup.wait(lambda:managed,process,lambda *args:'Child in state running',ConnectionError,path)
                    finally:thread.join(3)
                    self.assertFalse(thread.is_alive())
                    self.assertTrue(requests[0].startswith(b'PURGE / HTTP/1.1\r\nHost: startup-'))
                    self.assertNotIn(b'Token',requests[0]);self.assertNotIn(b'Gateway',requests[0])
                Path(path).unlink(missing_ok=True)
        for state,child in ((dict(managed,ActiveState='inactive'),''),(dict(managed,SubState='auto-restart'),''),
                            (dict(managed,MainPID='0'),''),
                            (managed,'Child in state died, (restarting)')):
            with self.subTest(state=state,child=child),patch.object(startup,'frontend_ready') as probe:
                with self.assertRaises(RuntimeError):startup.wait(lambda:state,process,lambda *args:child,ConnectionError,'unused')
                probe.assert_not_called()
        with patch.object(startup,'frontend_ready',return_value=True):
            observations=iter((dict(pid=123,start=100),dict(pid=123,start=101)))
            with self.assertRaisesRegex(RuntimeError,'manager exited'):
                startup.wait(lambda:managed,lambda pid:next(observations),lambda *args:'Child in state running',ConnectionError,'unused')

    def test_exact_unit_upgrade_and_preparation_failure_is_a_condition_skip(self):
        # Execute the production unit renderers without importing Linux-only
        # inventory bindings on the developer's operating system.
        tree=ast.parse((ROOT/'src/service.py').read_text())
        names={'LEGACY_PREPARE_COOKIE','PREPARE_COOKIE','READY','ESI_FEATURE'}
        nodes=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in {'unit','owned_units','memory_mb'} or
               isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id in names for t in n.targets)]
        env={};exec(compile(ast.Module(body=nodes,type_ignores=[]),'service.py','exec'),env)
        current=env['unit'](1024);owned=env['owned_units'](1024)
        self.assertIn('Type=exec\n',current);self.assertIn('ExecCondition=',current)
        self.assertIn('ExecStartPost=',current);self.assertNotIn('ExecStartPre=',current)
        self.assertIn('StartLimitIntervalSec=300\nStartLimitBurst=3\n',current)
        self.assertIn(current.encode(),owned)
        legacy=current.replace('StartLimitIntervalSec=300\nStartLimitBurst=3\n','').replace('Type=exec\n','Type=simple\n').replace('RestartSec=10\n','RestartSec=2\n').replace(env['PREPARE_COOKIE'],env['LEGACY_PREPARE_COOKIE']).replace(env['READY'],'')
        self.assertIn(legacy.encode(),owned)
        self.assertNotIn(legacy.replace('malloc,1024m','malloc,2048m').encode(),owned)
        self.assertNotIn((legacy+'ExecStartPre=/bin/false\n').encode(),owned)
        repository=SimpleNamespace(ensure_cookie_handoff=lambda **kwargs:(_ for _ in ()).throw(RuntimeError('private-error-sentinel')))
        records=[];state=SimpleNamespace(ROOT=Path('/private'),save=lambda p,data:records.append((p,data)))
        with patch.dict(sys.modules,dict(repository=repository,state=state)):
            spec=importlib.util.spec_from_file_location('startup_preparation',ROOT/'src/prepare_cookie_module.py')
            prepare=importlib.util.module_from_spec(spec);spec.loader.exec_module(prepare)
            import io
            with patch('sys.stderr',new_callable=io.StringIO) as stderr:
                self.assertEqual(prepare.main(),1)
                self.assertNotIn('private-error-sentinel',stderr.getvalue())
            self.assertIn('private-error-sentinel',records[0][1]['diagnostic'])


if __name__=='__main__':unittest.main()
