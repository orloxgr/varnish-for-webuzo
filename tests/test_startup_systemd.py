"""Opt-in real systemd failures using only an owned temporary qualification unit."""
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT=Path(os.environ.get('WV_QUALIFIED_PACKAGE_ROOT',Path(__file__).resolve().parents[1]))
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'shared')]


def command(*args):return subprocess.run([str(a) for a in args],capture_output=True,text=True)


@unittest.skipUnless(sys.platform.startswith('linux') and os.environ.get('WV_STARTUP_QUALIFICATION')=='1',
                     'Explicit coordinated Linux/systemd stage required')
class SystemdStartup(unittest.TestCase):
    def test_bad_compile_skips_good_policy_serves_and_invalid_vcl_hits_restart_budget(self):
        import native_build,service,policy
        unit='incident-qualification-webuzo-'+secrets.token_hex(8)+'.service'
        unit_path=Path('/run/systemd/system')/unit
        with tempfile.TemporaryDirectory(prefix='wvs-unit-',dir=os.environ.get('WV_QUALIFICATION_ROOT','/var/lib')) as temporary:
            root=Path(temporary);(root/'state').mkdir();output=root/'vmods';output.mkdir()
            shutil.copytree(ROOT/'shared/native',root/'native');shutil.copyfile(ROOT/'shared/native_build.py',root/'native_build.py')
            source=root/'native/cookie_handoff.c';original=source.read_bytes()
            source.write_bytes(original+b'\n#error Intentional qualification compiler failure\n')
            secret=root/'secret';secret.write_text('synthetic-unit-secret')
            with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            front=root/'frontend.sock';active=root/'active.vcl'
            disabled=dict(id='a'*32,domain='disabled.test',names=['disabled.test'],enabled=False,error='',token='b'*64,profile='basic',bypass=[])
            with patch('state.trusted'):
                active.write_text(policy.render({disabled['id']:disabled},'e'*64,'f'*64,cookie_module=output/'libvmod_cookie_handoff.so'))
            prepare=root/'prepare.py'
            prepare.write_text('import sys,importlib.util\nfrom pathlib import Path\n'
                'sys.path[:0]='+repr([str(root),str(ROOT/'src'),str(ROOT/'shared')])+'\n'
                'import native_build,prepare_cookie_module,state\n'
                'state.ROOT=Path('+repr(str(root/'state'))+')\n'
                'with Path('+repr(str(root/'attempts'))+').open("a") as f:f.write("attempt\\n")\n'
                'prepare_cookie_module.repository.ensure_cookie_handoff=lambda **kwargs:native_build.build(target=Path('+repr(str(output))+'),force=True)\n'
                'prepare_cookie_module.prepare_parallel_policy=lambda:False\n'
                'raise SystemExit(prepare_cookie_module.main())\n')
            check=root/'check.py'
            check.write_text('import sys,subprocess\nfrom pathlib import Path\n'
                'sys.path[:0]='+repr([str(ROOT/'src'),str(ROOT/'shared')])+'\nimport service\n'
                'def managed():\n p=subprocess.run(["systemctl","show",'+repr(unit)+',"--property=LoadState,ActiveState,SubState,MainPID"],capture_output=True,text=True,check=True)\n'
                ' return dict(x.split("=",1) for x in p.stdout.splitlines() if "=" in x)\n'
                'def admin(*args):\n p=subprocess.run(["varnishadm","-T",'+repr('127.0.0.1:'+str(port))+',"-S",'+repr(str(secret))+',*args],capture_output=True,text=True)\n'
                ' if p.returncode:raise service.CLIUnavailable("Isolated native CLI not ready")\n return p.stdout\n'
                'service.managed_state=managed\nservice.admin=admin\nservice.FRONTEND=Path('+repr(str(front))+')\n'
                'service.wait()\nPath('+repr(str(root/'ready'))+').write_text("HTTP-ready")\n')
            text=service.unit(16)
            text=text.replace(service.PREPARE_COOKIE,'ExecCondition=/usr/bin/python3 -I '+str(prepare)+'\n')
            text=text.replace(service.READY,'ExecStartPost=/usr/bin/python3 -I '+str(check)+'\n')
            # Only isolated identities/paths/security namespace and retry pacing
            # change. Production failure gates, order and retry count are used.
            text=text.replace('User=webuzo-varnish','User=root').replace('Group=webuzo-varnish','Group=root')
            text='\n'.join(line for line in text.splitlines() if not line.startswith(('StateDirectory','RuntimeDirectory')))+'\n'
            text=text.replace('ProtectHome=true','ProtectHome=false').replace('ReadWritePaths=/var/lib/varnish-for-webuzo-cache','ReadWritePaths='+str(root))
            text=text.replace('/run/varnish-for-webuzo-cache/frontend.sock',str(front)).replace('/var/lib/varnish-for-webuzo-cache',str(root/'cache'))
            text=text.replace('/etc/varnish-for-webuzo/admin.secret',str(secret)).replace('/etc/varnish-for-webuzo/active.vcl',str(active))
            text=text.replace('127.0.0.1:6086','127.0.0.1:'+str(port)).replace('RestartSec=10','RestartSec=0.1')
            text=text.replace('[Service]\n','[Service]\nMemoryMax=512M\nCPUQuota=100%\nTasksMax=512\n')
            def observed():
                p=command('systemctl','show',unit,'--property=ActiveState,SubState,Result,MainPID,NRestarts')
                self.assertEqual(p.returncode,0,p.stderr)
                return dict(x.split('=',1) for x in p.stdout.splitlines() if '=' in x)
            try:
                unit_path.write_text(text);self.assertEqual(command('systemctl','daemon-reload').returncode,0)
                started=command('systemctl','start',unit);self.assertEqual(started.returncode,0,started.stderr)
                value=observed();self.assertEqual(value['ActiveState'],'inactive');self.assertEqual(value['MainPID'],'0')
                self.assertEqual(value['NRestarts'],'0')
                self.assertEqual((root/'attempts').read_text().splitlines(),['attempt'])
                self.assertTrue((root/'state/last-startup-error.json').is_file())
                self.assertFalse((root/'ready').exists());self.assertFalse(front.exists())
                self.assertFalse((output/'libvmod_cookie_handoff.so').exists())
                journal=command('journalctl','-u',unit,'--no-pager','-o','cat').stdout
                self.assertIn('exec-condition',journal)
                source.write_bytes(original);command('systemctl','reset-failed',unit)
                started=command('systemctl','start',unit);self.assertEqual(started.returncode,0,started.stderr)
                self.assertEqual(observed()['ActiveState'],'active');self.assertEqual((root/'ready').read_text(),'HTTP-ready')
                command('systemctl','stop',unit);active.write_text('Invalid qualification VCL');(root/'ready').unlink();(root/'attempts').write_text('')
                command('systemctl','reset-failed',unit);command('systemctl','start',unit)
                deadline=time.monotonic()+80
                while True:
                    value=observed()
                    journal=command('journalctl','-u',unit,'--no-pager','-o','cat').stdout
                    if value.get('ActiveState')=='failed' and 'Start request repeated too quickly' in journal:break
                    if time.monotonic()>deadline:self.fail('Native restart budget was not reached')
                    time.sleep(.1)
                self.assertEqual(value['ActiveState'],'failed')
                self.assertEqual(value['MainPID'],'0');self.assertEqual(value['NRestarts'],'3')
                self.assertEqual(len((root/'attempts').read_text().splitlines()),3)
                self.assertFalse((root/'ready').exists())
            finally:
                destination=os.environ.get('WV_SYSTEMD_EVIDENCE')
                if destination:
                    p=Path(destination);p.mkdir(exist_ok=True)
                    (p/'unit.txt').write_text(text)
                    (p/'journal.txt').write_text(command('journalctl','-u',unit,'--no-pager','-o','cat').stdout)
                    (p/'state.json').write_text(json.dumps(observed()))
                command('systemctl','stop',unit);unit_path.unlink(missing_ok=True)
                command('systemctl','daemon-reload');command('systemctl','reset-failed',unit)
            self.assertFalse(unit_path.exists())


if __name__=='__main__':unittest.main(verbosity=2)
