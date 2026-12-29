"""An incident capacity handover is explicit, settings-only and compare-and-swap."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(os.environ.get('WV_QUALIFIED_PACKAGE_ROOT',Path(__file__).resolve().parents[1]))
sys.path[:0]=[str(ROOT/'src'),str(ROOT/'shared')]


@unittest.skipUnless(sys.platform.startswith('linux') and getattr(os,'geteuid',lambda:-1)()==0,'Owned Linux/root settings stage')
class AdmissionHandover(unittest.TestCase):
    def setUp(self):
        import state,connections,routing
        previous=state.ROOT;self.addCleanup(setattr,state,'ROOT',previous)
        self.temp=tempfile.TemporaryDirectory(prefix='wvs-adopt-',dir=os.environ.get('WV_QUALIFICATION_ROOT','/var/lib'))
        self.addCleanup(self.temp.cleanup);self.path=Path(self.temp.name)/'settings.json'
        self.sid='a'*32
        self.config=dict(installed=True,gateway='e'*64,origin='f'*64,control_port=82,control_marker='d'*32,
            proxy_timeouts=dict(connect=60000,read=60000,send=60000),
            sites={self.sid:dict(id=self.sid,domain='first.test',names=['first.test','www.first.test'],enabled=True,error='',token='b'*64,bypass=['/private'],profile='basic'),
                   'c'*32:dict(id='c'*32,domain='second.test',names=['second.test'],enabled=True,error='',token='d'*64,bypass=[])})
        state.write(self.path,json.dumps(self.config).encode())
        self.enterContext(patch.object(routing,'CONFIG',self.path.parent))
        # A manually added incident zone is defined outside this generated
        # listener. Settings adoption precedes the first canonical new render.
        before=connections.render(self.config).replace(' location @wv_origin {',' location @wv_origin {\n limit_conn incident_origin 16;')
        (self.path.parent/'origins.conf').write_text(before)
        spec=importlib.util.spec_from_file_location('admission_handover_tool',ROOT/'tools/adopt-origin-admission.py')
        self.tool=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.tool)

    def test_preview_then_apply_retains_two_budgets_and_unrelated_settings(self):
        before=self.path.read_bytes()
        preview=self.tool.adopt(self.path,self.sid,16,4)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(preview['applied']);self.assertTrue(preview['origin_guard_present'])
        self.assertTrue(preview['fallback_uses_guarded_origin'])
        applied=self.tool.adopt(self.path,self.sid,16,4,apply=True,expected=preview['settings_sha256'])
        self.assertEqual(Path(applied['backup']).read_bytes(),before)
        after=json.loads(self.path.read_text())
        expected=json.loads(before);expected['sites'][self.sid].update(origin_concurrency=16,origin_cart_concurrency=4)
        self.assertEqual(after,expected)
        self.assertEqual(applied['candidate_plan_sha256'],preview['candidate_plan_sha256'])

    def test_stale_preview_and_invalid_capacity_cannot_replace_settings(self):
        before=self.path.read_bytes();preview=self.tool.adopt(self.path,self.sid,16,4)
        for kwargs in (dict(apply=True),dict(apply=True,expected='0'*64)):
            with self.assertRaises(ValueError):self.tool.adopt(self.path,self.sid,16,4,**kwargs)
        with self.assertRaises(ValueError):self.tool.adopt(self.path,self.sid,4,16)
        self.assertEqual(self.path.read_bytes(),before)
        changed=json.loads(before);changed['independent_setting']='retained';self.path.write_text(json.dumps(changed))
        with self.assertRaises(ValueError):self.tool.adopt(self.path,self.sid,16,4,apply=True,expected=preview['settings_sha256'])
        self.assertEqual(json.loads(self.path.read_text()),changed)


if __name__=='__main__':unittest.main()
