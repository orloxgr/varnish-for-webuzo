"""Transport overlap and rollback retain serving routes and operator edits."""
import copy
import sys
import unittest
from unittest.mock import patch
from test_backend import Boundaries
import connections
import engine
import native
import origin_bridge
import routing
import service
import state


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux filesystem checks')
class OriginBridge(unittest.TestCase):
    setUp=Boundaries.setUp
    tearDown=Boundaries.tearDown

    def transaction(self,fail=False):
        previous=dict(installed=True,sites={},gateway='e'*64,origin='f'*64,
            control_port=82,control_marker='a'*32,proxy_timeouts=dict(connect=300000,read=300000,send=300000))
        updated=copy.deepcopy(previous)
        path=routing.CONFIG/'origins.conf'
        old='server { listen unix:/run/varnish-for-webuzo-origin-http.sock; }\n'+connections.control(previous)
        path.write_text(old);service.ACTIVE.write_text('old VCL')
        after=connections.render(updated)
        change=dict(path=str(path),before=old,after=after,mode=0o600)
        events=[];current=['old'];failed=[False]
        def reload():events.append('overlap-ready');self.assertIn('listen unix:',path.read_text());self.assertIn('@wv_origin',path.read_text())
        def admin(*args):
            if args[0]=='vcl.use':
                if args[1]=='old':self.assertIn('listen unix:',path.read_text())
                else:self.assertIn('@wv_origin',path.read_text())
                current[0]=args[1];events.append(args[1])
        def final_reload():
            if current[0]=='new':
                self.assertNotIn('listen unix:',path.read_text());events.append('final')
                if fail and not failed[0]:failed[0]=True;raise RuntimeError('Rejected final reload')
            else:self.assertEqual(path.read_text(),old);events.append('restored')
        with (patch.object(engine,'plans',return_value=[change]),
              patch.object(service,'load',return_value=('old','new')),
              patch.object(service,'running',return_value=True),patch.object(service,'admin',side_effect=admin),
              patch.object(service,'write_vcl',side_effect=lambda p,c:p.write_text(c)),patch.object(service,'prune'),
              patch.object(native,'reload_nginx',side_effect=reload),patch.object(origin_bridge,'wait'),
              patch.object(engine,'reload_servers',side_effect=final_reload),patch.object(connections,'wait')):
            if fail:
                with self.assertRaisesRegex(RuntimeError,'Rejected final reload'):engine.apply(previous,updated)
            else:engine.apply(previous,updated)
        self.assertFalse(engine.JOURNAL.exists())
        return previous,updated,path,old,after,events,current

    def test_new_bridge_serves_before_vcl_switch_and_old_listener_retirement(self):
        previous,updated,path,old,after,events,current=self.transaction()
        self.assertEqual(events,['overlap-ready','new','final'])
        self.assertEqual(path.read_text(),after);self.assertEqual(engine.settings(),updated)

    def test_failed_final_reload_restores_overlap_before_previous_vcl(self):
        previous,updated,path,old,after,events,current=self.transaction(fail=True)
        self.assertEqual(events,['overlap-ready','new','final','overlap-ready','old','restored'])
        self.assertEqual(path.read_text(),old);self.assertEqual(engine.settings(),previous)

    def test_operator_change_is_not_overwritten_during_staging_or_rollback(self):
        config=dict(installed=True,origin='f'*64,control_port=82,control_marker='a'*32,
                    proxy_timeouts=dict(connect=300000,read=300000,send=300000))
        path=routing.CONFIG/'origins.conf';old=connections.control(config)
        change=dict(path=str(path),before=old,after=connections.render(config),mode=0o600)
        transition=origin_bridge.plan([change],config,config)
        path.write_text('operator edit\n')
        with self.assertRaises(ValueError):origin_bridge.stage(transition)
        with self.assertRaises(ValueError):routing.replace(change,reverse=True)
        self.assertEqual(path.read_text(),'operator edit\n')

    def test_empty_pid_and_non_nginx_process_cannot_authorize_reload(self):
        path=self.config/'nginx.pid';path.write_text('')
        with patch.object(native,'NGINX_PID',path),patch.object(native,'run') as run:
            with self.assertRaisesRegex(RuntimeError,'master is not running'):native.reload_nginx()
            path.write_text(str(__import__('os').getpid()))
            with self.assertRaisesRegex(RuntimeError,'master is not running'):native.reload_nginx()
        run.assert_not_called()


if __name__=='__main__':unittest.main()
