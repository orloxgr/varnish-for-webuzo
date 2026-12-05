"""Registration decoder metadata, not per-execution projection authority."""
from test_cookie_delivery import proxy
from test_public_selection_runtime import control
from test_script_projection_adoption import ScriptProjectionAdoption

HEADER = 'X-UltraCache-VCL-Public-Selection-JavaScript-Registration-Version'


class JavaScriptRegistrationCapability(ScriptProjectionAdoption):
    def frame(self, get, headers, extra=None):
        # A plain probe during the real prepare cannot replace the accepted
        # compound declaration or invalidate this actual active frame.
        probe = control(get, scope=None)
        self.assertEqual(probe[0], 200, probe)
        self.assertEqual(probe[1].get(HEADER), '1')
        return super().frame(get, headers, extra)

    def test_plain_probe_is_static_nonmutating_decoder_support(self):
        self.exercise_adoption('complete-valid')

    def test_metadata_requires_authenticated_ultracache_capabilities_and_is_not_origin_output(self):
        def origin(path, headers):
            return 'ordinary', [('Cache-Control', 'public, max-age=60'), (HEADER, 'forged')]
        with proxy('ultracache', origin) as get:
            probe = control(get, scope=None)
            self.assertEqual(probe[0], 200, probe)
            self.assertEqual(probe[1].get(HEADER), '1')
            denied = control(get, token=False, scope=None)
            self.assertEqual(denied[0], 403, denied)
            self.assertNotIn(HEADER, denied[1])
            ordinary = get('/ordinary', extra={'X-UltraCache-Operation': 'capabilities'})
            self.assertEqual(ordinary[0], 200, ordinary)
            self.assertNotIn(HEADER, dict(ordinary[1]))
        with proxy('basic', origin) as get:
            probe = control(get, scope=None)
            self.assertEqual(probe[0], 200, probe)
            self.assertNotIn(HEADER, probe[1])
