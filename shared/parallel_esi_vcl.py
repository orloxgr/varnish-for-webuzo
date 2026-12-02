"""Optional delivery assembly, using one qualified mode for the whole ESI tree.

Receipts and semantic fingerprints belong to parallel_esi, not to this emitter.
Only the existing authenticated capabilities branch calls the generated helper.
"""
import json
from pathlib import PurePosixPath
import re

PREFIX = 'X-UltraCache-VCL-Parallel-ESI-'
FIELDS = ('Version', 'Installed', 'Available', 'Enabled', 'Verified', 'Effective',
          'Fingerprint', 'Qualification')
BITS = ('installed', 'available', 'enabled', 'verified', 'effective')
HEX = re.compile('[0-9a-f]{64}')


def render(module, states, site_header='X-SCP-Site'):
    if not re.fullmatch('X-[A-Za-z0-9-]+', site_header):
        raise ValueError('Invalid owned site selector')
    for sid, state in states.items():
        if not re.fullmatch('[0-9a-f]{32}', sid) or state.get('schemaVersion') != 1:
            raise ValueError('Invalid parallel ESI site state')
        if any(type(state.get(k)) is not bool for k in BITS):
            raise ValueError('Parallel ESI status requires strict booleans')
        if ((state['available'] and not state['installed']) or
            (state['verified'] and not state['available']) or
            (state['effective'] and not all(state[k] for k in ('enabled', 'available', 'verified')))):
            raise ValueError('Inconsistent parallel ESI status')
        for field in ('fingerprint', 'qualification'):
            value = state.get(field)
            if value is not None and (not isinstance(value, str) or not HEX.fullmatch(value)):
                raise ValueError('Invalid parallel ESI identity')
        if state['verified'] and not all(state.get(k) for k in ('fingerprint', 'qualification')):
            raise ValueError('Verified parallel ESI needs its exact qualification')
    effective = sorted(sid for sid, state in states.items() if state['effective'])
    imports, recv, deliver = '', '', ''
    if effective:
        path = module.get('module')
        if (module.get('available') is not True or not isinstance(path, str) or
            not PurePosixPath(path).is_absolute() or
            any(c in path for c in ('\x00', '\n', '\r', '"', '\\'))):
            raise ValueError('Qualified parallel ESI requires its owned immutable module')
        imports = 'import pesi from ' + json.dumps(path) + ';'
        selected = ' || '.join('req.http.'+site_header+' == '+json.dumps(sid) for sid in effective)
        recv = ('cookie_handoff.parallel_esi_select(req.http.X-SCP-Profile == "ultracache" && ('+
                selected+'));')
        # This is deliberately the LAST action in the adapter's vcl_deliver.
        # Every delivered ESI object in the tree follows the immutable TOP mode.
        # Terminal synth leaves use the pESI include transport, not this method.
        deliver = 'if (cookie_handoff.parallel_esi()) { pesi.activate(); }'
    strip = '\n'.join('unset resp.http.'+PREFIX+field+';' for field in FIELDS)
    caps = ['sub scp_parallel_esi_strip {', strip, '}',
            'sub scp_parallel_esi_capabilities {', 'call scp_parallel_esi_strip;',
            'if (resp.status == 200 && req.http.X-SCP-Profile == "ultracache" &&',
            'req.http.X-UltraCache-Operation == "capabilities") {']
    for sid, state in sorted(states.items()):
        caps.append('if (req.http.'+site_header+' == '+json.dumps(sid)+') {')
        caps.append('set resp.http.'+PREFIX+'Version = "1";')
        for key in BITS:
            caps.append('set resp.http.'+PREFIX+key.title()+' = "'+str(int(state[key]))+'";')
        for key in ('fingerprint', 'qualification'):
            if state.get(key) is not None:
                caps.append('set resp.http.'+PREFIX+key.title()+' = '+json.dumps(state[key])+';')
        caps.append('}')
    caps.extend(['}', '}'])
    return dict(imports=imports, recv=recv, deliver=deliver, source='\n'.join(caps))
