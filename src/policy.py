"""Public HTTP cache policy with immutable account and private-state boundaries."""
import json
import re
from urllib.parse import quote,unquote
import native
import fragments
import profiles
import timeouts
import cookie_views
import cookie_bridge
import cms_routes
import aggressive
import public_selection
import connections
import parallel_esi
import parallel_esi_vcl

def quoted(value):return json.dumps(value,ensure_ascii=False)

def header_assignment(name,value):
    return ('if (!cookie_handoff.request_header('+quoted(name)+','+value+')) { '
            'set req.http.'+name+' = '+value+'; }')

def paths(value):
    return cms_routes.literal_prefixes(value)

def literal_bytes(value):return ''.join('\\x'+format(b,'02x') for b in value.encode())

def render(sites,gateway,origin_secret,config=None,*,parallel=None,cookie_module=None):
    config=config or {}
    parallel = parallel if parallel is not None else dict(module={}, states={
        sid:parallel_esi.resolve({},None,dict(site,profile=profiles.selected(site)))
        for sid,site in sites.items() if not site.get('error')})
    parallel_vcl=parallel_esi_vcl.render(parallel['module'],parallel['states'],'X-WV-Site')
    allowances=timeouts.settings(config)
    if not re.fullmatch('[0-9a-f]{64}',gateway) or not re.fullmatch('[0-9a-f]{64}',origin_secret):raise ValueError('Invalid internal credential')
    text=['''vcl 4.1;
import std;
import purge;
import header;
import cookie_handoff;
''']
    if cookie_module is not None:
        # Native qualification can use its own root-owned immutable candidate
        # without replacing the installed module. No panel payload selects it.
        import state
        from pathlib import Path
        path=Path(cookie_module)
        state.trusted(path)
        text[0]=text[0].replace('import cookie_handoff;', 'import cookie_handoff from '+quoted(str(path))+';')
    if parallel_vcl['imports']:text.append(parallel_vcl['imports'])
    text.append(parallel_vcl['source'])
    # This first synth extension must precede shared early returns and the
    # authenticated control extension that deliberately adds capability fields.
    text.append('sub vcl_synth { call scp_parallel_esi_strip; if (cookie_handoff.completed_publication_synth()) { call wvw_control_response; return (deliver); } }')
    for scheme,name in (('http','plain'),('https','secure')):
        text.append('backend '+name+' { .host = "127.0.0.1"; .port = "'+str(connections.port(config.get('control_port',connections.DEFAULT_PORT)))+'"; '+
            '.connect_timeout = '+timeouts.seconds(allowances['connect'])+'; '+
            '.first_byte_timeout = '+timeouts.seconds(timeouts.first_byte(allowances))+'; '+
            '.between_bytes_timeout = '+timeouts.seconds(allowances['read'])+'; }')
    admin_rules=[];response_rules=[];response_groups={};cookie_groups={}
    for site in sorted(sites.values(),key=lambda s:s['id']):
        if site.get('enabled') and not site.get('error'):
            key=json.dumps([cookie_views.cookie_admin.project(cookie_views.normalize(site.get('cookie_policies')),profiles.selected(site)),profiles.selected(site)],sort_keys=True)
            cookie_groups.setdefault(key,dict(site=site,ids=[]))['ids'].append(site['id'])
    for group in cookie_groups.values():
        body=cookie_views.compile_recv(config,group['site'])
        condition=' || '.join('req.http.X-WV-Site == '+quoted(identity) for identity in group['ids'])
        if body:admin_rules.append('if ('+condition+') {\n'+body+'\n}')
        rules=cookie_views.cookie_admin.response_rules(config.get('cookie_policies'),group['site'].get('cookie_policies'),profile=profiles.selected(group['site']))
        response_groups.setdefault(rules,[]).extend(group['ids'])
    for rules,identities in response_groups.items():
        # Response matching has no row-ID diagnostics. Identical literal action
        # lists can share one body while every site keeps its own request rules.
        condition=' || '.join('bereq.http.X-WV-Site == '+quoted(identity) for identity in identities)
        response_rules.append('if ('+condition+') {\nif (cookie_handoff.detach({"'+rules+'"}, bereq.is_bgfetch, bereq.http.X-SCP-Profile == "ultracache")) {}\n}')
    if cookie_groups:text.append(cookie_views.defaults_vcl())
    cms_rules=[]
    delivery_authorization=[]
    for site in sorted(sites.values(),key=lambda s:s['id']):
        if not site.get('enabled') or site.get('error'):continue
        if profiles.selected(site)=='ultracache':
            delivery_authorization.append('if (bereq.http.X-WV-Site == '+quoted(site['id'])+
                ') { set bereq.http.X-UltraCache-Delivery-Authorization = '+quoted(site['token'])+'; }')
        rules=cms_routes.compile_recv(site.get('cms_installations'))
        if rules:cms_rules.append('if (req.http.X-WV-Site == '+quoted(site['id'])+') {\n'+rules+'\n}')
    credentials={site['id']:site['token'] for site in sites.values()
                 if site.get('enabled') and not site.get('error') and profiles.selected(site)=='ultracache'}
    text += [profiles.program('\n'.join(admin_rules),'\n'.join(response_rules),'\n'.join(cms_rules),'\n'.join(delivery_authorization),public_selection.compile_rules(response_groups,'X-WV-Site',credentials)),'''
sub vcl_recv {
 call scp_init;
 set sess.idle_send_timeout = '''+timeouts.seconds(allowances['read'])+''';
 # Never shorten the engine's response budget; allow every upstream phase.
 if (sess.send_timeout < '''+timeouts.seconds(timeouts.frontend(allowances)['read'])+''') {
   set sess.send_timeout = '''+timeouts.seconds(timeouts.frontend(allowances)['read'])+''';
 }
 unset req.http.X-WV-Site;
 unset req.http.X-WV-Profile;
 unset req.http.X-WV-Mode;
 unset req.http.X-WV-Reason;
 unset req.http.X-WV-Disabled;
 unset req.http.X-WV-Origin;
 unset req.http.X-WV-Control;
 unset req.http.X-WV-Soft-Purge;
 unset req.http.X-WV-Ban-Host;
 unset req.http.X-WV-Ban-Pattern;
 unset req.http.X-WV-Ban-HTML;
 if (req.esi_level == 0) {
   unset req.http.X-ESI-Private-Request;
   unset req.http.X-ESI-Request-Level;
   unset req.http.X-ESI-Original-Cookie;
   unset req.http.X-UltraCache-ESI-Candidate;
   unset req.http.X-UltraCache-ESI-Cookie-Check;
   unset req.http.X-UltraCache-ESI-Opt-In;
   unset req.http.X-UltraCache-ESI-Shared-Parent;
 }
 set req.http.host = std.tolower(regsub(req.http.host, ":[0-9]+$", ""));
 if (req.http.X-Forwarded-Proto != "https") { if (!cookie_handoff.request_header("X-Forwarded-Proto","http")) { set req.http.X-Forwarded-Proto = "http"; } }
''']
    names=set()
    for site in sorted(sites.values(),key=lambda s:s['id']):
        if site.get('error'):continue
        if not re.fullmatch('[0-9a-f]{32}',site['id']) or not re.fullmatch('[0-9a-f]{64}',site['token']):raise ValueError('Invalid site scope')
        for name in site['names']:
            native.hostname(name)
            if name in names:raise ValueError('Duplicate hostname scope')
            names.add(name)
        cond=' || '.join('req.http.host == '+quoted(n) for n in site['names'])
        profile=profiles.selected(site)
        override=aggressive.settings(site)
        cookie_contract=cookie_bridge.cookie_control.cache_contract(site.get('cookie_integration'),site['domain'],site['names'],config.get('cookie_policies'),site.get('cookie_policies'),profile)
        text.append(' if ('+cond+') {\n '+header_assignment('X-WV-Site',quoted(site['id']))+'\n'+
            ' '+header_assignment('X-WV-Profile',quoted(profile))+'\n '+header_assignment('X-SCP-Profile',quoted(profile))+'\n'+
            ' '+header_assignment('X-SCP-Site',quoted(site['id']))+'\n'+
            (' '+header_assignment('X-SCP-Aggressive','"1"')+' '+header_assignment('X-SCP-Aggressive-TTL',quoted(str(override['aggressive_ttl'])))+'\n' if override['aggressive'] else '')+
            (' '+header_assignment('X-SCP-Cookie-Contract',quoted(cookie_contract))+'\n' if cookie_contract else '')+
            (' '+header_assignment('X-WV-Disabled','"1"')+'\n' if not site.get('enabled') else '')+
            ' if (req.method == "HEAD" && req.http.X-WV-Control-Discovery == "1" && local.socket == "public") { return (synth(405, "HTTP cache control endpoint")); }\n'+
            ' if (req.method == "PURGE" || req.method == "BAN" || req.method == "UC-PRIVATE-GET") {\n'+
            ' if (req.http.X-WV-Disabled || req.esi_level > 0 || local.socket != "public" || (req.http.X-Webuzo-Varnish-Token != '+quoted(site['token'])+' &&\n'+
            ' req.http.X-UltraCache-Token != '+quoted(site['token'])+')) { return (synth(403)); }\n'+
            ' if (req.method == "UC-PRIVATE-GET") { call scp_private_lookup; }\n'+
            ' if (req.http.X-UltraCache-Token == '+quoted(site['token'])+') { call wvw_http_control; }\n'+
            ' if (req.method != "PURGE") { return (synth(403)); }\n'+
            ' cookie_handoff.public_seed_revoke(req.http.X-WV-Site,req.http.host); ban("obj.http.X-WV-Site == '+site['id']+'"); return (synth(200, "Site cache cleared")); }\n }')
    text.append('''
 if (req.method == "PURGE" || req.method == "BAN" || req.method == "UC-PRIVATE-GET") { return (synth(403)); }
 if (!req.http.X-WV-Site) { return (synth(421)); }
 if (req.esi_level > 0) {
   if (req_top.http.X-WV-Site != req.http.X-WV-Site || req_top.http.X-WV-Profile != "ultracache") { return (synth(403)); }
   if (!cookie_handoff.request_header("X-Forwarded-Proto",req_top.http.X-Forwarded-Proto)) { set req.http.X-Forwarded-Proto = req_top.http.X-Forwarded-Proto; }
 } else if (req.http.X-WV-Gateway != '''+quoted(gateway)+''') {
   # Initial requests still require the forwarder secret. A restart can use
   # only the SAME native-owned phase/site/host/URI proof, never client flags
   # or a positive req.restarts count alone. The predicate is read-only.
   if (req.http.X-WV-Profile != "ultracache" ||
       !cookie_handoff.delivery_resume_authorized(req.http.X-WV-Site)) { return (synth(403)); }
 }
 unset req.http.X-WV-Gateway;
 unset req.http.X-Webuzo-Varnish-Token;
 unset req.http.X-UltraCache-Token;
 unset req.http.X-UltraCache-Private-Key;
 unset req.http.X-WV-Control-Discovery;
 unset req.http.X-Ban-Expression;
 unset req.http.X-UltraCache-Contract;
 unset req.http.X-UltraCache-Operation;
 unset req.http.X-UltraCache-Object-Expression;
 unset req.http.X-UltraCache-Soft-Purge;
 unset req.http.X-Purge;
 unset req.http.CF-Connecting-IP;
 unset req.http.CF-Visitor;
 unset req.http.Forwarded;
 if (req.http.X-Forwarded-Proto == "https") { set req.backend_hint = secure; }
 else { if (!cookie_handoff.request_header("X-Forwarded-Proto","http")) { set req.http.X-Forwarded-Proto = "http"; } set req.backend_hint = plain; }
 if (!cookie_handoff.request_header("X-Forwarded-For",req.http.X-Real-IP)) { set req.http.X-Forwarded-For = req.http.X-Real-IP; }
 if (req.http.X-WV-Profile == "ultracache") { cookie_handoff.request_storage_managed(); }
 '''+parallel_vcl['recv']+'''
 call scp_selection_context;
 std.collect(req.http.Cookie, "; ");
 if (req.http.X-WV-Disabled) { set req.http.X-WV-Reason = "site-disabled"; return (pass); }
 call scp_fragment_recv;
''')
    for profile in profiles.NAMES:
        fragment=fragments.validate(profiles.rules(config,profile)['recv_vcl'],'recv',mark_pass=True,pass_reason='central-profile-vcl')
        if fragment:text.append(' if (req.http.X-WV-Profile == '+quoted(profile)+') { '+fragment+' }')
    for site in sites.values():
        if not site.get('enabled') or site.get('error'):continue
        prefixes=paths(site.get('bypass',[]))
        for path in prefixes:
            # Literal prefix; no caller-supplied VCL or regular expression.
            pattern='(?i)^('+re.escape(path).replace('\\.','[.]')+'|'+literal_bytes(unquote(path))+')'
            text.append(' if (req.http.X-WV-Site == '+quoted(site['id'])+' && req.url ~ '+quoted(pattern)+') { set req.http.X-WV-Reason = "site-bypass-path"; set req.http.X-WV-Mode = "PASS"; return (pass); }')
        fragment=fragments.validate(site.get('recv_vcl',''),'recv',mark_pass=True,pass_reason='site-request-vcl')
        if fragment:text.append(' if (req.http.X-WV-Site == '+quoted(site['id'])+') { '+fragment+' }')
    text.append('''
 call scp_recv;
 return (hash);
}
sub vcl_pass { call scp_pass; }
sub vcl_hash {
 call scp_private_hash;
 call scp_key;
 call scp_cookie_hash;
 hash_data("webuzo-shared-policy-v10");
 hash_data(req.http.X-SCP-Aggressive); hash_data(req.http.X-SCP-Aggressive-TTL);
 hash_data(req.http.X-WV-Site); hash_data(req.http.host);
 hash_data(req.http.X-SCP-Key-URL);
 return (lookup);
}
sub vcl_hit {
 if (req.http.X-WV-Soft-Purge == "1") { call wvw_soft_purge; }
 call scp_hit;
}
sub vcl_miss { if (cookie_handoff.public_seed_probe()) { return (synth(204, "Public dependency missing")); } call scp_private_miss; call scp_cookie_miss; if (req.http.X-WV-Soft-Purge == "1") { call wvw_soft_purge; } }
sub wvw_soft_purge {
 set req.http.X-WV-Soft-Purge = purge.soft(); return (synth(200, "Soft purge completed"));
}
sub vcl_backend_fetch { unset bereq.http.X-WV-Gateway; set bereq.http.X-WV-Origin = '''+quoted(origin_secret)+'''; call scp_backend_fetch; }
sub vcl_backend_error { cookie_handoff.discard(); }
sub vcl_backend_response {
 unset beresp.http.X-WV-Gateway;
 set beresp.http.X-WV-Site = bereq.http.X-WV-Site;
 set beresp.http.X-Cache-Object-Host = bereq.http.host;
 set beresp.http.X-Cache-Object-URL = bereq.http.X-SCP-Key-URL;
''')
    for profile in profiles.NAMES:
        fragment=fragments.validate(profiles.rules(config,profile)['backend_vcl'],'backend_response')
        if fragment:text.append(' if (bereq.http.X-WV-Profile == '+quoted(profile)+') { '+fragment+' }')
    for site in sites.values():
        if not site.get('enabled') or site.get('error'):continue
        fragment=fragments.validate(site.get('backend_vcl',''),'backend_response')
        if fragment:text.append(' if (bereq.http.X-WV-Site == '+quoted(site['id'])+') { '+fragment+' }')
    text.append('''
 call scp_backend_response;
 return (deliver);
}
sub vcl_deliver {
 call scp_parallel_esi_strip;
 unset resp.http.X-WV-Gateway;
 call scp_deliver;
 set resp.http.X-Webuzo-Varnish = resp.http.X-SCP-Result;
 if (req.http.X-WV-Reason) { set resp.http.X-Webuzo-Varnish-Reason = req.http.X-WV-Reason; }
 else { set resp.http.X-Webuzo-Varnish-Reason = resp.http.X-SCP-Result-Reason; }
 unset resp.http.X-SCP-Result;
 unset resp.http.X-SCP-Result-Reason;
 unset resp.http.X-WV-Site;
 unset resp.http.X-Cache-Object-Host;
 unset resp.http.X-Cache-Object-URL;
 set resp.http.X-Webuzo-Varnish-Profile = req.http.X-WV-Profile;
 set resp.http.X-Accel-Expires = "0";
 '''+parallel_vcl['deliver']+'''
}
sub scp_private_document_diagnostics {
 set resp.http.X-Webuzo-Varnish = "PASS";
 set resp.http.X-Webuzo-Varnish-Reason = "application-private-document";
 if (resp.http.X-UltraCache-Application-Private && resp.http.X-UltraCache-Application-Private != "") {
   set resp.http.X-Webuzo-Varnish-Reason = resp.http.X-UltraCache-Application-Private;
 }
 set resp.http.X-Webuzo-Varnish-Profile = req.http.X-WV-Profile;
 set resp.http.X-Accel-Expires = "0";
}
sub vcl_synth { set resp.http.Cache-Control = "no-store"; set resp.http.X-Accel-Expires = "0"; }
''')
    return '\n'.join(text)+'\n'
