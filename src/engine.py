"""Apply routing and policy as one recoverable change under a root-private lock."""
import copy
import json
from pathlib import Path
import secrets
import native
import policy
import routing
import service
import state
import credentials
import cache_size
import fragments
import profiles
import timeouts
import connections
import browser_cache
import repository
import cookie_views
import cookie_bridge
import cookie_execution
import cookie_defaults
import cms_discovery
import aggressive
import cms_inventory
import origin_bridge
import parallel_esi_state
import origin_admission

SETTINGS=state.ROOT/'settings.json'
JOURNAL=state.ROOT/'transaction.json'

def settings():return state.read(SETTINGS,{})

def inventory(config,discover=False,discover_id=None,refresh_changed=False):
    sites=native.collect()
    for sid,site in sites.items():
        previous=config.get('sites',{}).get(sid,{})
        site['profile']=profiles.selected(previous) if sid in config.get('sites',{}) else profiles.default(config)
        site['parallel_esi']=previous.get('parallel_esi',False)
        site['origin_concurrency']=origin_admission.limit(previous.get('origin_concurrency'))
        site['origin_cart_concurrency']=origin_admission.limit(previous.get('origin_cart_concurrency'))
        if type(site['parallel_esi']) is not bool:raise ValueError('Invalid parallel ESI setting')
        site.update(enabled=bool(previous.get('enabled')) and not bool(site['error']),token=previous.get('token') or secrets.token_hex(32),bypass=previous.get('bypass',[]))
        site.update(recv_vcl=previous.get('recv_vcl',''),backend_vcl=previous.get('backend_vcl',''))
        site['browser_cache']=browser_cache.validate(previous['browser_cache']) if previous.get('browser_cache') is not None else None
        cookie_views.normalize(previous.get('cookie_policies'))  # Validate without rewriting a saved snapshot.
        site['cookie_policies']=copy.deepcopy(previous.get('cookie_policies'))
        site['cookie_integration']=copy.deepcopy(previous.get('cookie_integration'))
        site.update(aggressive.settings(previous))
        site['cookie_rules_revision']=aggressive.COOKIE_RULE_REVISION
        site['cms_excluded_directories']=cms_discovery.exclusions(previous.get('cms_excluded_directories',[]))
        cms_inventory.retain(site,previous)
        if (discover or sid==discover_id or (refresh_changed and cms_inventory.root_changed(site))) and site.get('path'):
            cms_inventory.refresh(site,previous)
        if site['cookie_integration'] is not None:
            site['cookie_integration'],revoked=cookie_bridge.cookie_control.reconcile_integration(site['cookie_integration'],site['domain'],site['names'])
            if revoked or previous.get('cookie_integration_notice'):
                site['cookie_integration_notice']='The previous WordPress endpoint is no longer assigned to this website. The connection was disabled.'
    return sites

def status():
    config=settings();sites=inventory(config)
    running=service.running()
    context=parallel_esi_state.candidate(sites,config)
    active=service.current_source()[1] if running and config.get('installed') else None
    # A newly discovered account has not changed the loaded generation yet.
    # Observe the applied configuration, rather than treating inventory growth
    # as a reason to revoke another site's loaded activation.
    applied_sites=config.get('sites',{})
    applied_context=dict(context,states={sid:value for sid,value in context['states'].items() if sid in applied_sites})
    expected=policy.render(applied_sites,config['gateway'],config['origin'],config,parallel=applied_context) if config.get('installed') else ''
    observations=parallel_esi_state.observed(context,expected,active,running)
    for sid,site in sites.items():
        if sid in observations:site['parallelESI']=observations[sid]
    return dict(installed=bool(config.get('installed')),package=service.installed(),running=running,memory_mb=config.get('memory_mb',256),
                default_profile=profiles.default(config),profiles=profiles.catalog(config),proxy_timeouts=timeouts.settings(config) if 'proxy_timeouts' in config else None,control_port=config.get('control_port'),
                browser_cache=browser_cache.defaults(config),browser_cache_profiles=copy.deepcopy(browser_cache.PROFILE_PATHS),
                sites=[{k:v for k,v in s.items() if k not in ('token','uid','gid','home','custom_domains','credential_roots')} for s in sites.values()])

def own_file(path,value,mode=0o600):
    raw=native.read(path).decode() if path.exists() or path.is_symlink() else None
    return dict(path=str(path),before=raw,after=value,mode=mode)

def plans(previous,next_config):
    changes=[];manifest={};desired={}
    if next_config.get('installed'):
        changes.append(own_file(routing.CONFIG/'origins.conf',connections.render(next_config)+browser_cache.maps(next_config['sites'],next_config)))
        changes.append(own_file(routing.CONFIG/'client-ip.conf','<IfModule remoteip_module>\nRemoteIPHeader X-Forwarded-For\nRemoteIPInternalProxy 127.0.0.1\n</IfModule>\n',0o644))
        desired[str(native.GLOBAL)]=routing.CONFIG/'origins.conf'
    for site in next_config['sites'].values():
        if not site['enabled'] or site['error']:continue
        target=routing.CONFIG/(site['id']+'.conf')
        changes.append(own_file(target,routing.domain(site,next_config['gateway'],timeouts.settings(next_config),config=next_config)))
        for domain in site['custom_domains']:
            desired[str(native.CUSTOM/(domain+'.conf'))]=target
            desired[str(native.APACHE_CUSTOM/(domain+'.conf'))]=routing.CONFIG/'client-ip.conf'
    for path in sorted(set(previous.get('manifest',{}))|set(desired)):
        target=desired.get(path) or Path(previous['manifest'][path]['target'])
        change,entry=routing.pointer(path,target,previous.get('manifest',{}),path in desired)
        if change['before']!=change['after']:changes.append(change)
        if path in desired:manifest[path]=dict(entry,target=str(target))
    next_config['manifest']=manifest
    return changes

def restore_runtime(journal):
    if not service.running():
        if journal.get('native_only'):
            raise RuntimeError('Native-only Varnish rollback cannot start or re-enable an inactive base')
        if not service.UNIT.exists():
            state.write(service.UNIT,service.unit().encode());service.UNIT.chmod(0o644);native.run('systemctl','daemon-reload')
        elif native.read(service.UNIT).decode()!=service.unit():raise ValueError('The owned service unit was changed')
        native.run('systemctl','enable','--now','varnish-for-webuzo');service.wait()
    if journal.get('old_vcl'):
        try:service.admin('vcl.use',journal['old_vcl'])
        except RuntimeError:
            _,candidate=service.load(journal.get('runtime_before') or journal['active_before']);service.admin('vcl.use',candidate)


def restore(journal):
    native_only=journal.get('native_only') is True
    if native_only:
        if (journal.get('changes') or journal.get('origin_bridge') or journal.get('cookie_operations') or
            journal.get('cookie_purge_sites') or not journal['previous'].get('installed')):
            raise ValueError('A native-only Varnish transaction contains unrelated changes')
        if not service.running():
            raise RuntimeError('Native-only Varnish rollback needs a running owned base; transaction retained')
        service.owned_processes();service.owned_vcl_sources()
    cookie_invalidations=set(journal.get('cookie_purge_sites',[])) if journal.get('cookie_activation_attempted') else set()
    cookie_invalidations.update(item['site'] for item in journal.get('cookie_operations',[])
        if item['phase'] in ('committing','committed') and item['base_digest']!=item['target_digest'])
    if journal.get('local_started',True):
        bridge=journal.get('origin_bridge') if journal.get('bridge_ready') else None
        if bridge:
            # Both transports must serve before returning to the old VCL.
            origin_bridge.stage(bridge);native.reload_nginx();origin_bridge.wait(bridge,previous=True)
            restore_runtime(journal)
        for change in reversed(journal['changes']):routing.replace(change,reverse=True)
        if journal.get('active_before') is not None:service.write_vcl(service.ACTIVE,journal['active_before'])
        if journal['previous'].get('installed') and not bridge:restore_runtime(journal)
        if journal['changes']:reload_servers()
        if not journal['previous'].get('installed'):service.stop()
        journal['local_started']=False;state.save(JOURNAL,journal)
    if not native_only:cookie_bridge.rollback(journal,lambda value:state.save(JOURNAL,value))
    newer=cookie_bridge.preserved_newer(journal) if not native_only else False
    if newer:state.save(state.ROOT/'last-cookie-rollback.json',{'preserved_newer_application_policy':newer})
    for identity in cookie_invalidations:
        old=journal['previous'].get('sites',{}).get(identity)
        if old and old.get('enabled') and journal['previous'].get('installed') and service.running():service.purge(old)
    if journal.get('candidate') and service.running():
        try:service.prune()
        except (OSError,ValueError,RuntimeError):
            import syslog
            syslog.syslog(syslog.LOG_WARNING,'Varnish for Webuzo: unused candidate cleanup failed after rollback; the working policy was restored.')
    state.save(SETTINGS,journal['previous'])

def recover():
    cache_size.recover(SETTINGS)
    journal=state.read(JOURNAL)
    if journal:
        restore(journal);JOURNAL.unlink()

def apply(previous,next_config,cookie_force_sites=(),*,publish_parallel=True,native_only=False):
    if native_only:
        expected=copy.deepcopy(previous)
        for site in expected.get('sites',{}).values():site['parallel_esi']=False
        if not previous.get('installed') or next_config!=expected or publish_parallel or cookie_force_sites:
            raise ValueError('Native-only retirement may change only stored parallel ESI switches')
    else:
        next_config['cookie_defaults_version']=cookie_views.default_version()
        next_config['cookie_defaults_digest']=cookie_views.default_digest()
        next_config['cookie_defaults_profile_digests']=cookie_defaults.profile_digests()
        if next_config.get('installed'):next_config['proxy_timeouts']=native.proxy_timeouts()
    changes=[] if native_only else [change for change in plans(previous,next_config) if change['before']!=change['after']]
    bridge=None if native_only else origin_bridge.plan(changes,previous,next_config)
    parallel=parallel_esi_state.candidate(next_config['sites'],next_config,publish=publish_parallel,_retiring=native_only)
    content=policy.render(next_config['sites'],next_config['gateway'],next_config['origin'],next_config,parallel=parallel)
    runtime_before=service.current_source()[1] if previous.get('installed') else None
    native_changed=runtime_before is None or content.rstrip('\n')!=runtime_before.rstrip('\n')
    cookie_purge_sites=[]
    execution=cookie_execution.projections() if not native_only else None
    for sid,site in (next_config['sites'].items() if not native_only else ()):
        old=previous.get('sites',{}).get(sid,{})
        changed=(cookie_defaults.changed(previous,next_config,site.get('profile','basic'),old.get('profile','basic')) or
                 execution(previous.get('cookie_policies'),old.get('cookie_policies'),old.get('profile','basic'))!=execution(next_config.get('cookie_policies'),site.get('cookie_policies'),site.get('profile','basic')))
        changed=changed or cookie_bridge.configuration(old.get('cookie_integration'),old or site)!=cookie_bridge.configuration(site.get('cookie_integration'),site)
        if changed and site.get('enabled'):cookie_purge_sites.append(sid)
    journal=dict(previous=previous,changes=changes,active_before=native.read(service.ACTIVE).decode() if service.ACTIVE.exists() else None,old_vcl=None,
                 cookie_operations=[] if native_only else cookie_bridge.plan(previous,next_config,cookie_force_sites),cookie_purge_sites=cookie_purge_sites,cookie_activation_attempted=False,local_started=False,runtime_before=runtime_before,origin_bridge=bridge,bridge_ready=False)
    if native_only:journal['native_only']=True  # Same transaction and restore owner; no second journal.
    state.save(JOURNAL,journal)
    try:
        if not native_only:cookie_bridge.prepare(journal,lambda value:state.save(JOURNAL,value))
        journal['cookie_purge_sites']=sorted(set(journal['cookie_purge_sites'])|{item['site'] for item in journal['cookie_operations'] if item['base_digest']!=item['target_digest']})
        cookie_purge_sites=journal['cookie_purge_sites'];state.save(JOURNAL,journal)
        if next_config.get('installed'):
            if previous.get('installed'):
                if native_changed:
                    journal['old_vcl'],candidate=service.load(content);journal['candidate']=candidate;state.save(JOURNAL,journal)
                if bridge:
                    journal['local_started']=True;state.save(JOURNAL,journal)
                    origin_bridge.stage(bridge);native.reload_nginx();origin_bridge.wait(bridge)
                    journal['bridge_ready']=True;state.save(JOURNAL,journal)
                if not native_only:cookie_bridge.commit(journal,lambda value:state.save(JOURNAL,value))
                if native_changed:
                    journal.update(cookie_activation_attempted=not native_only,local_started=True);state.save(JOURNAL,journal)
                    service.admin('vcl.use',candidate)
            else:
                journal['local_started']=True;state.save(JOURNAL,journal)
                service.write_vcl(service.ACTIVE,content)
                cookie_bridge.commit(journal,lambda value:state.save(JOURNAL,value))
                journal['cookie_activation_attempted']=True;state.save(JOURNAL,journal)
                native.run('systemctl','enable','--now','varnish-for-webuzo')
                service.wait()
            for sid,site in (next_config['sites'].items() if not native_only else ()):
                old=previous.get('sites',{}).get(sid,{})
                changed=any(old.get(k,'' if k in ('recv_vcl','backend_vcl') else None)!=site.get(k,'' if k in ('recv_vcl','backend_vcl') else None) for k in ('enabled','bypass','names','recv_vcl','backend_vcl'))
                changed=changed or old.get('cms_installations',[])!=site.get('cms_installations',[])
                changed=changed or old.get('cms_cookies',[])!=site.get('cms_cookies',[])
                changed=changed or aggressive.settings(old)!=aggressive.settings(site)
                changed=changed or aggressive.cookie_rules_changed(old,site)
                changed=changed or execution(previous.get('cookie_policies'),old.get('cookie_policies'),old.get('profile','basic'))!=execution(next_config.get('cookie_policies'),site.get('cookie_policies'),site.get('profile','basic'))
                changed=changed or sid in cookie_purge_sites
                changed=changed or profiles.selected(old)!=profiles.selected(site) or profiles.rules(previous,profiles.selected(site))!=profiles.rules(next_config,profiles.selected(site))
                if site.get('enabled') and changed:service.purge(site)
        if changes:
            journal['local_started']=True;state.save(JOURNAL,journal)
            for change in changes:routing.replace(change)
            reload_servers()
        if next_config.get('installed') and not native_only:connections.wait(next_config)
        if next_config.get('installed'):
            if content!=journal['active_before']:
                if native_only and not journal['local_started']:
                    journal['local_started']=True;state.save(JOURNAL,journal)
                service.write_vcl(service.ACTIVE,content)
        else:
            journal['local_started']=True;state.save(JOURNAL,journal)
            service.stop()
        state.save(SETTINGS,next_config);JOURNAL.unlink()
    except Exception:
        restore(journal);JOURNAL.unlink()
        if not native_only and cookie_bridge.preserved_newer(journal):
            raise cookie_bridge.cookie_control.ControlError('Cookie policy update failed. Newer WordPress cookie settings were preserved.') from None
        raise
    if next_config.get('installed'):service.prune()

def reload_servers():
    native.run(native.NGINX,'-t');native.run(native.APACHE,'-t')
    native.run(native.APACHE,'graceful');native.reload_nginx()


def apply_cookie_only(previous,config,cookie_force_sites=()):
    """A retained panel can sync WordPress without installing/starting a proxy."""
    config['cookie_defaults_version']=cookie_views.default_version()
    config['cookie_defaults_digest']=cookie_views.default_digest()
    config['cookie_defaults_profile_digests']=cookie_defaults.profile_digests()
    operations=cookie_bridge.plan(previous,config,cookie_force_sites)
    journal=dict(previous=previous,changes=[],active_before=None,old_vcl=None,
                 cookie_operations=operations,local_started=False,cookie_purge_sites=[])
    state.save(JOURNAL,journal)
    try:
        cookie_bridge.prepare(journal,lambda value:state.save(JOURNAL,value))
        cookie_bridge.commit(journal,lambda value:state.save(JOURNAL,value))
        state.save(SETTINGS,config);JOURNAL.unlink()
    except Exception:
        restore(journal);JOURNAL.unlink()
        if cookie_bridge.preserved_newer(journal):
            raise cookie_bridge.cookie_control.ControlError('Cookie policy update failed. Newer WordPress cookie settings were preserved.') from None
        raise
    return bool(operations)

def validate_vcl(sites,config,sid=None):
    validation=copy.deepcopy(sites)
    if sid:validation[sid]['enabled']=True
    compile_config=dict(config,proxy_timeouts=native.proxy_timeouts())
    parallel=parallel_esi_state.candidate(validation,compile_config)
    _,candidate=service.load(policy.render(validation,config['gateway'],config['origin'],compile_config,parallel=parallel))
    service.admin('vcl.discard',candidate)
    path=routing.CONFIG/'generations'/(candidate+'.vcl');state.trusted(path);path.unlink()

def action(request):
    if request.get('action') in ('cookie_policies_status','cookie_policies_save','cookie_integration_status'):
        return cookie_policy_action(request)
    if request.get('actor')!='root' or request.get('admin') is not True:raise ValueError('Webuzo administrator access is required')
    operation=request.get('action')
    allowed={'status','install','configure','purge','reconcile','start','remove','usage','resize','connection','connection_setup','vcl','defaults','profile_rules','browser_defaults','browser_site','browser_restore'}
    if operation not in allowed:raise ValueError('Unknown action')
    fields={'configure':{'id','enabled','bypass','profile','recv_vcl','backend_vcl','aggressive','aggressive_ttl','cms_excluded_directories','parallel_esi','origin_concurrency','origin_cart_concurrency'},'reconcile':{'refresh_cms'},'purge':{'id'},'connection':{'id'},'connection_setup':{'port'},'vcl':{'id','profile','recv_vcl','backend_vcl'},'resize':{'memory_mb'},'defaults':{'profile'},'profile_rules':{'profile','recv_vcl','backend_vcl'},'browser_defaults':{'settings'},'browser_site':{'id','settings'}}
    allowed_keys={'actor','admin','action'}|fields.get(operation,set())
    if set(request)-allowed_keys:raise ValueError('Unexpected request field')
    if 'refresh_cms' in request and type(request['refresh_cms']) is not bool:raise ValueError('CMS refresh must be a checkbox value')
    with state.locked():
        recover()
        if operation=='status':return status()
        previous=settings();sites=inventory(previous,discover=operation=='install' or request.get('refresh_cms',False),refresh_changed=operation=='reconcile')
        if operation=='reconcile' and previous.get('installed'):
            repository.reconcile_owned()
            repository.ensure_cookie_modules()
            repository.ensure_cookie_handoff()
            service.configure_esi(previous.get('memory_mb',256))
        if operation in ('usage','resize','connection','vcl') and not previous.get('installed'):raise ValueError('Install the Varnish service first')
        if operation=='usage':return dict(usage=service.usage(previous))
        if operation=='resize':
            changed=cache_size.resize(previous,request.get('memory_mb'),SETTINGS)
            return dict(status(),message='Cache size saved. Varnish restarted and the shared cache was cleared.' if changed else 'Cache size is unchanged; Varnish was not restarted.')
        if operation=='remove':
            remove_setup(previous);return dict(status(),message='Varnish setup removed. Sites now use their native Webuzo routing.')
        if operation=='start':
            if not previous.get('installed') or not service.UNIT.exists() or native.read(service.UNIT).decode()!=service.unit():raise ValueError('Install the owned service first')
            native.run('systemctl','start','varnish-for-webuzo');service.wait();return dict(status(),message='Varnish is running')
        config=copy.deepcopy(previous);config.update(sites=sites)
        if operation=='install':
            if previous.get('installed'):raise ValueError('The service is already installed')
            service.prepare();config.update(installed=True,gateway=secrets.token_hex(32),origin=secrets.token_hex(32))
            for site in sites.values():site['token']=secrets.token_hex(32)
        else:
            if not previous.get('installed'):raise ValueError('Install the Varnish service first')
            if operation=='defaults':config['default_profile']=profiles.name(request.get('profile'))
            if operation=='browser_restore':
                config['browser_cache']=browser_cache.defaults({})
                for site in sites.values():site['browser_cache']=None
            if operation=='browser_defaults':config['browser_cache']=browser_cache.validate(request.get('settings'))
            if operation=='profile_rules':
                profile=profiles.name(request.get('profile'))
                row={field:request.get(field) for field in ('recv_vcl','backend_vcl')}
                config.setdefault('profile_rules',{})[profile]=row
                profiles.rules(config,profile);validate_vcl(sites,config)
            if operation in ('configure','purge','connection','vcl','browser_site'):
                sid=state.identity(request.get('id'))
                if sid not in sites:raise ValueError('Unknown site')
                site=sites[sid]
                if operation=='browser_site':
                    if 'settings' not in request:raise ValueError('Browser cache settings are required')
                    site['browser_cache']=None if request['settings'] is None else browser_cache.validate(request['settings'])
                    if site['error']:raise ValueError(site['error'])
                if operation=='connection':
                    if sid not in previous.get('sites',{}):raise ValueError('Save the site settings first')
                    details=connections.details(site,previous)
                    details['ready']=details['ready'] and service.running()
                    return dict(connection=details)
                if operation=='vcl':
                    if site['error']:raise ValueError(site['error'])
                    site['profile']=profiles.name(request.get('profile',site['profile']))
                    for field,stage in (('recv_vcl','recv'),('backend_vcl','backend_response')):
                        source=request.get(field)
                        fragments.validate(source,stage);site[field]=source
                    # Compile even for a disabled site, without enabling its public routing.
                    validate_vcl(sites,config,sid)
                if operation=='purge':
                    if not site['enabled']:raise ValueError('Varnish is not enabled for this site')
                    service.purge(site);return dict(message='Site cache cleared')
                if operation=='configure':
                    if type(request.get('enabled')) is not bool:raise ValueError('Invalid enabled value')
                    if 'origin_concurrency' in request:
                        site['origin_concurrency']=origin_admission.limit(request['origin_concurrency'])
                    if 'origin_cart_concurrency' in request:
                        site['origin_cart_concurrency']=origin_admission.limit(request['origin_cart_concurrency'])
                    if 'parallel_esi' in request:
                        if type(request['parallel_esi']) is not bool:raise ValueError('Parallel ESI must be a checkbox value')
                        site['parallel_esi']=request['parallel_esi']
                    if site['error'] and request['enabled']:raise ValueError(site['error'])
                    site.update(enabled=request['enabled'],bypass=policy.paths(request.get('bypass',[])))
                    site.update(aggressive.settings(dict(site,**{k:request[k] for k in ('aggressive','aggressive_ttl') if k in request})))
                    if 'cms_excluded_directories' in request:
                        site['cms_excluded_directories']=cms_discovery.exclusions(request['cms_excluded_directories'])
                    cms_inventory.retain(site,previous.get('sites',{}).get(sid,{}))
                    if site.get('path'):cms_inventory.refresh(site,previous.get('sites',{}).get(sid,{}))
                    site['profile']=profiles.name(request.get('profile',site['profile']))
                    if any(field in request for field in ('recv_vcl','backend_vcl')):
                        for field,stage in (('recv_vcl','recv'),('backend_vcl','backend_response')):
                            source=request.get(field,site[field]);fragments.validate(source,stage);site[field]=source
                        if site['error']:raise ValueError(site['error'])
                        validate_vcl(sites,config,sid)
        if operation in ('install','reconcile','connection_setup'):
            connections.prepare(previous,config,request.get('port',config.get('control_port',connections.DEFAULT_PORT)))
        if operation=='configure':credentials.change(site,site['enabled'])
        apply(previous,config)
        return dict(status(),message={'install':'Varnish is ready. Enable the desired sites below.','configure':'Site profile and settings saved.','vcl':'Site VCL validated and applied.','reconcile':'Site list refreshed.','connection_setup':'Local HTTP connection saved. Show connection information in the site row for the application settings.','defaults':'Default profile saved. Existing sites keep their assigned profile.','profile_rules':'Central profile rules validated and applied to sites using this profile.','browser_defaults':'Browser cache defaults applied to sites using the central settings. Existing browser copies expire under their previous policy.','browser_site':'Browser cache settings saved for this site. Existing browser copies expire under their previous policy.','browser_restore':'Browser cache defaults restored and applied to all enabled sites: 30 days for ordinary assets and one year for versioned assets. Custom browser patterns and site overrides were cleared.'}[operation])

def cookie_policy_action(request):
    cookie_views.allowed(request)
    saving=request['action']=='cookie_policies_save'
    permitted={'actor','admin','action','id'}|({'settings','integration'} if saving else {'integration'} if request['action']=='cookie_integration_status' else set())
    if set(request)-permitted:raise ValueError('Unexpected cookie policy request field')
    with state.locked():
        if saving:recover()
        previous=settings();sites=inventory(previous)
        identity,_=cookie_views.scope(request,sites,saving=saving)
        config=copy.deepcopy(previous);config['sites']=sites
        if saving and not cookie_views.administrator(request):
            # Ownership is checked against fresh inventory, but an account's
            # cookie save is not a global domain-reconciliation operation.
            config['sites']=copy.deepcopy(previous.get('sites',{}))
            config['sites'][identity]=sites[identity]
        if request['action']=='cookie_integration_status':
            if identity is None:raise ValueError('Choose a site for its WordPress connection')
            return dict(cookie_integration=cookie_bridge.status(sites[identity],request.get('integration'),config))
        if saving:
            if 'settings' not in request:raise ValueError('Cookie policy settings are required')
            selected=cookie_views.normalize(request['settings'])
            if identity is None:config['cookie_policies']=selected
            else:sites[identity]['cookie_policies']=selected
            if 'integration' in request:
                if identity is None:raise ValueError('WordPress connections are configured per site')
                sites[identity]['cookie_integration']=cookie_bridge.configuration(request['integration'],sites[identity])
                sites[identity].pop('cookie_integration_notice',None)
            try:
                force_sites=tuple(config['sites']) if identity is None else (identity,)
                if config.get('installed'):apply(previous,config,cookie_force_sites=force_sites)
                else:apply_cookie_only(previous,config,cookie_force_sites=force_sites)
            except Exception as error:
                if cookie_views.administrator(request):raise
                if isinstance(error,cookie_bridge.cookie_control.ControlError):raise
                raise RuntimeError('The cookie policy could not be applied. The previous policy was restored; contact the hosting administrator.') from None
        result=cookie_views.view(config,sites,dict(request,id=identity))
        if saving:
            active=result['cookie_policies']['enabled']
            linked=any(row.get('cookie_integration',{}).get('enabled') for row in sites.values() if row.get('cookie_integration') and (identity is None or row['id']==identity))
            result['message']=('Cookie policies validated and applied.' if active else
                'Cookie policies saved through the configured UltraCache connection. Varnish is disabled for this scope.' if linked else
                'Cookie policies saved. They will apply when Varnish is enabled for this scope.')
        return result


def remove():
    with state.locked():
        recover();remove_setup(settings())

def retire_parallel_esi():
    """Existing root lifecycle caller holds ONE operation lock for this action."""
    import parallel_esi_storage
    import prepare_cookie_module
    # Optional removal never takes over a resize, routing, install or restore
    # transaction. Its native-only apply still uses the normal journal owner.
    if any(path.exists() or path.is_symlink() for path in (JOURNAL,cache_size.journal_path())):
        raise RuntimeError('A pending Varnish transaction needs normal recovery before optional retirement')
    managed=service.managed_state()
    if managed.get('ActiveState')=='activating':
        service.wait();managed=service.managed_state()
    live=managed.get('ActiveState')=='active'
    if live:
        service.owned_processes()
        previous_sources=service.owned_vcl_sources()
    previous=settings();config=copy.deepcopy(previous)
    for site in config.get('sites',{}).values():site['parallel_esi']=False
    if service.UNIT.exists() or service.UNIT.is_symlink():
        if native.read(service.UNIT).decode()!=service.unit(config.get('memory_mb',256)):
            raise ValueError('The owned Varnish unit changed; optional files were retained')
    if live:
        if not config.get('installed'):
            raise RuntimeError('An active cache instance has no committed owned installation')
        # Refuse foreign/unproved loaded VCLs before normal apply can prune.
        previous_sources.update(service.owned_vcl_sources(previous_sources))
        apply(previous,config,publish_parallel=False,native_only=True)
    else:
        service.assert_inactive()
        if config!=previous:state.save(SETTINGS,config)
    # The same committed-policy owner is used at prestart. Its locked helper
    # never starts a stopped service and does not recreate missing optional code.
    prepare_cookie_module.prepare_parallel_policy_locked(retiring=True)
    expected=native.read(service.ACTIVE).decode() if service.ACTIVE.exists() else None
    if live:
        if expected is None:
            raise RuntimeError('The committed serial startup policy is missing')
        observed=service.current_source()[1]
        if observed is None or observed.rstrip('\n')!=expected.rstrip('\n'):
            _,generation=service.load(expected);service.admin('vcl.use',generation)
        service.prune()
        def assert_unloaded(candidates):
            service.assert_optional_unloaded(expected,candidates,config.get('memory_mb',256),previous_sources)
    else:
        def assert_unloaded(candidates):
            service.assert_optional_inactive(expected,candidates)
    report=parallel_esi_storage.retire(state.ROOT,routing.CONFIG/'parallel-esi',
                                      trusted=state.trusted,assert_unloaded=assert_unloaded)
    try:
        # Re-read the same committed owner after complete OR partial cleanup.
        # A revoked pointer changes metadata even when later unlinks failed.
        prepare_cookie_module.prepare_parallel_policy_locked(retiring=True)
        if live:
            final=native.read(service.ACTIVE).decode()
            if final.rstrip('\n')!=expected.rstrip('\n'):
                _,generation=service.load(final);service.admin('vcl.use',generation);service.prune()
            observed=service.current_source()[1]
            if observed is None or observed.rstrip('\n')!=final.rstrip('\n'):
                raise RuntimeError('The final serial metadata generation could not be verified')
    except Exception as error:
        report['complete']=False
        report['finalization_error']=str(error)
    return report


def remove_setup(previous):
    if previous.get('installed'):
        config=copy.deepcopy(previous);config['installed']=False
        for site in config['sites'].values():site['enabled']=False
        apply(previous,config)
        for site in previous['sites'].values():
            try:credentials.change(site,False)
            except (KeyError,RuntimeError):pass  # Account-controlled files cannot prevent global deactivation; the capability is revoked by VCL/service removal.
