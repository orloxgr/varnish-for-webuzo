"""Own a separate systemd instance; never alter Webuzo or vendor service units."""
from pathlib import Path
import grp
import hashlib
import json
import os
import secrets
import socket
import time
import pwd
import re
import stat
import repository
import native
import routing
import state
import vcl_cli

UNIT=Path('/etc/systemd/system/varnish-for-webuzo.service')
ADMIN_SECRET=routing.CONFIG/'admin.secret'
ACTIVE=routing.CONFIG/'active.vcl'
DAEMON='webuzo-varnish'
CACHE=Path('/var/lib/varnish-for-webuzo-cache')
ESI_FEATURE='+esi_ignore_other_elements'
PREPARE_COOKIE='ExecStartPre=+/usr/bin/python3 -I /usr/local/webuzo/plugins/varnish-for-webuzo/src/prepare_cookie_module.py\n'

def installed():return Path('/usr/sbin/varnishd').is_file()
def running():
    return native.run('systemctl','show','varnish-for-webuzo','--property=ActiveState','--value').strip()=='active'

class CLIUnavailable(RuntimeError):
    """The native client could not connect; authentication errors are different."""


def admin(*args):
    if args and args[0]=='vcl.load':
        return vcl_cli.load('127.0.0.1:6086',ADMIN_SECRET,*args[1:])
    try:
        return native.run('/usr/bin/varnishadm','-T','127.0.0.1:6086','-S',ADMIN_SECRET,*args)
    except RuntimeError as error:
        # This is the pinned native client's connection diagnostic. Do not
        # swallow an actual authentication, protocol or command rejection.
        if str(error).startswith('Connection failed ('):
            raise CLIUnavailable(str(error)) from error
        raise


def managed_state():
    raw=native.run('systemctl','show','varnish-for-webuzo',
                   '--property=LoadState,ActiveState,SubState,MainPID,Result,ControlGroup,Job,FragmentPath,DropInPaths')
    return dict(line.split('=',1) for line in raw.splitlines() if '=' in line)

def current_source():
    """Read an owned content-addressed generation without a CLI source dump.

    Boot, external and older random generations are adopted through load/use
    once. Their active name remains available for transaction rollback.
    """
    try:
        active=next(line.split()[-1] for line in admin('vcl.list').splitlines() if line.strip().startswith('active'))
        match=re.fullmatch(r'wvw_([0-9a-f]{64})_[0-9a-f]{32}',active)
        if not match:return active,None
        path=routing.CONFIG/'generations'/(active+'.vcl')
        if not path.exists():return active,None
        source=native.read(path).decode()
        if hashlib.sha256(source.encode()).hexdigest()!=match[1]:return active,None
        return active,source
    except Exception:
        # CLI errors can contain a partial VCL listing, including site tokens.
        raise RuntimeError('The running VCL source could not be verified; existing policy was left unchanged') from None

def wait():
    """Actual readiness/failure, without an addon elapsed-time cutoff.

    Native CLI connection/framing defaults remain; native I/O is not unlimited.
    KeyboardInterrupt/cancellation propagates through this one readiness loop.
    """
    while True:
        managed=managed_state()
        if (managed.get('LoadState')=='not-found' or
            managed.get('ActiveState') in ('failed','inactive','deactivating')):
            raise RuntimeError('The owned Varnish service stopped or failed before readiness')
        pid=managed.get('MainPID','')
        has_manager=pid.isdecimal() and int(pid)>0
        manager=_process(int(pid)) if has_manager else None
        if ((managed.get('ActiveState')=='active' and (managed.get('SubState')=='exited' or not has_manager)) or
            (has_manager and manager is None)):
            raise RuntimeError('The owned Varnish manager exited before readiness')
        if managed.get('ActiveState')=='activating' and not has_manager:
            # Start-pre has no manager yet; an unrelated CLI reply cannot make
            # this actual unit ready before its own process exists.
            time.sleep(.1);continue
        try:
            child=admin('status').strip()
        except CLIUnavailable:
            # A starting manager may not have opened its CLI yet. Re-read the
            # actual service state on this same loop, never an elapsed timer.
            time.sleep(.1);continue
        if child=='Child in state running':return
        if child not in ('Child in state starting','Child in state died, (restarting)'):
            if child!='Child in state stopped' or managed.get('ActiveState')!='activating':
                raise RuntimeError('The native Varnish child is not starting or running')
        time.sleep(.1)


def _process(pid):
    proc=Path('/proc')/str(pid)
    try:
        first=(proc/'stat').read_text().rsplit(')',1)[1].split()
        if first[0] in ('Z','X','x'):return None
        identity=(int(pid),int(first[19]))
        command=(proc/'cmdline').read_bytes().split(b'\0')
        second=(proc/'stat').read_text().rsplit(')',1)[1].split()
        if int(second[19])!=identity[1] or second[0] in ('Z','X','x'):return None
        return dict(pid=identity[0],start=identity[1],ppid=int(first[1]),command=command)
    except (FileNotFoundError,ProcessLookupError):return None


def owned_processes():
    """Read this managed instance and its descendants, never scan the host."""
    managed=managed_state();pid=managed.get('MainPID','')
    if not pid.isdecimal() or int(pid)<1:
        raise RuntimeError('The owned Varnish manager has no process identity')
    manager=_process(int(pid))
    if manager is None:raise RuntimeError('The owned Varnish manager exited')
    if managed.get('FragmentPath')!=str(UNIT) or managed.get('DropInPaths'):
        raise RuntimeError('The effective Varnish unit is not the fixed owned instance')
    state.trusted(ACTIVE);state.trusted(ADMIN_SECRET)
    arguments=manager['command']
    required=((b'-n',str(CACHE).encode()),(b'-f',str(ACTIVE).encode()),
              (b'-S',str(ADMIN_SECRET).encode()),(b'-T',b'127.0.0.1:6086'))
    # This fixed unit emits separate short options. Do not reinterpret packed
    # or clustered argv forms, nor allow a later option to override ownership.
    if (not arguments or arguments[0]!=b'/usr/sbin/varnishd' or
        any(arg.startswith(b'-') and (len(arg)!=2 or arg==b'--') for arg in arguments[1:]) or
        any(arguments.count(flag)!=1 or
            sum(arguments[i]==flag and arguments[i+1]==value for i in range(len(arguments)-1))!=1
            for flag,value in required)):
        raise RuntimeError('The managed process is not the owned Varnish instance')
    result=[];pending=[manager]
    while pending:
        entry=pending.pop();result.append((entry['pid'],entry['start']))
        children=Path('/proc')/str(entry['pid'])/'task'/str(entry['pid'])/'children'
        try:values=children.read_text().split()
        except (FileNotFoundError,ProcessLookupError):continue
        for value in values:
            child=_process(int(value))
            if child is not None and child['ppid']==entry['pid']:pending.append(child)
    return tuple(result)


def owned_vcl_sources(previous=None):
    """Prove actual loaded generations before the normal prune can discard them."""
    result={}
    for line in admin('vcl.list').splitlines():
        if not line.split():continue
        name=line.split()[-1]
        if name=='boot':continue  # The exact owned unit starts its boot policy.
        match=re.fullmatch(r'wvw_([0-9a-f]{64})_[0-9a-f]{32}',name)
        if not match:
            raise RuntimeError('An additional foreign VCL was retained; optional retirement cannot discard it')
        path=routing.CONFIG/'generations'/(name+'.vcl')
        if not path.exists() and not path.is_symlink() and previous is not None and name in previous:
            # Native discard can leave a busy generation listed after normal
            # prune removes its source. Use only our actual pre-apply proof.
            source=previous[name]
        else:source=native.read(path).decode()
        if hashlib.sha256(source.encode()).hexdigest()!=match[1]:
            raise RuntimeError('An additional loaded VCL has no verified owned source')
        result[name]=source
    return result


def assert_optional_unloaded(expected_source, candidates, size, previous_sources):
    """Restart only for observed owned references; preserve a quiet warm cache."""
    if re.search(r'^\s*import\s+pesi\b',expected_source,re.M):
        raise RuntimeError('The committed retirement policy still imports optional ESI')
    paths={path for build in candidates for path in build['paths']}
    inodes={(os.major(device),os.minor(device),inode) for build in candidates for device,inode in build['inodes']}
    def observe():
        active,source=current_source()
        if source is None or source.rstrip('\n')!=expected_source.rstrip('\n'):
            raise RuntimeError('The actual active Varnish generation is not the committed serial policy')
        retained=False
        for name,saved in owned_vcl_sources(previous_sources).items():
            if name==active:continue
            for tail in re.findall(r'^\s*import\s+pesi\b([^\n]*)',saved,re.M):
                imported=re.fullmatch(r'\s+from\s+("(?:[^"\\]|\\.)*")\s*;\s*',tail)
                if imported is None or json.loads(imported[1]) not in paths:
                    raise RuntimeError('Unverified optional ESI import retained in generation '+name)
                retained=True
        processes=owned_processes()
        for pid,start in processes:
            for line in (Path('/proc')/str(pid)/'maps').read_text().splitlines():
                fields=line.split(maxsplit=5)
                if len(fields)<6:continue
                path=fields[5].removesuffix(' (deleted)')
                major,minor=fields[3].split(':');mapped=(int(major,16),int(minor,16),int(fields[4]))
                if mapped in inodes:
                    retained=True
                elif path in paths or re.search(r'(?:^|/)(?:libvmod_|_vmod_)pesi(?:[.\-]|$)',path):
                    # A basename is only a reason to investigate, never proof
                    # that a foreign/deleted cached module is ours to unload.
                    try:
                        if fields[5].endswith(' (deleted)'):
                            # The native cache unlinks a copied VMOD while its
                            # bytes remain mapped. Read that exact kernel map,
                            # never infer ownership from its name or old source.
                            if not re.fullmatch(r'[0-9a-f]+-[0-9a-f]+',fields[0]):
                                raise ValueError('invalid native mapped range')
                            backing=Path('/proc')/str(pid)/'map_files'/fields[0]
                            descriptor=os.open(backing,os.O_RDONLY|os.O_NONBLOCK)
                        else:
                            descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                        with os.fdopen(descriptor,'rb') as stream:
                            before=os.fstat(stream.fileno())
                            identity=(os.major(before.st_dev),os.minor(before.st_dev),before.st_ino)
                            if not stat.S_ISREG(before.st_mode) or identity!=mapped:
                                raise ValueError('mapped inode differs from the backing file')
                            digest=hashlib.sha256()
                            for raw in iter(lambda:stream.read(1024*1024),b''):digest.update(raw)
                            after=os.fstat(stream.fileno())
                            if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):
                                raise ValueError('backing file changed during verification')
                        if digest.hexdigest() not in {build['moduleSha256'] for build in candidates}:
                            raise ValueError('backing bytes do not match an owned module')
                    except (OSError,ValueError) as error:
                        raise RuntimeError('Unverified optional ESI reference retained: PID '+str(pid)+' '+path+' ('+str(error)+')') from None
                    retained=True
            current=_process(pid)
            if current is None or current['start']!=start:
                raise RuntimeError('The owned Varnish process changed during the unload check')
        return processes,retained
    previous,retained=observe()
    if not retained:return
    restart(size)
    _,generation=load(expected_source);admin('vcl.use',generation);prune()
    for pid,start in previous:
        current=_process(pid)
        if current is not None and current['start']==start:
            raise RuntimeError('A previous owned Varnish process still retains optional code')
    if observe()[1]:raise RuntimeError('An owned Varnish reference still retains optional ESI after restart')


def assert_inactive():
    """Observe this quiet owned unit, its cgroup and its cache-instance PID file."""
    managed=managed_state()
    if (managed.get('ActiveState') not in ('inactive','failed') and managed.get('LoadState')!='not-found'):
        raise RuntimeError('The owned Varnish service is active or transitioning, not inactive')
    if managed.get('MainPID','0') not in ('','0') or (managed.get('Job') or '0').split()[0]!='0':
        raise RuntimeError('The owned Varnish service still has a process or pending job')
    group=managed.get('ControlGroup') or '/system.slice/varnish-for-webuzo.service'
    if not group.startswith('/') or '..' in Path(group).parts:
        raise ValueError('Invalid owned Varnish cgroup')
    # Inspect only the native owner's group, including any owned subgroups.
    cgroup=Path('/sys/fs/cgroup')/group.lstrip('/')
    if cgroup.exists():
        files=list(cgroup.rglob('cgroup.procs'))
        if not files:raise RuntimeError('The owned cgroup process state could not be established')
        if any(_process(int(pid)) is not None for path in files for pid in path.read_text().split()):
            raise RuntimeError('The owned Varnish cgroup still contains live processes')
    if CACHE.exists() or CACHE.is_symlink():
        info=CACHE.lstat();account=pwd.getpwnam(DAEMON)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid!=account.pw_uid or
            info.st_gid!=account.pw_gid or stat.S_IMODE(info.st_mode)!=0o700):
            raise ValueError('The owned cache-instance directory changed')
        pidfile=CACHE/'_.pid'
        if pidfile.exists() or pidfile.is_symlink():
            info=pidfile.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0,account.pw_uid) or info.st_mode&0o022:
                raise ValueError('The owned cache-instance PID file changed')
            value=pidfile.read_text().strip()
            if not value.isdecimal():raise ValueError('Invalid owned cache-instance PID')
            process=_process(int(value))
            if process is not None:
                args=process['command']
                if any(args[i]==b'-n' and args[i+1]==str(CACHE).encode() for i in range(len(args)-1)):
                    raise RuntimeError('The owned cache-instance process is still alive')


def assert_optional_inactive(expected_source, candidates):
    assert_inactive()
    if ACTIVE.exists() or ACTIVE.is_symlink():
        source=native.read(ACTIVE).decode()
        if (expected_source is None or source.rstrip('\n')!=expected_source.rstrip('\n') or
            re.search(r'^\s*import\s+pesi\b',source,re.M)):
            raise RuntimeError('An unproved optional ESI startup reference remains')

def memory_mb(value):
    if type(value) is not int or value < 1:raise ValueError('Cache size must be a positive number of MiB')
    return value

def unit(size=None):
    if size is None:size=state.read(state.ROOT/'settings.json',{}).get('memory_mb',256)
    memory_mb(size)
    return '''[Unit]
Description=Varnish for Webuzo
After=network.target nginx.service
[Service]
Type=simple
TimeoutStartSec=infinity
User=webuzo-varnish
Group=webuzo-varnish
StateDirectory=varnish-for-webuzo-cache
StateDirectoryMode=0700
RuntimeDirectory=varnish-for-webuzo-cache
RuntimeDirectoryMode=0755
COOKIE_MODULE_PREPARE
ExecStart=/usr/sbin/varnishd -j none -F -a public=/run/varnish-for-webuzo-cache/frontend.sock,mode=0666 -T 127.0.0.1:6086 -S /etc/varnish-for-webuzo/admin.secret -f /etc/varnish-for-webuzo/active.vcl -n /var/lib/varnish-for-webuzo-cache -p feature=+esi_ignore_other_elements -s malloc,CACHE_BUDGETm
Restart=on-failure
RestartSec=2
LimitNOFILE=131072
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=/var/lib/varnish-for-webuzo-cache
[Install]
WantedBy=multi-user.target
'''.replace('CACHE_BUDGET',str(size)).replace('COOKIE_MODULE_PREPARE\n',PREPARE_COOKIE)

def configure_esi(size=None):
    """Persist native attribute parsing and enable it without restarting Varnish."""
    expected=unit(size).encode()
    previous=native.read(UNIT)
    # Accept only the exact owned unit, with or without this added parameter.
    owned={value.replace(feature,b'') if feature else value
           for value in (expected,expected.replace(PREPARE_COOKIE.encode(),b'').replace(b'TimeoutStartSec=infinity\n',b''))
           for feature in (b'',b' -p feature='+ESI_FEATURE.encode())}
    if previous not in owned:
        raise ValueError('The owned service unit was changed')
    changed=previous!=expected
    try:
        if changed:
            state.write(UNIT,expected);UNIT.chmod(0o644)
            native.run('systemctl','daemon-reload')
        if running():
            # Incremental native syntax keeps every other runtime feature flag.
            admin('param.set','feature',ESI_FEATURE)
    except Exception:
        if changed:
            state.write(UNIT,previous);UNIT.chmod(0o644)
            native.run('systemctl','daemon-reload')
        raise

def usage(config):
    data=json.loads(native.run('/usr/bin/varnishstat','-n',CACHE,'-1','-j'))
    counters=data.get('counters',data)
    def counter(name):
        value=counters.get(name,{}).get('value')
        return value if type(value) in (int,float) and value>=0 else None
    used,free=counter('SMA.s0.g_bytes'),counter('SMA.s0.g_space')
    if used is None or free is None:raise RuntimeError('Native malloc cache counters are unavailable')
    raw=native.run('systemctl','show','varnish-for-webuzo','--property=MemoryCurrent','--value').strip()
    return dict(used_bytes=used,free_bytes=free,budget_mb=config.get('memory_mb',256),
                process_bytes=int(raw) if raw.isdecimal() else None,
                hits=counter('MAIN.cache_hit'),misses=counter('MAIN.cache_miss'),passes=counter('MAIN.s_pass'))

def restart(size):
    native.run('systemctl','daemon-reload')
    native.run('systemctl','reset-failed','varnish-for-webuzo')
    native.run('systemctl','restart','varnish-for-webuzo');wait()
    pid=native.run('systemctl','show','varnish-for-webuzo','--property=MainPID','--value').strip()
    if not pid.isdecimal() or int(pid)<1:raise RuntimeError('The Varnish manager is unavailable')
    args=(Path('/proc')/pid/'cmdline').read_bytes().decode().split('\0')
    if Path(args[0]).name!='varnishd' or sum(args[i]=='-s' and args[i+1]=='malloc,'+str(size)+'m' for i in range(len(args)-1))!=1:
        raise RuntimeError('The running cache storage does not match the requested size')

def prepare():
    for port in (6086,):
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:sock.bind(('127.0.0.1',port))
            except OSError:raise ValueError('Required local port is already in use: '+str(port)) from None
    if UNIT.exists() and native.read(UNIT).decode()!=unit():raise ValueError('An independent unit already uses this service name')
    repository.ensure_package()
    try:daemon=pwd.getpwnam(DAEMON)
    except KeyError:
        native.run('useradd','--system','--user-group','--no-create-home','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',DAEMON)
        daemon=pwd.getpwnam(DAEMON)
    group=grp.getgrnam(DAEMON)
    if (not 0<daemon.pw_uid<1000 or daemon.pw_gid!=group.gr_gid or group.gr_gid==0 or daemon.pw_dir!='/nonexistent' or daemon.pw_shell!='/usr/sbin/nologin' or
        {p.pw_name for p in pwd.getpwall() if p.pw_gid==group.gr_gid}-{DAEMON} or set(group.gr_mem)-{DAEMON,'root'}):
        raise ValueError('The dedicated Varnish system identity is unsafe')
    if CACHE.exists() or CACHE.is_symlink():
        info=CACHE.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=daemon.pw_uid or info.st_gid!=group.gr_gid or stat.S_IMODE(info.st_mode)!=0o700:
            raise ValueError('Untrusted Varnish runtime directory')
    state.mkdir(routing.CONFIG,0o750);os.chown(routing.CONFIG,0,group.gr_gid)
    state.mkdir(routing.CONFIG/'generations',0o750);os.chown(routing.CONFIG/'generations',0,group.gr_gid)
    if not ADMIN_SECRET.exists():state.write(ADMIN_SECRET,secrets.token_hex(32).encode())
    state.trusted(ADMIN_SECRET);os.chown(ADMIN_SECRET,0,group.gr_gid);ADMIN_SECRET.chmod(0o640)
    state.write(UNIT,unit().encode());UNIT.chmod(0o644)
    native.run('systemctl','daemon-reload')

def write_vcl(path,content):
    state.write(path,content.encode());os.chown(path,0,grp.getgrnam(DAEMON).gr_gid);path.chmod(0o640)

def load_diagnostic(name,error,verification=None):
    # Compiler output may echo VCL, site credentials or inline C. Only a fixed
    # category/status reaches the panel; the original belongs to root alone.
    status_code=error.status if isinstance(error,vcl_cli.LoadFailure) else None
    kind=error.kind if isinstance(error,vcl_cli.LoadFailure) else 'load-verification'
    reason=('Native CLI status '+str(status_code)) if status_code is not None else {
        'cli-communication':'CLI communication failure',
        'invalid-cli-reply':'Invalid or incomplete CLI reply',
        'load-verification':'VCL registration could not be verified'}[kind]
    try:
        state.save(state.ROOT/'last-vcl-error.json',dict(time_utc=time.time(),candidate=name,
            category=kind,status=status_code,diagnostic=str(error),verification_diagnostic=verification))
    except Exception:
        return '. '+reason+'. Root-private diagnostics could not be saved'
    return '. '+reason+'. Root-private diagnostics: /var/lib/varnish-for-webuzo/last-vcl-error.json'

def load(content):
    name='wvw_'+hashlib.sha256(content.encode()).hexdigest()+'_'+secrets.token_hex(16)
    path=routing.CONFIG/'generations'/(name+'.vcl');write_vcl(path,content)
    try:
        admin('vcl.load',name,str(path))
    except Exception as error:
        # A lost CLI reply does not prove rejection: the manager may already
        # have loaded this exact generation. Never activate an unverified VCL.
        verification=None
        try:
            listing=admin('vcl.list')
            entries=[line.split() for line in listing.splitlines() if line.split()]
            active=next(parts[-1] for parts in entries if parts[0]=='active')
            if any(parts[-1]==name for parts in entries):return active,name
            absent=True
        except Exception as check_error:
            absent=False;verification=str(check_error)
        diagnostic=load_diagnostic(name,error,verification)
        rejected=isinstance(error,vcl_cli.LoadFailure) and error.rejected
        if absent:
            path.unlink()
            detail='Varnish rejected the candidate policy' if rejected else 'Varnish could not load the candidate policy'
        else:
            detail='The candidate VCL load result could not be confirmed'
        raise RuntimeError(detail+'; existing policy retained'+diagnostic) from None
    try:
        entries=[line.split() for line in admin('vcl.list').splitlines() if line.split()]
        active=next(parts[-1] for parts in entries if parts[0]=='active')
        if not any(parts[-1]==name for parts in entries):raise ValueError('Candidate is not registered')
    except Exception as error:
        diagnostic=load_diagnostic(name,error)
        raise RuntimeError('The candidate VCL load result could not be confirmed; existing policy retained'+diagnostic) from None
    return active,name

def prune():
    # Discard only our unused generations, and preserve busy VCLs until later.
    for line in admin('vcl.list').splitlines():
        parts=line.split()
        if not parts or parts[0]=='active' or not parts[-1].startswith('wvw_'):continue
        try:admin('vcl.discard',parts[-1])
        except RuntimeError:continue
        path=routing.CONFIG/'generations'/(parts[-1]+'.vcl')
        # Old command timeouts could leave a registered VCL after the old
        # loader had already deleted its source. Discarding it is sufficient.
        state.trusted(path.parent,True)
        if not path.exists() and not path.is_symlink():continue
        state.trusted(path);path.unlink()

def purge(site):
    state.identity(site['id'])
    admin('ban','obj.http.X-WV-Site','==',site['id'])

def stop():
    if UNIT.exists():
        if native.read(UNIT).decode()!=unit():raise ValueError('The owned service unit was changed')
        native.run('systemctl','disable','--now','varnish-for-webuzo')
        # Varnish may report exit status 64 when systemd terminates its child.
        # Clear that stopped unit's failure state before systemd cleans its state.
        native.run('systemctl','reset-failed','varnish-for-webuzo')
        native.run('systemctl','clean','--what=state','varnish-for-webuzo')
        UNIT.unlink();native.run('systemctl','daemon-reload')
