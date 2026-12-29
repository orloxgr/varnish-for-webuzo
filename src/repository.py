"""Match the official signed APT repository to the installed Ubuntu release."""
import base64
import hashlib
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import native
import state

BASE='https://packages.varnish-software.com/varnish/ubuntu'
KEY_URL='https://packages.varnish-software.com/varnish/varnish.pub.asc'
KEY_SHA256='eea1110e5aa0afc0e8cfe872f0f5bbf0778d95e811227e19835c02378dd03ff2'
KEY=Path('/etc/apt/keyrings/varnish-for-webuzo.gpg')
SOURCE=Path('/etc/apt/sources.list.d/varnish-for-webuzo.list')
PIN=Path('/etc/apt/preferences.d/varnish-for-webuzo')
RECORD=state.ROOT/'repository.json'
PIN_TEXT='Package: varnish\nPin: version 9.1.*\nPin-Priority: 990\n'

def release():
    data=platform.freedesktop_os_release()
    codename=data.get('VERSION_CODENAME','')
    if data.get('ID')!='ubuntu' or not re.fullmatch('[a-z][a-z0-9]*',codename):
        raise ValueError('Automatic package setup requires Ubuntu with a valid release codename')
    return codename

def existing_source(codename,arch):
    files=[Path('/etc/apt/sources.list'),*Path('/etc/apt/sources.list.d').glob('*.list'),*Path('/etc/apt/sources.list.d').glob('*.sources')]
    for path in files:
        if path==SOURCE or not path.exists():continue
        state.trusted(path);text=path.read_text()
        if path.suffix=='.sources':
            for section in text.split('\n\n'):
                fields={line.split(':',1)[0].strip().lower():line.split(':',1)[1].strip() for line in section.splitlines() if ':' in line and not line.startswith('#')}
                if (fields.get('enabled','yes')!='no' and 'deb' in fields.get('types','').split()
                    and BASE in [uri.rstrip('/') for uri in fields.get('uris','').split()] and codename in fields.get('suites','').split()
                    and 'main' in fields.get('components','').split()
                    and ('architectures' not in fields or arch in fields['architectures'].split())):return True
        else:
            for line in text.splitlines():
                match=re.fullmatch(r'\s*deb\s+(?:\[([^\]]+)\]\s+)?(\S+)\s+(\S+)\s+(.+)',line)
                if not match or match[2].rstrip('/')!=BASE or match[3]!=codename or 'main' not in match[4].split('#',1)[0].split():continue
                arches=re.search(r'(?:^|\s)arch=([^\s]+)',match[1] or '')
                if not arches or arch in arches[1].split(','):return True
    return False

def architecture():
    value=native.run('/usr/bin/dpkg','--print-architecture').strip()
    if not re.fullmatch('[a-z0-9][a-z0-9-]*',value):raise ValueError('Invalid native package architecture')
    return value


def source_text(codename,arch=None):
    options=('arch='+arch+' ' if arch else '')+'signed-by='+str(KEY)
    return '# Managed by varnish-for-webuzo\ndeb ['+options+'] '+BASE+' '+codename+' main\n'


def owned_source(value):
    if value is None:return
    # Recognize only our own generated source syntax, including its current
    # suite. Reconciliation can then follow an OS upgrade without rewriting
    # an administrator's independent source or silently choosing another suite.
    expression=(r'\# Managed by varnish-for-webuzo\ndeb \[(?:arch=([a-z0-9-]+) )?signed-by='
        +re.escape(str(KEY))+r'\] '+re.escape(BASE)+r' ([a-z][a-z0-9]*) main\n')
    if not isinstance(value,str) or not re.fullmatch(expression,value):raise ValueError('Unsupported repository source record')


def verify_release(codename,arch,key):
    """Verify signed metadata before changing any persistent repository files."""
    try:
        with urllib.request.urlopen(BASE+'/dists/'+codename+'/InRelease',timeout=30) as response:metadata=response.read()
    except OSError as error:
        raise ValueError('The official Varnish repository is unavailable for Ubuntu '+codename+': '+str(error)) from error
    with tempfile.TemporaryDirectory(dir=state.ROOT) as folder:
        folder=Path(folder);keyfile=folder/'key.gpg';signed=folder/'InRelease';plain=folder/'Release'
        keyfile.write_bytes(key);signed.write_bytes(metadata)
        native.run('/usr/bin/gpgv','--homedir',folder,'--keyring',keyfile,'--output',plain,signed)
        text=plain.read_text()
    fields={};name=None
    for line in text.splitlines():
        if line[:1].isspace() and name:fields[name]+='\n'+line.strip()
        elif ':' in line:name,value=line.split(':',1);fields[name]=value.strip()
    if fields.get('Codename')!=codename or fields.get('Origin')!='Varnish':
        raise ValueError('The signed Varnish repository does not match Ubuntu '+codename)
    indexes=[line.split() for line in fields.get('SHA256','').splitlines()]
    if not any(len(row)==3 and re.fullmatch('[0-9a-fA-F]{64}',row[0]) and row[1].isdigit()
        and row[2] in ('main/binary-'+arch+'/Packages','main/binary-'+arch+'/Packages.gz','main/binary-'+arch+'/Packages.xz') for row in indexes):
        raise ValueError('The signed Varnish repository has no package index for '+arch+' on '+codename)


def setup():
    codename=release();arch=architecture();record=state.read(RECORD)
    if record is None:
        for path in (KEY,SOURCE,PIN):
            if path.exists() or path.is_symlink():raise ValueError('An unmanaged repository file uses the plugin path: '+str(path))
        with urllib.request.urlopen(KEY_URL,timeout=30) as response:data=response.read(65537)
        if hashlib.sha256(data).hexdigest()!=KEY_SHA256:raise ValueError('The upstream signing key differs from the verified key')
        if not shutil.which('gpg'):
            native.run('apt-get','update','-o','APT::Update::Error-Mode=any')
            native.run('env','DEBIAN_FRONTEND=noninteractive','apt-get','install','-y','gnupg')
        with tempfile.TemporaryDirectory(dir=state.ROOT) as home:
            result=subprocess.run(['/usr/bin/gpg','--homedir',home,'--batch','--no-options','--dearmor'],input=data,capture_output=True,check=True,timeout=30)
        record=dict(key=base64.b64encode(result.stdout).decode(),source=None,key_source_sha256=KEY_SHA256,key_sha256=hashlib.sha256(result.stdout).hexdigest())
    if record.get('key_source_sha256')!=KEY_SHA256:raise ValueError('Unsupported repository key record')
    owned_source(record.get('source'));owned_source(record.get('pending_source'))
    key=base64.b64decode(record['key'],validate=True)
    if not key or hashlib.sha256(key).hexdigest()!=record.get('key_sha256'):raise ValueError('Damaged repository key record')
    if KEY.exists() or KEY.is_symlink():
        state.trusted(KEY)
        if KEY.read_bytes()!=key:raise ValueError('The managed repository key was changed')
    allowed={value.encode() for value in (record.get('source'),record.get('pending_source')) if value is not None}
    if SOURCE.exists() or SOURCE.is_symlink():
        state.trusted(SOURCE)
        # A record with no owned source leaves independent files untouched.
        if allowed and SOURCE.read_bytes() not in allowed:raise ValueError('The managed repository source was changed')
    if PIN.exists() or PIN.is_symlink():
        state.trusted(PIN)
        if PIN.read_text()!=PIN_TEXT:raise ValueError('The managed repository preference was changed')
    verify_release(codename,arch,key)
    desired=None if existing_source(codename,arch) else source_text(codename,arch)
    if desired is not None and not allowed and (SOURCE.exists() or SOURCE.is_symlink()):
        raise ValueError('An unmanaged repository file uses the plugin path: '+str(SOURCE))
    # Write-ahead intent makes interruption during a suite change resumable.
    # There is no conversion of site settings or background OS-upgrade watcher.
    record['pending_source']=desired;state.save(RECORD,record)
    if not KEY.parent.exists():state.mkdir(KEY.parent,0o755)
    state.write(KEY,key);KEY.chmod(0o644)
    if desired is not None:
        state.write(SOURCE,desired.encode());SOURCE.chmod(0o644)
    elif allowed and SOURCE.exists():SOURCE.unlink()
    if PIN.exists():PIN.unlink()  # Retire only the exact branch pin we own.
    record['source']=desired;record.pop('pending_source',None);state.save(RECORD,record)
    return codename


def compatible():
    """Test the actual policy language/modules instead of imposing a version."""
    import policy
    with tempfile.TemporaryDirectory(dir=state.ROOT) as folder:
        candidate=Path(folder)/'probe.vcl'
        site=dict(id='a'*32,token='b'*64,domain='probe.invalid',owner='probe',names=['probe.invalid'],enabled=True,profile='basic',bypass=[])
        candidate.write_text(policy.render({site['id']:site},'a'*64,'b'*64),encoding='utf-8')
        try:native.run('/usr/sbin/varnishd','-C','-j','none','-f',candidate)
        except RuntimeError:return False
    return True


def reconcile_owned():
    """Refresh only addon-owned repository settings during an explicit refresh."""
    record=state.read(RECORD)
    if record is None:return
    owned_source(record.get('source'))
    # Independent sources are maintained by their administrator.
    if record.get('source') is None and 'pending_source' not in record and not PIN.exists():return
    if record.get('source')!=source_text(release(),architecture()) or 'pending_source' in record or PIN.exists():setup()


def candidate(codename,arch,package='varnish'):
    if package not in ('varnish','varnish-modules'):raise ValueError('Unknown Varnish package')
    policy=native.run('apt-cache','policy',package)
    found=re.search(r'^\s*Candidate:\s*(\S+)\s*$',policy,re.M)
    if not found or found[1]=='(none)':raise ValueError('APT has no '+package+' candidate for Ubuntu '+codename)
    version=found[1]
    for line in native.run('apt-cache','madison',package).splitlines():
        parts=[part.strip() for part in line.split('|')]
        if len(parts)==3 and parts[0]==package and parts[1]==version and parts[2].split()==[BASE,codename+'/main',arch,'Packages']:
            return version
    raise ValueError('The APT '+package+' candidate is not from the matching official repository; review the administrator package preferences')


def cookie_modules_compatible():
    """Compile the native APIs used to preserve repeated Set-Cookie fields."""
    with tempfile.TemporaryDirectory(dir=state.ROOT) as folder:
        candidate=Path(folder)/'cookie-modules.vcl'
        candidate.write_text('''vcl 4.1;
import header;
import cookie;
backend default { .host = "127.0.0.1"; .port = "9"; }
sub vcl_backend_response { header.remove(beresp.http.Set-Cookie, "^probe="); }
sub vcl_deliver { header.append(resp.http.Set-Cookie, "probe=1; Path=/"); }
''',encoding='utf-8')
        try:native.run('/usr/sbin/varnishd','-C','-j','none','-f',candidate)
        except RuntimeError:return False
    return True


def cookie_module_version(codename,arch,engine_version):
    """Select published dependencies for the installed engine, not a version cap."""
    provides=native.run('dpkg-query','-W','-f=${Provides}','varnish')
    abi_pattern=r'\b(?:varnishabi|varnishd-abi)-[A-Za-z0-9.+~-]+'
    engine_abis=set(re.findall(abi_pattern,provides))
    official=[]
    for line in native.run('apt-cache','madison','varnish-modules').splitlines():
        parts=[part.strip() for part in line.split('|')]
        if len(parts)==3 and parts[0]=='varnish-modules' and parts[2].split()==[BASE,codename+'/main',arch,'Packages']:
            if parts[1] not in official:official.append(parts[1])
    metadata=native.run('apt-cache','show','varnish-modules')
    for version in official:
        for paragraph in metadata.split('\n\n'):
            found=re.search(r'^Version:\s*(\S+)\s*$',paragraph,re.M)
            dependencies=re.search(r'^Depends:\s*(.*(?:\n[ \t]+.*)*)',paragraph,re.M)
            if not found or found[1]!=version or not dependencies:continue
            required_abis=set(re.findall(abi_pattern,dependencies[1]))
            exact_engine=re.search(r'(?<![A-Za-z0-9+-])varnish\s*\(\s*=\s*([^\s)]+)\s*\)',dependencies[1])
            if engine_abis and required_abis and not engine_abis.intersection(required_abis):continue
            if exact_engine and exact_engine[1]!=engine_version:continue
            return version
    raise ValueError('The official repository has no cookie module package matching the installed Varnish dependencies')


def ensure_cookie_modules():
    """Add the official VMOD package without replacing a running cache engine."""
    if cookie_modules_compatible():return
    codename=release();arch=architecture()
    # An adopted native engine may already use the official signed source with
    # an administrator's keyring. Do not add another Signed-By for that source.
    if RECORD.exists() or not existing_source(codename,arch):codename=setup()
    native.run('apt-get','update','-o','APT::Update::Error-Mode=any')
    engine_version=native.run('dpkg-query','-W','-f=${Version}','varnish').strip()
    if not engine_version or any(c.isspace() for c in engine_version):raise ValueError('Cannot determine the installed Varnish package version')
    version=cookie_module_version(codename,arch,engine_version)
    packages=('varnish='+engine_version,'varnish-modules='+version)
    simulation=native.run('apt-get','-s','--no-remove','install',*packages)
    # Pinning the installed engine version also makes the real APT transaction
    # refuse an engine upgrade if package metadata changes after the preview.
    if any(line.startswith('Remv ') or re.match(r'Inst varnish(?::[^ ]+)? ',line) for line in simulation.splitlines()):
        raise ValueError('The cookie module package would replace Varnish. Install modules matching the existing engine before retrying.')
    native.run('env','DEBIAN_FRONTEND=noninteractive','NEEDRESTART_MODE=l','apt-get','install','-y','--no-remove',*packages)
    if not cookie_modules_compatible():raise ValueError('The installed Varnish modules cannot compile the cookie delivery APIs')


def ensure_cookie_handoff(*,install_dependencies=True):
    """Build against the existing engine; dependency setup cannot replace it."""
    engine=native.run('dpkg-query','-W','-f=${Version} ${db:Status-Status}','varnish').strip().split()
    if len(engine)!=2 or engine[1]!='installed':raise ValueError('A configured native Varnish package is required')
    version=engine[0]
    development=subprocess.run(['dpkg-query','-W','-f=${Version} ${db:Status-Status}','varnish-dev'],capture_output=True,text=True,env=native.ENV)
    dependencies=[]
    if development.stdout.strip()!=version+' installed':dependencies.append('varnish-dev='+version)
    for package in ('zlib1g-dev','zlib1g'):
        installed=subprocess.run(['dpkg-query','-W','-f=${db:Status-Status}',package],capture_output=True,text=True,env=native.ENV)
        if installed.returncode or installed.stdout.strip()!='installed':dependencies.append(package)
    if not shutil.which('cc'):dependencies.append('build-essential')
    if not shutil.which('pkg-config'):dependencies.append('pkg-config')
    if dependencies:
        if not install_dependencies:
            raise ValueError('Install matching Varnish build dependencies through the addon setup before starting the service')
        codename=release();arch=architecture()
        if RECORD.exists() or not existing_source(codename,arch):setup()
        native.run('apt-get','update','-o','APT::Update::Error-Mode=any')
        packages=('varnish='+version,*dependencies)
        preview=native.run('apt-get','-s','--no-remove','install',*packages)
        if any(line.startswith('Remv ') or re.match(r'Inst varnish(?::[^ ]+)? ',line) for line in preview.splitlines()):
            raise ValueError('Install build dependencies matching the existing Varnish engine; the addon will not replace it')
        native.run('env','DEBIAN_FRONTEND=noninteractive','NEEDRESTART_MODE=l','apt-get','install','-y','--no-remove',*packages)
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'shared'))
    from native_build import build
    return build()


def ensure_package():
    installed=Path('/usr/sbin/varnishd').is_file()
    if installed:
        ensure_cookie_modules()
        ensure_cookie_handoff()
    if installed and compatible():
        # Do not replace a compatible existing binary or add a repository to an
        # independent install. Reconcile only sources already owned by the addon.
        if RECORD.exists():setup()
        return
    # Upgrading a binary used by another instance must be an administrator's choice.
    if subprocess.run(['/usr/bin/pgrep','-x','varnishd'],capture_output=True).returncode==0:
        raise ValueError('Another Varnish instance is running. Stop it before upgrading the shared Varnish package.')
    before={key:native.run('systemctl','show','varnish','--property='+key,'--value').strip() for key in ('LoadState','UnitFileState')}
    if not installed and before['LoadState']!='not-found':raise ValueError('An independent Varnish unit exists without the distribution binary')
    codename=setup();arch=architecture()
    native.run('apt-get','update','-o','APT::Update::Error-Mode=any')
    version=candidate(codename,arch)
    modules=candidate(codename,arch,'varnish-modules')
    packages=('varnish='+version,'varnish-modules='+modules)
    simulation=native.run('apt-get','-s','install',*packages)
    removals=[line.split()[1] for line in simulation.splitlines() if line.startswith('Remv ')]
    if set(removals)-{'libvarnishapi1','libvarnishapi2','libvarnishapi3'}:raise ValueError('Varnish installation would remove another service')
    native.run('env','DEBIAN_FRONTEND=noninteractive','apt-get','install','-y',*packages)
    native.run('systemctl','stop','varnish')
    if before['UnitFileState']!='enabled':native.run('systemctl','disable','varnish')
    ensure_cookie_handoff()
    if not cookie_modules_compatible() or not compatible():raise ValueError('The installed Varnish packages cannot compile the addon policy and cookie delivery APIs')
