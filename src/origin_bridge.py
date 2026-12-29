"""Journaled overlap of old and new origin transports; no vendor file edits."""
import connections
import native
import routing
import socket
import re
import origin_admission


def control_span(text,config):
    """Locate the prior owned listener structurally, without version templates."""
    spans=[];depth=0;start=None
    for token in native.TOKEN.finditer(text):
        value=token.group()
        if value.startswith('#'):continue
        if depth==0 and value=='server':start=token.start()
        if value=='{':depth+=1
        elif value=='}':
            depth-=1
            if depth==0 and start is not None:
                end=token.end();node=native.directives(text[start:end])[0]
                body=node[2];address='127.0.0.1:'+str(config['control_port'])
                if any(k=='listen' and a and a[0]==address for k,a,c in body):
                    ready=next((c for k,a,c in body if k=='location' and a==['=',connections.READY_PATH]),[])
                    if not any(k=='add_header' and a[:2]==['X-Webuzo-Varnish-Connection',config['control_marker']] for k,a,c in ready):
                        raise ValueError('The current origin listener identity was changed')
                    spans.append((start,end))
                start=None
    if len(spans)!=1:raise ValueError('The current origin listener could not be identified')
    return spans[0]


def endpoints(text):
    result=[]
    for key,args,body in native.directives(text):
        if key!='server' or body is None:continue
        for name,values,children in body:
            if name!='listen' or not values:continue
            address=values[0]
            if address.startswith('unix:'):result.append(['unix',address[5:]])
            elif address.startswith('127.0.0.1:'):result.append(['tcp',int(address.split(':')[1])])
            else:raise ValueError('Unexpected origin listener in the current configuration')
    return result


def reachable(listeners):
    for kind,value in listeners:
        with socket.socket(socket.AF_UNIX if kind=='unix' else socket.AF_INET) as client:
            client.settimeout(1)
            try:client.connect(value if kind=='unix' else ('127.0.0.1',value))
            except OSError:return False
    return True


def plan(changes,previous,config):
    if not previous.get('installed') or not config.get('installed'):return None
    change=next((c for c in changes if c['path']==str(routing.CONFIG/'origins.conf')),None)
    if not change or not change['before']:return None
    desired=connections.render(config)
    if desired in change['before']:return None
    before=change['before']
    old_maps=origin_admission.maps(previous)
    if old_maps:
        if before.count(old_maps)==1:before=before.replace(old_maps,'',1)
        elif any(re.search(r'\blimit_conn\s+wv_origin_(?:cart_)?'+re.escape(sid)+r'\s',before)
                 for sid in origin_admission.scopes(previous)):
            raise ValueError('The current owned origin admission maps were changed')
    desired=desired.removeprefix(origin_admission.maps(config))
    overlap_maps=origin_admission.overlap(previous,config)
    same_port=previous.get('control_port')==config.get('control_port')
    if previous.get('control_port'):
        start,end=control_span(before,previous)
        staged=(before[:start]+before[end:]+desired if same_port else before+desired)
    else:staged=before+desired
    staged=overlap_maps+staged
    change['staged']=staged
    return dict(change=change,ready={key:config[key] for key in ('origin','control_port','control_marker','sites') if key in config},
                proxy_timeouts=config['proxy_timeouts'],previous_endpoints=endpoints(change['before']))


def stage(transition):
    change=transition['change'];path=change['path']
    raw=native.read(path).decode()
    if raw not in (change['before'],change['staged'],change['after']):
        raise ValueError('Origin connection configuration changed during apply')
    routing.replace(dict(change,before=raw,after=change['staged']))


def wait(transition,previous=False):
    check=(lambda:reachable(transition['previous_endpoints'])) if previous else None
    connections.wait(dict(transition['ready'],proxy_timeouts=transition['proxy_timeouts']),check=check)
