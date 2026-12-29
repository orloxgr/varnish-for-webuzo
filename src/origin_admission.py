"""Explicit per-site origin concurrency; cache hits and static files bypass it."""
import re
import json


def limit(value):
    if value is not None and (type(value) is not int or value<1):
        raise ValueError('Origin concurrency must be a positive integer or null')
    return value


def scopes(config):
    result={}
    for sid,site in config.get('sites',{}).items():
        count=limit(site.get('origin_concurrency'))
        cart=limit(site.get('origin_cart_concurrency'))
        if cart is not None and (count is None or cart>count):
            raise ValueError('Cart concurrency requires an aggregate origin budget at least as large')
        if count is None or not site.get('enabled') or site.get('error'):continue
        if not re.fullmatch('[0-9a-f]{32}',sid):raise ValueError('Invalid origin admission scope')
        names=sorted(set(site['names']))
        for name in names:
            if not isinstance(name,str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?',name):
                raise ValueError('Invalid origin admission hostname')
        result[sid]=dict(limit=count,names=names,cart_limit=cart)
    return result


def maps(config):
    lines=[]
    for sid,scope in sorted(scopes(config).items()):
        variable='$wvo_'+sid;zone='wv_origin_'+sid
        lines += ['map $host '+variable+' {',' default "";']
        lines += [' '+name+' '+sid+';' for name in scope['names']]
        lines += ['}','limit_conn_zone '+variable+' zone='+zone+':32k;']
        if scope['cart_limit'] is not None:
            cart_variable='$wvc_'+sid;cart_zone='wv_origin_cart_'+sid
            expression='^GET:'+sid+':(?:[^&]*&)*(?:add-to-cart|remove_item)(?:=|&|$)'
            lines += ['map "$request_method:'+variable+':$args" '+cart_variable+' {',' default "";',
                      ' '+json.dumps('~'+expression)+' '+sid+';','}',
                      'limit_conn_zone '+cart_variable+' zone='+cart_zone+':32k;']
    return '\n'.join(lines)+'\n' if lines else ''


def directives(config):
    selected=scopes(config)
    if not selected:return ''
    return ('limit_conn_status 503;\nlimit_conn_log_level warn;\n'+
            ''.join('limit_conn wv_origin_'+sid+' '+str(scope['limit'])+';\n'+
                    ('limit_conn wv_origin_cart_'+sid+' '+str(scope['cart_limit'])+';\n' if scope['cart_limit'] is not None else '')
                    for sid,scope in sorted(selected.items())))


def overlap(previous,config):
    """Keep old-port references valid during a journaled origin transition."""
    sites={}
    for source in (previous,config):
        for sid,scope in scopes(source).items():
            old=sites.setdefault(sid,dict(enabled=True,names=[],origin_concurrency=scope['limit']))
            old['names']=sorted(set(old['names'])|set(scope['names']))
            if scope['cart_limit'] is not None:old['origin_cart_concurrency']=scope['cart_limit']
            old['origin_concurrency']=max(old['origin_concurrency'],scope['limit'])
    return maps(dict(sites=sites))
