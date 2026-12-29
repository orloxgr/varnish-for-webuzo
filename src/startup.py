"""Startup readiness only; no worker or application request."""
import http.client
from pathlib import Path
import secrets
import socket
import sys
import time


def frontend_ready(path):
    """Exercise the compiled policy's existing unauthenticated control refusal.

    No credential is sent, so this PURGE cannot invalidate anything. The
    synthetic refusal never contacts an application, even with no enabled sites.
    """
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(1)
        client.connect(str(path))
        host='startup-'+secrets.token_hex(16)+'.invalid'
        client.sendall(('PURGE / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode())
        response=http.client.HTTPResponse(client)
        try:
            response.begin()
            return response.status==403 and response.getheader('Cache-Control')=='no-store'
        finally:
            response.close()


def wait(managed_state, process, admin, unavailable, frontend):
    """Wait for actual startup, stopping on observed failure rather than a timer."""
    identity=None
    while True:
        managed=managed_state()
        if (managed.get('LoadState')=='not-found' or
            managed.get('ActiveState') in ('failed','inactive','deactivating') or
            managed.get('SubState')=='auto-restart'):
            raise RuntimeError('The owned Varnish service stopped or failed before readiness')
        pid=managed.get('MainPID','')
        has_manager=pid.isdecimal() and int(pid)>0
        manager=process(int(pid)) if has_manager else None
        if ((managed.get('ActiveState')=='active' and (managed.get('SubState')=='exited' or not has_manager)) or
            (not has_manager and (identity is not None or managed.get('SubState')=='start-post')) or
            (has_manager and manager is None)):
            raise RuntimeError('The owned Varnish manager exited before readiness')
        if manager is not None:
            observed=(manager['pid'],manager['start'])
            if identity is not None and observed!=identity:
                raise RuntimeError('The owned Varnish manager changed during startup')
            identity=observed
        if not has_manager:
            time.sleep(.1);continue
        try:
            child=admin('status').strip()
        except unavailable:
            time.sleep(.1);continue
        if child=='Child in state running':
            try:ready=frontend_ready(frontend)
            except (OSError,http.client.HTTPException):ready=False
            if not ready:
                raise RuntimeError('The native Varnish child has no ready policy HTTP socket')
            after=process(int(pid))
            if after is None or (after['pid'],after['start'])!=identity:
                raise RuntimeError('The owned Varnish manager exited during the HTTP readiness check')
            return
        if child!='Child in state starting':
            if child!='Child in state stopped' or managed.get('ActiveState')!='activating':
                raise RuntimeError('The native Varnish child failed before readiness')
        time.sleep(.1)


if __name__=='__main__':
    sys.path[:0]=[str(Path(__file__).resolve().parent),str(Path(__file__).resolve().parents[1]/'shared')]
    import service
    service.wait()
