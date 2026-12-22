#!/usr/bin/env python3
"""Validate Actions configuration and verify the deployed server without logging secrets."""
import argparse
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.request
import urllib.error


def settings(env):
    missing = [key for key in ('VPS_HOST', 'VPS_USERNAME', 'VPS_PASSWORD') if not env.get(key)]
    if missing:
        raise ValueError('Add repository Actions secrets: ' + ', '.join(missing))
    try:
        host = ipaddress.ip_address(env['VPS_HOST'])
    except ValueError:
        raise ValueError('VPS_HOST must contain only the public server IP, without ssh/user/port') from None
    if not host.is_global or host.is_multicast or host.is_reserved or getattr(host, 'scope_id', None):
        raise ValueError('VPS_HOST must be a public IP address')
    if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}\$?', env['VPS_USERNAME']):
        raise ValueError('VPS_USERNAME must contain only the Linux SSH username')
    port = env.get('VPS_PORT') or '22'
    if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError('VPS_PORT must be an integer between 1 and 65535')
    admin = env.get('VPN_ADMIN_PASSWORD', '')
    if admin and (not 16 <= len(admin.encode('utf-8')) <= 72 or admin != admin.strip() or '\n' in admin or '\r' in admin or '\0' in admin):
        raise ValueError('VPN_ADMIN_PASSWORD must contain 16-72 UTF-8 bytes without surrounding whitespace')
    if env.get('VPN_PUBLIC_ADMIN', '') not in ('', 'true', 'false'):
        raise ValueError('VPN_PUBLIC_ADMIN must be true, false or empty')
    return str(host), int(port)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError('Deployment endpoint redirected')


def wait_ready(opener, url):
    # A committed change can briefly leave the transport unavailable.
    # Retry only an explicit 503. A missing endpoint cannot confirm an update.
    for attempt in range(16):
        if attempt:
            time.sleep(2)
        try:
            with opener.open(urllib.request.Request(url), timeout=5) as response:
                body = json.loads(response.read(4096))
                if (response.status == 200 and isinstance(body, dict)
                        and len(body) == 1 and body.get('ok') is True):
                    return
        except urllib.error.HTTPError as error:
            error.close()
            if error.code == 503:
                continue
        except ValueError:
            pass
        break
    raise RuntimeError('VPN readiness check failed')


def verify(host, certificate, reality_sni='www.microsoft.com', *, public_admin):
    if not isinstance(public_admin, bool):
        raise ValueError('Missing or invalid public_admin setting')
    address = '[' + host + ']' if ':' in host else host
    base = 'https://' + address + ':8443'
    context = ssl.create_default_context(cafile=certificate)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context), NoRedirect())

    def check(method, path, expected, content_type=None):
        request = urllib.request.Request(base + path, method=method,
            data=b'{}' if method == 'POST' else None, headers={'Content-Type': 'application/json'})
        try:
            response = opener.open(request, timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            if response.status != expected:
                raise RuntimeError('Unexpected HTTP status for ' + path)
            if content_type:
                if response.headers.get('Content-Type', '').split(';')[0] != content_type:
                    raise RuntimeError('Unexpected content type for ' + path)
                return response.read(65536)

    if json.loads(check('GET', '/healthz', 200, 'application/json')).get('status') != 'ok':
        raise RuntimeError('API health check failed')
    wait_ready(opener, base + '/readyz')
    check('GET', '/api/sync', 401)
    for path, mime in [('/', 'text/html'), ('/app.js', 'text/javascript'),
                       ('/style.css', 'text/css'), ('/icon.png', 'image/png')]:
        if public_admin:
            content = check('GET', path, 200, mime)
            if not content or (path == '/' and (b'id="login-form"' not in content or
                                                b'id="accounts"' in content or b'id="server-profile"' in content)):
                raise RuntimeError('Unexpected admin login page or asset')
        else:
            check('GET', path, 404)
    # A probe must not consume a login attempt when administration is enabled.
    if not public_admin:
        check('POST', '/api/admin/login', 404)
    protected = [('GET', '/panel.html'), ('GET', '/api/admin/accounts'), ('GET', '/api/admin/bootstrap'),
                 ('POST', '/api/admin/bootstrap/rotate'), ('POST', '/api/admin/account'),
                 ('POST', '/api/admin/access-key'), ('POST', '/api/admin/revoke'),
                 ('POST', '/api/admin/logout')]
    for method, path in protected:
        check(method, path, 401 if public_admin else 404)
    # REALITY forwards an unauthenticated TLS handshake to its configured target.
    # This checks TLS/target identity, not an authenticated VLESS round trip.
    reality_context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=20) as connection:
        with reality_context.wrap_socket(connection, server_hostname=reality_sni):
            pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--certificate', help='Verify the API with the certificate fetched over SSH')
    parser.add_argument('--host', help='Verify a public IP without SSH credentials')
    parser.add_argument('--reality-sni', default='www.microsoft.com')
    parser.add_argument('--public-admin', choices=('true', 'false'), help='Expected mode from server configuration over SSH')
    args = parser.parse_args()
    if args.certificate and args.public_admin is None:
        parser.error('--certificate requires --public-admin')
    try:
        if args.host:
            ip = ipaddress.ip_address(args.host)
            if not ip.is_global or ip.is_multicast or ip.is_reserved:
                raise ValueError('Host must be a public IP')
            host = str(ip)
        else:
            host, _ = settings(os.environ)
    except ValueError as error:
        print('::error::' + str(error), file=sys.stderr)
        return 1
    if args.certificate:
        try:
            verify(host, args.certificate, args.reality_sni, public_admin=args.public_admin == 'true')
        except Exception as error:
            print('::error::External deployment check failed (' + type(error).__name__ +
                  '). Check TCP 443/8443, the service and its certificate.', file=sys.stderr)
            return 1
        print(f'Verified HTTPS API and VPN readiness with the SSH-fetched certificate, public_admin={args.public_admin} '
              'and REALITY TLS handshake on 443. '
              'Authenticated VPN traffic was not tested on this host.')
    else:
        print('Required deployment secrets are configured and valid.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
