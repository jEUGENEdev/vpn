"""Privileged native acceptance client. No user prompts on disposable CI hosts.

The calling native suite already has administrative privileges to install/remove
services. It must still prove the public status credential cannot mutate policy.
"""
import base64, json, os, pathlib, platform, ssl, subprocess, urllib.request


def public_certificate(data_dir):
    return json.loads((pathlib.Path(data_dir) / 'ui-session.json').read_bytes())['certificate']


def pinned_call(certificate, url, token, payload=None, expected=200):
    # Use the shipped Electron transport, including for rejected mutations.
    # Credentials reach the helper only through its standard input.
    command = pathlib.Path(__file__).with_name('desktop_control_client.cjs')
    output = subprocess.check_output(['node', str(command)], input=json.dumps({
        'certificate': certificate, 'url': url, 'token': token, 'body': payload,
    }).encode())
    response = json.loads(output)
    assert response['status'] == expected, f"Expected HTTP {expected}, got {response['status']}"
    return response['body']


def request(data_dir, status_token, action, body):
    assert os.environ.get('GITHUB_ACTIONS') == 'true', 'Disposable native CI hosts only'
    base='https://127.0.0.1:17891/local/'
    certificate=public_certificate(data_dir)
    # Verify an actual mutation with the public credential is rejected.
    pinned_call(certificate,base+action,status_token,body,expected=403)
    ticket=pinned_call(certificate,base+'control/request',status_token,{'action':action,'data':body},expected=201)
    private=pathlib.Path(data_dir)/'control/session.json'
    try:raw=private.read_bytes()
    except PermissionError:
        assert platform.system()=='Darwin'
        raw=subprocess.check_output(['sudo','-n','/bin/cat',str(private)])
    session=json.loads(raw)
    assert session['address'].startswith('https://127.0.0.1:')
    review=pinned_call(session['certificate'],session['address']+'/review?id='+ticket['id'],session['token'])
    pinned_call(session['certificate'],session['address']+'/commit?id='+ticket['id'],session['token'],{'digest':review['digest']})
    # Power commits intentionally restart the service. Native suites wait for
    # persisted state and check network behavior instead of retrying mutations.
    if action=='vpn':return None
    result=pinned_call(certificate,base+'control/result/'+ticket['id'],ticket['receipt'])
    assert result['status']==200, result['status']
    return result['body']


def public_opener(data_dir):
    ctx=ssl.create_default_context(cadata=ssl.DER_cert_to_PEM_cert(base64.b64decode(public_certificate(data_dir))))
    return urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))

def _read_state(data_dir,token):
    req=urllib.request.Request('https://127.0.0.1:17891/local/state',headers={'Authorization':'Bearer '+token})
    with public_opener(data_dir).open(req,timeout=3) as response:return json.load(response)


def state(data_dir, token):
    health = _read_state(data_dir, token)
    flags = {'vpn_enabled', 'tunnel', 'guard', 'power_transition'}
    assert set(health) == flags | {'power_error'}, 'Unexpected public status fields'
    assert all(isinstance(health[key], bool) for key in flags)
    assert health['power_error'] in ('', 'network_error')
    return health


def operator_session(data_dir):
    directory = pathlib.Path('/Library/Application Support/LineVPN') if platform.system() == 'Darwin' else data_dir
    try:
        return json.loads((directory / 'desktop-operator.json').read_bytes())
    except (OSError, ValueError):
        raise RuntimeError('Operator session is unavailable') from None


def owner_state(data_dir):
    details = _read_state(data_dir, operator_session(data_dir)['status_token'])
    assert {'account_id', 'server', 'applications', 'events', 'pending_protection'} <= details.keys()
    return details


if __name__=='__main__':
    import sys
    assert os.environ.get('GITHUB_ACTIONS')=='true', 'Disposable native CI hosts only'
    data=pathlib.Path('/var/lib/linevpn') if platform.system()=='Darwin' else pathlib.Path(os.environ['PROGRAMDATA'])/'LineVPN'
    token=(data/'ui-token').read_text().strip()
    action=sys.argv[1]
    if action == 'state':
        # Return only the fixture observations used by the native scripts.
        health = state(data, token)
        details = owner_state(data)
        health.update({key: details[key] for key in ('attribution_available', 'dns_available')})
        target = '1.1.1.1'
        health['requests'] = [{'target': target} for row in details['requests'] or [] if row['target'] == target]
        health['applications'] = [{'name': app['name'], 'id': app['id']} for app in details['applications'] or []
                                  if app['name'] in ('curl', 'curl.exe')]
        health['pending_protection'] = [target] if target in (details['pending_protection'] or []) else []
        print(json.dumps(health))
    else:
        request(data,token,action,json.loads(sys.argv[2] if len(sys.argv)>2 else sys.stdin.read()))
