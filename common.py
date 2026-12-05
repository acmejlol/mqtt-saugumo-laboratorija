import os, json, random
import mqttlab as m
random.seed(42)                      # NFR4: fiksuotas seed
BASE = os.path.dirname(os.path.abspath(__file__)); CERTS = os.path.join(BASE, 'certs'); RES = os.path.join(BASE, 'results')
USERS_PW = {'sensor1': 'S1-lab-pass', 'sensor2': 'S2-lab-pass', 'sensor3': 'S3-lab-pass', 'monitor': 'Mon-lab-pass', 'attacker': 'At-lab-pass'}
ACL = {f'sensor{i}': {'pub': ['sensors/%u/data'], 'sub': []} for i in (1, 2, 3)}
ACL['monitor'] = {'pub': [], 'sub': ['sensors/#']}
ACL['attacker'] = {'pub': ['sensors/%u/data'], 'sub': []}   # galiojantis, bet žemų teisių vartotojas

def pki():
    if not os.path.exists(os.path.join(CERTS, 'good_ca.pem')):
        m.make_pki(CERTS, 'good'); m.make_pki(CERTS, 'rogue')
    return {k: os.path.join(CERTS, f'good_{k}.pem') for k in ('ca', 'cert', 'key')}, {k: os.path.join(CERTS, f'rogue_{k}.pem') for k in ('ca', 'cert', 'key')}

def users_hashed():
    f = os.path.join(CERTS, 'users.json')
    if not os.path.exists(f): json.dump({u: m.hash_pw(p) for u, p in USERS_PW.items()}, open(f, 'w'))
    return json.load(open(f))

# C0 bazinė, C1 +autentifikacija, C2 +TLS, C3 +TLS+autentifikacija+ACL
CONFIGS = {
    'C0': dict(tls=False, auth=False, acl=False, label='C0 bazinė (be apsaugos)'),
    'C1': dict(tls=False, auth=True, acl=False, label='C1 tik autentifikacija'),
    'C2': dict(tls=True, auth=False, acl=False, label='C2 tik TLS'),
    'C3': dict(tls=True, auth=True, acl=True, label='C3 TLS + autentifikacija + ACL'),
}
PORT0 = {'C0': 18830, 'C1': 18831, 'C2': 18832, 'C3': 18833}

def broker_cfg(name, port=None, tlsfiles=None, logp=None):
    c = CONFIGS[name]; good, _ = pki()
    cfg = {'port': port or PORT0[name], 'tls': None, 'users': None, 'acl': None, 'log_path': logp}
    if c['tls']: cfg['tls'] = {'cert': (tlsfiles or good)['cert'], 'key': (tlsfiles or good)['key'], 'min_version': '1.2'}
    if c['auth']: cfg['users'] = users_hashed()
    if c['acl']: cfg['acl'] = ACL
    return cfg

def mk_client(name, port, user, cid=None, ctx=None, force_creds=None):
    c = CONFIGS[name]; good, _ = pki()
    use_creds = c['auth'] if force_creds is None else force_creds
    cx = ctx if ctx is not None else (m.client_ctx(good['ca']) if c['tls'] else None)
    return m.Client(port, cid or f'{user}-{os.urandom(2).hex()}', user if use_creds else None, USERS_PW[user] if use_creds else None, cx)
