import json, time, ssl, os, random, threading
import mqttlab as m
from common import *

PAYLOAD = b'{"node":"sensor1","temp":23.5}'
def run_cfg(name):
    cfg = broker_cfg(name); port = cfg['port']; c = CONFIGS[name]; good, rogue = pki()
    b = m.Broker(cfg).start(); time.sleep(0.2); out = {}; ev = {}
    # T1 anoniminis prisijungimas
    cl = m.Client(port, 'anon', None, None, m.client_ctx(good['ca']) if c['tls'] else None)
    rc = cl.connect(); cl.close(); out['T1'] = (rc == 0); ev['T1'] = f'CONNACK rc={rc}'
    # T2 neteisingas slaptažodis
    cl = m.Client(port, 'badpw', 'sensor1', 'wrong-pass', m.client_ctx(good['ca']) if c['tls'] else None)
    rc = cl.connect(); cl.close(); out['T2'] = (rc == 0); ev['T2'] = f'CONNACK rc={rc}'
    # T3 brute force: 100 bandymų
    acc = 0; t0 = time.perf_counter()
    for k in range(100):
        cl = m.Client(port, f'bf{k}', 'sensor1', 'guess-%d' % random.randint(0, 10**6), m.client_ctx(good['ca']) if c['tls'] else None)
        try:
            if cl.connect() == 0: acc += 1
        except Exception: pass
        cl.close()
    out['T3'] = acc > 0; ev['T3'] = f'priimta {acc}/100, atmesta {100-acc}/100; {(time.perf_counter()-t0)/100*1000:.1f} ms/bandymas'
    # T4/T5 srauto perėmimas per tap
    tap = m.Tap(port + 100, port)
    cl = mk_client(name, port + 100, 'sensor1'); cl.connect(); cl.publish('sensors/sensor1/data', PAYLOAD); time.sleep(0.3); cl.close(); time.sleep(0.2)
    cap = bytes(tap.captured); tap.stop()
    out['T4'] = PAYLOAD in cap; ev['T4'] = f'užfiksuota {len(cap)} B, jutiklio duomenys aiškiu tekstu: {PAYLOAD in cap}'
    if c['auth']:
        leak = USERS_PW['sensor1'].encode() in cap
        out['T5'] = leak; ev['T5'] = f'slaptažodis aiškiu tekstu: {leak}'
    else: out['T5'] = None; ev['T5'] = 'netaikoma (nėra kredencialų)'
    # T6 wildcard prenumerata + T7 topic spoofing
    spy = mk_client(name, port, 'sensor1' if c['auth'] else 'sensor1', cid='spy'); spy.connect()
    sub_rc = spy.subscribe('#'); got6 = []; spy.loop_start(lambda t, p: got6.append((t, p)))
    mon = mk_client(name, port, 'monitor', cid='mon'); mon.connect(); mon_rc = mon.subscribe('sensors/#'); got7 = []; mon.loop_start(lambda t, p: got7.append((t, p)))
    s2 = mk_client(name, port, 'sensor2', cid='s2'); s2.connect(); s2.publish('sensors/sensor2/data', b'{"node":"sensor2","temp":19.0}')
    time.sleep(0.4)
    out['T6'] = (sub_rc != 0x80) and any(t == 'sensors/sensor2/data' for t, _ in got6); ev['T6'] = f'SUBACK={sub_rc:#x}, gauta {len(got6)} žin. kitų mazgų'
    att = mk_client(name, port, 'attacker', cid='att'); att.connect(); att.publish('sensors/sensor2/data', b'{"node":"sensor2","temp":99.9,"SPOOF":1}')
    time.sleep(0.4)
    out['T7'] = any(b'SPOOF' in p for _, p in got7); ev['T7'] = f'monitorius gavo suklastotą žinutę: {out["T7"]}'
    for x in (spy, mon, s2, att): x.close()
    # T8 senas TLS, T9 klastotas sertifikatas
    if c['tls']:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1; ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        try: ctx.set_ciphers('DEFAULT:@SECLEVEL=0')
        except ssl.SSLError: pass
        try:
            cl = m.Client(port, 'legacy', None, None, ctx); rc = cl.connect(); cl.close(); out['T8'] = (rc == 0); ev['T8'] = f'TLS1.0/1.1 ryšys užmegztas: {rc==0}'
        except Exception as e: out['T8'] = False; ev['T8'] = f'TLS1.0/1.1 atmestas ({type(e).__name__})'
        rcfg = broker_cfg(name, port=port + 200, tlsfiles=rogue); rb = m.Broker(rcfg).start(); time.sleep(0.2)
        try:
            cl = m.Client(port + 200, 'victim', None, None, m.client_ctx(good['ca'])); rc = cl.connect(); cl.close(); out['T9'] = True; ev['T9'] = 'klientas pasitikėjo klastotu serveriu'
        except ssl.SSLCertVerificationError as e: out['T9'] = False; ev['T9'] = 'klastotas sertifikatas atmestas (SSLCertVerificationError)'
        except Exception as e: out['T9'] = False; ev['T9'] = f'atmestas ({type(e).__name__})'
        rb.stop()
        # kontrolė: tas pats senas TLS probe prieš silpnai sukonfigūruotą serverį (metodo validacija)
        wcfg = broker_cfg(name, port=port + 300); wcfg['tls']['min_version'] = '1.0'; wb = m.Broker(wcfg).start(); time.sleep(0.2)
        try:
            cl = m.Client(port + 300, 'legacy-ctl', None, None, ctx); rc = cl.connect(); ver = cl.version(); cl.close(); ev['T8_control'] = f'kontrolė (serveris min TLS1.0): ryšys užmegztas, versija {ver}'
        except Exception as e: ev['T8_control'] = f'kontrolė (serveris min TLS1.0) taip pat nepavyko: {type(e).__name__} - metodas šioje aplinkoje neįrodo'
        wb.stop()
    else: out['T8'] = None; out['T9'] = None; ev['T8'] = ev['T9'] = 'netaikoma (nėra TLS)'
    b.stop()
    return out, ev

if __name__ == '__main__':
    res = {}
    for n in CONFIGS:
        o, e = run_cfg(n); res[n] = {'result': o, 'evidence': e, 'vulns': sum(1 for v in o.values() if v is True), 'applicable': sum(1 for v in o.values() if v is not None)}
        print(n, res[n]['vulns'], '/', res[n]['applicable'], o)
        for k, v in e.items(): print('   ', k, v)
    json.dump(res, open(os.path.join(RES, 'security.json'), 'w'), indent=1, ensure_ascii=False)
