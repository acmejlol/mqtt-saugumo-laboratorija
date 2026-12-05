import json, time, os, hashlib, shutil, threading, ssl
import mqttlab as m
from common import *
out = {}
# --- FR3: prisijungimo bandymų žurnalas ---
lp = os.path.join(RES, 'broker_log_test.jsonl'); open(lp, 'w').close()
cfg = broker_cfg('C3', logp=lp); b = m.Broker(cfg).start(); time.sleep(0.15); good, _ = pki(); ctx = m.client_ctx(good['ca'])
att = 0
for k in range(20):
    kind = k % 3
    cl = m.Client(cfg['port'], f'x{k}', *( ('sensor1', 'bad') if kind == 0 else ('nouser', 'bad') if kind == 1 else (None, None)), ctx)
    try: cl.connect()
    except Exception: pass
    cl.close(); att += 1
ok = mk_client('C3', cfg['port'], 'sensor1', cid='good'); ok.connect(); ok.close(); time.sleep(0.3); b.stop()
recs = [json.loads(l) for l in open(lp)]; conn = [r for r in recs if r['event'] == 'connect']; rej = [r for r in conn if r['result'] != 'accepted']
out['FR3'] = dict(attempts=att, rejected_logged=len(rej), accepted_logged=len(conn) - len(rej),
                  fields_ok=all(all(k in r for k in ('ts', 'ip', 'client_id', 'result')) for r in conn), sample=conn[0])
print('FR3', out['FR3'])
# --- NFR3: konfigūracijos pakeitimas be kodo keitimo ---
h0 = hashlib.sha256(open('mqttlab.py', 'rb').read()).hexdigest()
new = m.make_pki(CERTS, 'rotated'); cfgfile = os.path.join(RES, 'broker_config.json')
cfg = broker_cfg('C3', port=18950); cfg['tls'].update(cert=new['cert'], key=new['key']); json.dump(cfg, open(cfgfile, 'w'))   # tik konfigūracijos failas pakeistas
b = m.Broker(json.load(open(cfgfile))).start(); time.sleep(0.15)
r_new = r_old = None
try: c = mk_client('C3', 18950, 'sensor1', ctx=m.client_ctx(new['ca'])); r_new = c.connect(); c.close()
except Exception as e: r_new = type(e).__name__
try: c = mk_client('C3', 18950, 'sensor1', ctx=m.client_ctx(good['ca'])); r_old = c.connect(); c.close()
except Exception as e: r_old = type(e).__name__
b.stop(); h1 = hashlib.sha256(open('mqttlab.py', 'rb').read()).hexdigest()
out['NFR3'] = dict(code_unchanged=h0 == h1, new_ca_result=r_new, old_ca_result=r_old)
print('NFR3', out['NFR3'])
json.dump(out, open(os.path.join(RES, 'misc.json'), 'w'), indent=1)
