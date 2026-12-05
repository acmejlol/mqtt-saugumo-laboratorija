import json, time, os, threading, sys
import mqttlab as m
from common import *
DUR = int(sys.argv[1]) if len(sys.argv) > 1 else 240
lp = os.path.join(RES, 'endurance_log.jsonl'); open(lp, 'w').close()
cfg = broker_cfg('C3', port=18960, logp=lp); b = m.Broker(cfg).start(); time.sleep(0.15); good, _ = pki()
got = {1: 0, 2: 0, 3: 0}; lock = threading.Lock(); errors = []; sent = {1: 0, 2: 0, 3: 0}
def on_msg(t, p):
    with lock: got[int(t.split('/')[1][-1])] += 1
mon = mk_client('C3', cfg['port'], 'monitor', cid='mon'); mon.connect(); mon.subscribe('sensors/#'); mon.loop_start(on_msg)
stop = time.time() + DUR
def sensor(i):
    try:
        c = mk_client('C3', cfg['port'], f'sensor{i}', cid=f's{i}'); c.connect()
        while time.time() < stop:
            c.publish(f'sensors/sensor{i}/data', b'{"node":"sensor%d","temp":23.5,"seq":%d}' % (i, sent[i])); sent[i] += 1; time.sleep(1.0)
        c.close()
    except Exception as e: errors.append(f'sensor{i}:{type(e).__name__}')
bad = [0]
def attacker():
    while time.time() < stop:
        c = m.Client(cfg['port'], 'att', 'sensor1', 'wrong', m.client_ctx(good['ca']))
        try: c.connect()
        except Exception: pass
        c.close(); bad[0] += 1; time.sleep(10)
th = [threading.Thread(target=sensor, args=(i,)) for i in (1, 2, 3)] + [threading.Thread(target=attacker)]
[t.start() for t in th]; [t.join() for t in th]; time.sleep(1); mon.close(); b.stop()
recs = [json.loads(l) for l in open(lp)]; rej = sum(1 for r in recs if r.get('event') == 'connect' and r['result'] != 'accepted')
res = dict(duration_s=DUR, sent=sum(sent.values()), received=sum(got.values()), errors=errors, unauth_attempts=bad[0], rejected_logged=rej)
print(res); json.dump(res, open(os.path.join(RES, 'endurance.json'), 'w'), indent=1)
