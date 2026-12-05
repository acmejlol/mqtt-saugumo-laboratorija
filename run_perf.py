import json, time, threading, statistics as st, os, random
import mqttlab as m
from common import *
N_MSG, INTERVAL, N_CONN, RUNS = 300, 0.01, 30, 5

def one_run(name):
    cfg = broker_cfg(name); b = m.Broker(cfg).start(); time.sleep(0.15); port = cfg['port']
    lat = []; lock = threading.Lock()
    def on_msg(t, p):
        try: ts = int(p.split(b'"ts":')[1].split(b'}')[0])
        except Exception: return
        with lock: lat.append((time.perf_counter_ns() - ts) / 1e6)
    mon = mk_client(name, port, 'monitor', cid='mon'); mon.connect(); mon.subscribe('sensors/#'); mon.loop_start(on_msg)
    cpu0 = time.process_time(); wall0 = time.perf_counter()
    def sensor(i):
        c = mk_client(name, port, f'sensor{i}', cid=f's{i}'); c.connect()
        for k in range(N_MSG):
            c.publish(f'sensors/sensor{i}/data', b'{"node":"sensor%d","seq":%d,"temp":23.5,"ts":%d}' % (i, k, time.perf_counter_ns())); time.sleep(INTERVAL)
        c.close()
    th = [threading.Thread(target=sensor, args=(i,)) for i in (1, 2, 3)]
    [t.start() for t in th]; [t.join() for t in th]; time.sleep(0.5)
    wall = time.perf_counter() - wall0; cpu = time.process_time() - cpu0
    conn = []
    for k in range(N_CONN):
        c = mk_client(name, port, 'sensor1', cid=f'c{k}'); t0 = time.perf_counter(); rc = c.connect(); conn.append((time.perf_counter() - t0) * 1000); c.close()
    mon.close(); b.stop(); time.sleep(0.1)
    sent = 3 * N_MSG
    return dict(lat=lat, conn=conn, loss=sent - len(lat), sent=sent, cpu_ms_per_msg=cpu / sent * 1000, wall=wall)

if __name__ == '__main__':
    res = {}
    for name in CONFIGS:
        one_run(name)   # apšilimas
        runs = [one_run(name) for _ in range(RUNS)]
        pooled = sorted(x for r in runs for x in r['lat']); pc = sorted(x for r in runs for x in r['conn'])
        rm = [st.mean(r['lat']) for r in runs]; cm = [st.mean(r['conn']) for r in runs]
        res[name] = dict(
            lat_mean=st.mean(rm), lat_sd=st.stdev(rm), lat_median=st.median(pooled), lat_p95=pooled[int(.95 * len(pooled))],
            conn_mean=st.mean(cm), conn_sd=st.stdev(cm), conn_median=st.median(pc), conn_p95=pc[int(.95 * len(pc))],
            loss=sum(r['loss'] for r in runs), sent=sum(r['sent'] for r in runs),
            cpu_ms_per_msg=st.mean(r['cpu_ms_per_msg'] for r in runs), n_lat=len(pooled), n_conn=len(pc))
        print(name, {k: round(v, 3) if isinstance(v, float) else v for k, v in res[name].items()})
    json.dump(res, open(os.path.join(RES, 'perf.json'), 'w'), indent=1)
