import json, os, matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from common import RES
sec = json.load(open(f'{RES}/security.json')); perf = json.load(open(f'{RES}/perf.json'))
names = ['C0', 'C1', 'C2', 'C3']; lab = ['C0\nbazinė', 'C1\ntik auth.', 'C2\ntik TLS', 'C3\nTLS+auth+ACL']
cols = ['#b5483a', '#d9a441', '#d9a441', '#3a7d5c']
fig, ax = plt.subplots(figsize=(6.2, 3.3))
v = [sec[n]['vulns'] for n in names]; a = [sec[n]['applicable'] for n in names]
bars = ax.bar(lab, v, color=cols)
for b, x, y in zip(bars, v, a): ax.text(b.get_x() + b.get_width() / 2, x + .1, f'{x} iš {y}', ha='center', fontsize=9)
ax.set_ylabel('Rastų pažeidžiamumų sk.'); ax.set_ylim(0, 8); ax.spines[['top', 'right']].set_visible(False)
plt.tight_layout(); plt.savefig('results/fig_vulns.png', dpi=160); plt.close()
fig, (a1, a2) = plt.subplots(1, 2, figsize=(7.2, 3.2))
a1.bar(lab, [perf[n]['conn_mean'] for n in names], yerr=[perf[n]['conn_sd'] for n in names], color=cols, capsize=3)
a1.set_ylabel('Prisijungimo trukmė, ms'); a1.set_title('Prisijungimas (vid. ± SD, 5 bandymai)', fontsize=9)
w = .38; x = range(4)
a2.bar([i - w / 2 for i in x], [perf[n]['lat_median'] for n in names], w, label='mediana', color='#4a6fa5')
a2.bar([i + w / 2 for i in x], [perf[n]['lat_p95'] for n in names], w, label='95-oji proc.', color='#9db4d6')
a2.set_xticks(list(x)); a2.set_xticklabels(['C0', 'C1', 'C2', 'C3']); a2.set_ylabel('Pristatymo trukmė, ms'); a2.set_title('Žinutės pristatymas', fontsize=9); a2.legend(fontsize=8)
for ax in (a1, a2): ax.spines[['top', 'right']].set_visible(False); ax.tick_params(labelsize=7.5)
plt.tight_layout(); plt.savefig('results/fig_perf.png', dpi=160); plt.close()
