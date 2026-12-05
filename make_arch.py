import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
fig, ax = plt.subplots(figsize=(7.4, 3.3)); ax.set_xlim(0, 100); ax.set_ylim(0, 44); ax.axis('off')
def box(x, y, w, h, t, fc, fs=8):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0.4', fc=fc, ec='#444', lw=1)); ax.text(x + w / 2, y + h / 2, t, ha='center', va='center', fontsize=fs)
def arrow(x1, y1, x2, y2, t=None, dash=False):
    ax.annotate('', (x2, y2), (x1, y1), arrowprops=dict(arrowstyle='->', lw=1.2, ls='--' if dash else '-', color='#333'))
    if t: ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 1.6, t, ha='center', fontsize=7)
box(2, 28, 17, 9, 'Jutikliai 1–3\n(Client, publish)', '#dce9f7'); box(2, 14, 17, 9, 'Puolėjas\n(galiojantis vartotojas)', '#f6d6d1'); box(2, 1, 17, 9, 'Stebėjimo mazgas\n(subscribe sensors/#)', '#dce9f7')
box(30, 16, 14, 14, 'Tap\n(srauto\nfiksavimas)', '#eeeeee')
box(55, 8, 42, 30, '', '#e4f1e8'); ax.text(76, 35, 'Brokeris (mqttlab.Broker)', ha='center', fontsize=8.5, weight='bold')
box(58, 24, 16, 7, 'TLS ≥ 1.2\n(ECDSA P-256)', '#ffffff', 7.5); box(78, 24, 16, 7, 'Autentifikacija\n(PBKDF2-SHA256)', '#ffffff', 7.5)
box(58, 12, 16, 7, 'ACL pagal temas\n(%u šablonai)', '#ffffff', 7.5); box(78, 12, 16, 7, 'Žurnalas\n(JSON eilutės)', '#ffffff', 7.5)
arrow(19, 32, 30, 25); arrow(19, 18, 30, 21); arrow(44, 23, 55, 23, 'MQTT / TLS'); arrow(19, 5, 55, 11, 'MQTT / TLS', dash=True)
plt.tight_layout(); plt.savefig('results/fig_arch.png', dpi=160); plt.close()
