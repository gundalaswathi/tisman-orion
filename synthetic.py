"""Makes a small UNSW-NB15-LIKE csv (49 cols, no header) for a smoke test ONLY. Not real data; results are meaningless."""
import numpy as np, pandas as pd, sys
from data_unsw import COLS
rng = np.random.default_rng(0); n = int(sys.argv[2]) if len(sys.argv) > 2 else 60000; rows = []
t = 1.4e9
for i in range(n):
    t += rng.exponential(0.01); atk = rng.random() < 0.35 and (int(t) % 60) < 8
    r = dict.fromkeys(COLS, 0)
    if atk:
        cat = rng.choice(['DoS', 'Exploits', 'Reconnaissance']); r.update(srcip='175.45.176.%d' % rng.integers(0, 4), dstip='149.171.126.%d' % rng.integers(0, 4),
            sport=int(rng.integers(1024, 65535)), dsport=80 if cat != 'Reconnaissance' else int(rng.choice([21, 22, 23])), proto='tcp', state='INT' if cat == 'DoS' else 'FIN',
            smeansz=int(rng.choice([40, 1400])), sttl=254, attack_cat=cat, Label=1)
    else:
        r.update(srcip='59.166.0.%d' % rng.integers(0, 10), dstip='149.171.126.%d' % rng.integers(0, 20), sport=int(rng.integers(1024, 65535)),
            dsport=int(rng.choice([80, 443, 53, 25, 22])), proto=rng.choice(['tcp', 'udp']), state=rng.choice(['FIN', 'CON', 'INT']),
            smeansz=int(rng.choice([40, 100, 300, 800, 1400])), sttl=int(rng.choice([31, 62, 254])), attack_cat='', Label=0)
    r['Stime'] = t; rows.append(r)
pd.DataFrame(rows)[COLS].to_csv(sys.argv[1], header=False, index=False)
