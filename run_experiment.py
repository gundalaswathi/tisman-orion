import argparse, json, time, os, collections
import numpy as np, pandas as pd
import config as C, data_unsw, tisman, evaluate as E, baselines
ap = argparse.ArgumentParser()
ap.add_argument('--data', nargs='+', required=True, help='UNSW-NB15 csv file(s)')
ap.add_argument('--out', default='results'); ap.add_argument('--max-flows', type=int, default=None)
ap.add_argument('--skip-baselines', action='store_true')
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
df = data_unsw.load(a.data, a.max_flows); print('flows', len(df), 'attacks', int(df.Label.sum()))
tx, vocab, inv = data_unsw.build_transactions(df)
cut = int(len(df) * C.CALIB_FRAC); t0 = float(df.Stime.iloc[cut])
cal_tx, te_tx = tx[:cut], tx[cut:]; cal_cat = df.attack_cat.iloc[:cut].tolist(); te = df.iloc[cut:].reset_index(drop=True)
blocks = ((te.Stime.values - t0) // C.P_SECONDS).astype(int)
_d = np.diff(np.sort(te.Stime.values)); duration = float(_d[_d <= C.CAPTURE_BREAK_SECONDS].sum()) + C.P_SECONDS
instances = E.make_instances(te, t0); attack_blocks = set(blocks[te.Label.values == 1].tolist())
attack_blocks |= {b + g for b in list(attack_blocks) for g in range(1, C.FP_GRACE_BLOCKS + 1)}
lag_blocks = {b + g for b in attack_blocks for g in range(1, C.W_BLOCKS + 1)} - attack_blocks
print('test flows', len(te), 'attack instances', len(instances), 'duration s', round(duration))
# --- TISMAN
pdb = tisman.build_pattern_db(cal_tx, cal_cat, inv); print('pattern DB signatures', len(pdb))
det = tisman.TISMAN(); alerts = {}; blk_tx = collections.defaultdict(list)
for b, t in zip(blocks, te_tx): blk_tx[int(b)].append(t)
c0 = time.process_time(); ids = sorted(blk_tx); prev = None; n_it = 0
def step(bid, txs):
    global n_it
    n_it += 1
    if n_it % 20000 == 0: print('processed blocks', n_it, 'of ~', len(ids), 'SDT', len(det.sdt), flush=True)
    F = det.process_block(txs)
    r = tisman.alerts_for_block(F, det.N, pdb, inv) if F else None
    if r and r[0] >= C.TAU_ALERT: alerts[bid] = r
for b in ids:
    if prev is not None:
        for e in range(min(b - prev - 1, C.W_BLOCKS)): step(prev + 1 + e, [])   # empty blocks advance the window; long gaps flush it
    step(b, blk_tx[b]); prev = b
for e in range(C.W_BLOCKS): step(prev + 1 + e, [])
cpu = time.process_time() - c0
res = {}; outcomes = {}
s = E.score(set(alerts), instances, attack_blocks, lag_blocks); s['CPU_pct'] = 100 * cpu / duration; s['peak_SDT'] = det.peak
s['blocked'] = sum(1 for r in alerts.values() if r[0] >= C.TAU_BLOCK)
res['TISMAN'] = s
sens = {}
for thr in (C.TAU_ALERT, C.TAU_BLOCK):
    q = E.score({b for b, v in alerts.items() if v[0] >= thr}, instances, attack_blocks, lag_blocks)
    sens[f'tau>={thr}'] = {k: q[k] for k in ('TP', 'FP', 'FN', 'recall', 'precision', 'F1')}
res['TISMAN']['sensitivity'] = sens
# --- baselines (prequential after calibration training)
if not a.skip_baselines:
    cal_y = (df.Label.iloc[:cut].values == 1)
    for name in ['OzaBag', 'OzaBagAdwin']:
        m = baselines.make(name)
        for t, y in zip(cal_tx, cal_y): m.learn_one(baselines.feats(t, inv), bool(y))
        pos = collections.Counter(); c0 = time.process_time()
        for t, b, y in zip(te_tx, blocks, te.Label.values == 1):
            x = baselines.feats(t, inv); p = m.predict_one(x)
            if p: pos[int(b)] += 1
            m.learn_one(x, bool(y))
        cpu_b = time.process_time() - c0
        s = E.score({b for b, k in pos.items() if k >= C.K_POS}, instances, attack_blocks, lag_blocks); s['CPU_pct'] = 100 * cpu_b / duration
        s['sensitivity'] = {}
        for K in (1, 3, 5):
            q = E.score({b for b, k in pos.items() if k >= K}, instances, attack_blocks, lag_blocks)
            s['sensitivity'][f'K_POS>={K}'] = {k2: q[k2] for k2 in ('TP', 'FP', 'FN', 'recall', 'precision', 'F1')}
        res[name] = s
for k, v in res.items(): outcomes[k] = v.pop('outcome')
n = len(instances); rows = []
for k, v in res.items():
    lo, hi = E.wilson(v['TP'], n); v.update(recall_CI_lo=lo, recall_CI_hi=hi)
    pc = E.per_category(instances, outcomes[k]); v['per_category'] = pc
    if k != 'TISMAN':
        b, c, p = E.mcnemar_exact(outcomes['TISMAN'], outcomes[k]); lo2, hi2 = E.bootstrap_recall_diff(outcomes['TISMAN'], outcomes[k])
        v.update(mcnemar_TISMAN_only=b, mcnemar_other_only=c, mcnemar_p=p, recall_diff_CI95=[lo2, hi2])
meta = dict(n_instances=n, test_flows=len(te), duration_s=duration, signatures=len(pdb), config={k: getattr(C, k) for k in dir(C) if k.isupper()})
json.dump(dict(meta=meta, results=res), open(f'{a.out}/results.json', 'w'), indent=1, default=str)
cols = ['TP', 'FP', 'FP_in_window_lag', 'FN', 'recall', 'FNR', 'precision', 'FDR', 'F1', 'CPU_pct']
pd.DataFrame({k: {c: v[c] for c in cols} for k, v in res.items()}).round(2).to_csv(f'{a.out}/table2.csv')
srows = [dict(method=k, setting=st, **m) for k, v in res.items() for st, m in v.get('sensitivity', {}).items()]
pd.DataFrame(srows).round(2).to_csv(f'{a.out}/sensitivity.csv', index=False)
cats = sorted({c for v in res.values() for c in v['per_category']})
pd.DataFrame({k: {c: f"{v['per_category'].get(c, [0, 0])[0]}/{v['per_category'].get(c, [0, 0])[1]}" for c in cats} for k, v in res.items()}).to_csv(f'{a.out}/per_category.csv')
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
fig, ax = plt.subplots(figsize=(7, 3.5)); ks = list(res)
for i, k in enumerate(ks):
    v = res[k]; ax.errorbar(v['recall'], i, xerr=[[max(0,v['recall']-v['recall_CI_lo'])],[max(0,v['recall_CI_hi']-v['recall'])]], fmt='o', capsize=4)
ax.set_yticks(range(len(ks))); ax.set_yticklabels(ks); ax.set_xlabel('Instance recall (%) with 95% Wilson CI'); fig.tight_layout(); fig.savefig(f'{a.out}/fig_recall_ci.png', dpi=200)
print(pd.read_csv(f'{a.out}/table2.csv', index_col=0).to_string())
# Figure 3: recall vs CPU; Figure 4: per-category matrix
fig, ax = plt.subplots(figsize=(6, 4))
for k, v in res.items(): ax.scatter(v['CPU_pct'], v['recall'], s=60); ax.annotate(k, (v['CPU_pct'], v['recall']), textcoords='offset points', xytext=(5, 5), fontsize=8)
ax.set_xlabel('CPU utilization (%) of one core'); ax.set_ylabel('Instance recall (%)'); ax.grid(alpha=.3); fig.tight_layout(); fig.savefig(f'{a.out}/fig_recall_vs_cpu.png', dpi=200)
M = np.array([[100 * res[k]['per_category'].get(c, [0, 0])[0] / max(res[k]['per_category'].get(c, [0, 1])[1], 1) for k in res] for c in cats])
fig, ax = plt.subplots(figsize=(7.5, 0.6 * len(cats) + 1.5)); im = ax.imshow(M, cmap='YlGnBu', vmin=0, vmax=100, aspect='auto')
for i, c in enumerate(cats):
    for j, k in enumerate(res):
        d, t = res[k]['per_category'].get(c, [0, 0]); ax.text(j, i, f'{d}/{t}', ha='center', va='center', fontsize=8, color='white' if M[i, j] > 60 else 'black')
ax.set_yticks(range(len(cats))); ax.set_yticklabels(cats); ax.set_xticks(range(len(res))); ax.set_xticklabels(list(res), rotation=20, fontsize=8)
fig.colorbar(im, label='Detection rate (%)'); fig.tight_layout(); fig.savefig(f'{a.out}/fig_per_category.png', dpi=200)
