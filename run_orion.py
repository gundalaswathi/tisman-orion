"""Orion 2026 experiment. Calibration day(s): Pattern DB (behaviour attributes only, NO IP items) + baseline training.
Test day(s): held out. Block-level (1 s) metrics, detection delay, false-alarm rate. Decisions are pre-declared in config.py."""
import argparse, json, time, os, collections
import numpy as np, pandas as pd
import config as C, data_orion, tisman, evaluate_block as EB, baselines
ap = argparse.ArgumentParser()
ap.add_argument('--dir', required=True, help='folder with dayN.csv'); ap.add_argument('--calib', nargs='+', type=int, default=[3])
ap.add_argument('--test', nargs='+', type=int, default=[4, 5]); ap.add_argument('--sample', type=int, default=C.ORION_SAMPLE_EVERY)
ap.add_argument('--out', default='results_orion'); ap.add_argument('--skip-baselines', action='store_true')
a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
cal = pd.concat([data_orion.load_day(f'{a.dir}/day{d}.csv', a.sample, seed=d) for d in a.calib], ignore_index=True).sort_values('t').reset_index(drop=True)
te = pd.concat([data_orion.load_day(f'{a.dir}/day{d}.csv', a.sample, seed=d) for d in a.test], ignore_index=True).sort_values('t').reset_index(drop=True)
print('calib flows', len(cal), 'attack', int(cal.bin_label.sum()), '| test flows', len(te), 'attack', int(te.bin_label.sum()), flush=True)
allf = pd.concat([cal, te], ignore_index=True); tx, vocab, inv = data_orion.build_transactions(allf)
cal_tx, te_tx = tx[:len(cal)], tx[len(cal):]
# Pattern DB from behaviour attributes only (IP items removed)
beh = lambda t: tuple(i for i in t if not inv[i].startswith(('src=', 'dst=')))
pdb = tisman.build_pattern_db([beh(t) for t in cal_tx], cal.atype.tolist(), inv, min_class_n=C.ORION_MIN_CLASS_N)
print('pattern DB signatures', len(pdb), 'classes', sorted({c for _, c in pdb}), flush=True)
victims = set(cal.loc[cal.bin_label == 1, 'dst_ip'].astype(str).unique())
C.W_ASSET = {v: C.ORION_W_ASSET_VICTIM for v in victims}; C.W_ASSET_DEFAULT = C.ORION_W_ASSET_DEFAULT
C.W_SEV = {}; C.W_SEV_DEFAULT = C.ORION_W_SEV
print('victim hosts (calibration)', sorted(victims), flush=True)
blocks = (te.t.values // C.P_SECONDS).astype(int)
_d = np.diff(np.sort(te.t.values)); duration = float(_d[_d <= C.CAPTURE_BREAK_SECONDS].sum()) + C.P_SECONDS
n_blocks = int(duration / C.P_SECONDS)
atk = te[te.bin_label == 1]; attack_blocks = set(blocks[te.bin_label.values == 1].tolist())
lag = {b + g for b in attack_blocks for g in range(1, C.W_BLOCKS + 1)} - attack_blocks
eps = EB.episodes(atk, C.P_SECONDS, C.GAP_SECONDS); print('test attack episodes', len(eps), 'blocks', n_blocks, flush=True)
interval_attack = set()
for _t, _b0, _b1 in eps: interval_attack |= set(range(_b0, _b1 + 1))
_u = np.unique(blocks); _o = []
for _i, _b in enumerate(_u):
    _o.append(_b)
    if _i + 1 < len(_u):
        _g = _u[_i + 1] - _b - 1; _o += list(range(_b + 1, _b + 1 + (_g if _g * C.P_SECONDS <= C.CAPTURE_BREAK_SECONDS else min(_g, C.W_BLOCKS))))
    else: _o += list(range(_b + 1, _b + 1 + C.W_BLOCKS))
obs_blocks = np.array(sorted(set(_o)))   # all capture blocks incl. empty ones, consistent with the point estimates
type_blocks = {t: set(blocks[(te.atype.values == t)].tolist()) for t in sorted(set(atk.atype))}
# ---- TISMAN
det = tisman.TISMAN(); alerts = {}; blk = collections.defaultdict(list)
for b, t in zip(blocks, te_tx): blk[int(b)].append(t)
ids = sorted(blk); prev = None; n_it = 0
def step(bid, txs):
    global n_it
    n_it += 1
    if n_it % 20000 == 0: print('processed blocks', n_it, 'of ~', len(ids), 'SDT', len(det.sdt), flush=True)
    F = det.process_block(txs); r = tisman.alerts_for_block(F, det.N, pdb, inv) if F else None
    if r and r[0] >= C.TAU_ALERT: alerts[bid] = r
c0 = time.process_time()
for b in ids:
    if prev is not None:
        for e in range(min(b - prev - 1, C.W_BLOCKS)): step(prev + 1 + e, [])
    step(b, blk[b]); prev = b
for e in range(C.W_BLOCKS): step(prev + 1 + e, [])
cpu = time.process_time() - c0
json.dump({int(b): [v[0], v[1], [inv[i] for i in v[2]], v[3], v[4]] for b, v in alerts.items()}, open(f'{a.out}/alerts_detail_TISMAN.json', 'w'))  # block -> [risk, class, itemset, freq, err]
res = {}
def pack(name, alert, cpu_s):
    m = EB.block_metrics(alert, attack_blocks, n_blocks, lag); m['CPU_pct'] = 100 * cpu_s / duration
    m.update(EB.delay_summary(EB.delays(alert, eps, C.P_SECONDS)))
    m['per_type_block_recall'] = {t: 100 * len(alert & bs) / len(bs) for t, bs in type_blocks.items()}
    m['interval_truth'] = {k: v for k, v in EB.block_metrics(alert, interval_attack, n_blocks, set()).items() if k != 'FP_in_window_lag'}
    m['bootstrap_95CI'] = EB.moving_block_bootstrap(alert, attack_blocks, obs_blocks)
    m['episode_delays'] = EB.delays(alert, eps, C.P_SECONDS)
    json.dump(sorted(alert), open(f'{a.out}/alerts_{name}.json', 'w'))
    res[name] = m; return m
m = pack('TISMAN', set(alerts), cpu); m['peak_SDT'] = det.peak
m['sensitivity'] = {f'tau>={t}': {k: v for k, v in EB.block_metrics({b for b, r in alerts.items() if r[0] >= t}, attack_blocks, n_blocks, lag).items()} for t in (C.TAU_ALERT, C.TAU_BLOCK)}
# ---- baselines (train on calibration, then prequential on test)
if not a.skip_baselines:
    cy = cal.bin_label.values == 1; ty = te.bin_label.values == 1
    for name in ['OzaBag', 'OzaBagAdwin']:
        mdl = baselines.make(name)
        for t, y in zip(cal_tx, cy): mdl.learn_one(baselines.feats(t, inv), bool(y))
        pos = collections.Counter(); c0 = time.process_time()
        for t, b, y in zip(te_tx, blocks, ty):
            x = baselines.feats(t, inv)
            if mdl.predict_one(x): pos[int(b)] += 1
            mdl.learn_one(x, bool(y))
        cb = time.process_time() - c0; print(name, 'done', flush=True)
        m = pack(name, {b for b, k in pos.items() if k >= C.K_POS}, cb)
        m['sensitivity'] = {f'K_POS>={K}': EB.block_metrics({b for b, k in pos.items() if k >= K}, attack_blocks, n_blocks, lag) for K in (1, 3, 5)}
json.dump(dict(meta=dict(calib=a.calib, test=a.test, sample_every=a.sample, calib_flows=len(cal), test_flows=len(te), episodes=len(eps), blocks=n_blocks,
     duration_s=duration, signatures=len(pdb), victims=sorted(victims), config={k: getattr(C, k) for k in dir(C) if k.isupper()}), results=res), open(f'{a.out}/results.json', 'w'), indent=1, default=str)
cols = ['TP', 'FP', 'FN', 'recall', 'precision', 'F1', 'FPR', 'FP_in_window_lag', 'CPU_pct', 'episodes', 'detected', 'delay_median_s', 'delay_mean_s', 'delay_max_s']
pd.DataFrame({k: {c: v.get(c) for c in cols} for k, v in res.items()}).round(3).to_csv(f'{a.out}/table_block.csv')
pd.DataFrame({k: v['per_type_block_recall'] for k, v in res.items()}).round(2).to_csv(f'{a.out}/per_type_recall.csv')
ep = pd.DataFrame([dict(type=t, start_s=b0 * C.P_SECONDS, length_s=(b1 - b0 + 1) * C.P_SECONDS, **{k: (v['episode_delays'][i][1]) for k, v in res.items()}) for i, (t, b0, b1) in enumerate(eps)])
ep.to_csv(f'{a.out}/episodes_delay_s.csv', index=False)  # blank = episode missed; value = detection delay in seconds
pd.DataFrame({k: {**v['interval_truth']} for k, v in res.items()}).round(3).to_csv(f'{a.out}/table_interval_truth.csv')
pd.DataFrame({k: {m_: f'[{lo:.2f}, {hi:.2f}]' for m_, (lo, hi) in v['bootstrap_95CI'].items()} for k, v in res.items()}).to_csv(f'{a.out}/bootstrap_ci.csv')
rows = [dict(method=k, setting=s, **{x: y for x, y in mm.items() if x in ('TP', 'FP', 'FN', 'recall', 'precision', 'F1', 'FPR')}) for k, v in res.items() for s, mm in v.get('sensitivity', {}).items()]
pd.DataFrame(rows).round(3).to_csv(f'{a.out}/sensitivity.csv', index=False)
print(pd.read_csv(f'{a.out}/table_block.csv', index_col=0).to_string())
