"""Post-hoc bootstrap CIs from SAVED alerts (no re-run needed). Fixes the observed-block population: all blocks of the capture
(including empty ones inside the capture and the window-flush blocks after each gap), so CIs are consistent with the point estimates.
usage: python posthoc_bootstrap.py --dir /content --test 4 5 --sample 10 --results results_orion_v2"""
import argparse, json, numpy as np, pandas as pd
import config as C, data_orion, evaluate_block as EB
ap = argparse.ArgumentParser(); ap.add_argument('--dir', required=True); ap.add_argument('--test', nargs='+', type=int, default=[4, 5])
ap.add_argument('--sample', type=int, default=C.ORION_SAMPLE_EVERY); ap.add_argument('--results', required=True)
a = ap.parse_args()
te = pd.concat([data_orion.load_day(f'{a.dir}/day{d}.csv', a.sample, seed=d) for d in a.test], ignore_index=True).sort_values('t').reset_index(drop=True)
blocks = (te.t.values // C.P_SECONDS).astype(int); u = np.unique(blocks); P = C.P_SECONDS
obs = []
for i, b in enumerate(u):
    obs.append(b)
    if i + 1 < len(u):
        g = u[i + 1] - b - 1
        obs += list(range(b + 1, b + 1 + (g if g * P <= C.CAPTURE_BREAK_SECONDS else min(g, C.W_BLOCKS))))
    else: obs += list(range(b + 1, b + 1 + C.W_BLOCKS))
obs = np.array(sorted(set(obs)))
attack = set(blocks[te.bin_label.values == 1].tolist())
eps = EB.episodes(te[te.bin_label == 1], P, C.GAP_SECONDS); interval = set()
for _, b0, b1 in eps: interval |= set(range(b0, b1 + 1))
print('observed blocks', len(obs), 'attack blocks', len(attack), 'episodes', len(eps))
rows = {}
for m in ['TISMAN', 'OzaBag', 'OzaBagAdwin']:
    alert = set(json.load(open(f'{a.results}/alerts_{m}.json')))
    for tag, truth in (('primary', attack), ('interval', interval)):
        pt = EB.block_metrics(alert & set(obs.tolist()), truth, len(obs), set())
        ci = EB.moving_block_bootstrap(alert, truth, obs)
        rows[f'{m}|{tag}'] = {**{k: round(pt[k], 3) for k in ('TP', 'FP', 'FN', 'recall', 'precision', 'F1', 'FPR')},
                              **{f'{k}_95CI': f'[{lo:.2f}, {hi:.2f}]' for k, (lo, hi) in ci.items()}}
out = pd.DataFrame(rows).T; out.to_csv(f'{a.results}/bootstrap_ci_fixed.csv'); print(out.to_string())
