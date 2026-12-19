import numpy as np, collections
from math import sqrt
def block_metrics(alert, attack, n_blocks, lag):
    tp = len(alert & attack); fp = len(alert - attack); fn = len(attack - alert); tn = max(n_blocks - tp - fp - fn, 0)
    rec = tp / max(tp + fn, 1); prec = tp / max(tp + fp, 1); f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    return dict(TP=tp, FP=fp, FN=fn, recall=100*rec, precision=100*prec, F1=100*f1, FPR=100*fp/max(fp+tn, 1),
                FP_in_window_lag=len((alert - attack) & lag))
def episodes(df_attack, P, gap):
    """list of (type, start_block, end_block); flows of one type closer than gap seconds form one episode"""
    out = []
    for typ, g in df_attack.groupby('atype'):
        ts = np.sort(g['t'].values); brk = np.where(np.diff(ts) > gap)[0]
        s = np.r_[ts[0], ts[brk + 1]]; e = np.r_[ts[brk], ts[-1]]
        out += [(typ, int(a // P), int(b // P)) for a, b in zip(s, e)]
    return out
def delays(alert, eps, P):
    d = []
    for typ, b0, b1 in eps:
        hit = [b for b in range(b0, b1 + 1) if b in alert] if b1 - b0 < 20000 else [b for b in sorted(alert) if b0 <= b <= b1]
        d.append((typ, (hit[0] - b0) * P) if hit else (typ, None))
    return d
def delay_summary(d):
    ok = [x for _, x in d if x is not None]
    return dict(episodes=len(d), detected=len(ok), missed=len(d) - len(ok), delay_median_s=float(np.median(ok)) if ok else None,
                delay_mean_s=float(np.mean(ok)) if ok else None, delay_max_s=float(np.max(ok)) if ok else None)
def moving_block_bootstrap(alert_set, attack_set, obs, L=600, n=500, seed=0):
    """95% CI over observed blocks; resamples contiguous chunks of L blocks (blocks are autocorrelated)."""
    rng = np.random.default_rng(seed); obs = np.asarray(obs)
    a = np.fromiter((b in alert_set for b in obs), bool, len(obs)); y = np.fromiter((b in attack_set for b in obs), bool, len(obs))
    m = len(obs); nb = int(np.ceil(m / L)); out = []
    for _ in range(n):
        starts = rng.integers(0, max(m - L, 1), nb)
        idx = np.concatenate([np.arange(s, min(s + L, m)) for s in starts])[:m]
        aa, yy = a[idx], y[idx]; tp = (aa & yy).sum(); fp = (aa & ~yy).sum(); fn = (~aa & yy).sum(); tn = (~aa & ~yy).sum()
        r = tp / max(tp + fn, 1); p = tp / max(tp + fp, 1)
        out.append((100*r, 100*p, 100*2*p*r/max(p+r, 1e-12), 100*fp/max(fp+tn, 1)))
    q = np.percentile(np.array(out), [2.5, 97.5], axis=0)
    return {k: [float(q[0][i]), float(q[1][i])] for i, k in enumerate(['recall', 'precision', 'F1', 'FPR'])}
