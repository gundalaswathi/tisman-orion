import numpy as np, collections
from math import sqrt
import config as C
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z*z/n; c = (p + z*z/(2*n))/d; h = z*sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return 100*(c-h), 100*(c+h)
def make_instances(df_test, t0):
    """attack instances: flows of one class closer than GAP_SECONDS. returns list of (cls, b_start, b_end)"""
    inst = []
    a = df_test[df_test['Label'] == 1]
    for cls, g in a.groupby('attack_cat'):
        ts = np.sort(g['Stime'].values); s = ts[0]; prev = ts[0]
        for t in ts[1:]:
            if t - prev > C.GAP_SECONDS: inst.append((cls, int((s-t0)//C.P_SECONDS), int((prev-t0)//C.P_SECONDS))); s = t
            prev = t
        inst.append((cls, int((s-t0)//C.P_SECONDS), int((prev-t0)//C.P_SECONDS)))
    return inst
def score(alert_blocks, instances, attack_blocks, lag_blocks=()):
    """alert_blocks: set of block ids with an alert. Returns dict with per-instance outcomes (paired across methods)."""
    outcome = []
    for cls, b0, b1 in instances:
        outcome.append(any(b in alert_blocks for b in range(b0, b1 + 1)))
    tp = sum(outcome); fn = len(outcome) - tp
    fp = sum(1 for b in alert_blocks if b not in attack_blocks)
    lag_fp = sum(1 for b in alert_blocks if b not in attack_blocks and b in lag_blocks)
    rec = tp / max(tp+fn, 1); prec = tp / max(tp+fp, 1); f1 = 2*prec*rec/max(prec+rec, 1e-12)
    return dict(TP=tp, FN=fn, FP=fp, FP_in_window_lag=lag_fp, recall=100*rec, FNR=100-100*rec, precision=100*prec, FDR=100-100*prec, F1=100*f1, outcome=outcome)
def per_category(instances, outcome):
    d = collections.defaultdict(lambda: [0, 0])
    for (cls, _, _), o in zip(instances, outcome): d[cls][1] += 1; d[cls][0] += int(o)
    return dict(d)
def mcnemar_exact(o1, o2):
    from scipy.stats import binomtest
    b = sum(1 for x, y in zip(o1, o2) if x and not y); c = sum(1 for x, y in zip(o1, o2) if y and not x)
    return b, c, (1.0 if b + c == 0 else binomtest(b, b + c, 0.5).pvalue)
def bootstrap_recall_diff(o1, o2, n=5000, seed=0):
    rng = np.random.default_rng(seed); a = np.array(o1, float); b = np.array(o2, float); m = len(a)
    d = [(a[i].mean() - b[i].mean())*100 for i in (rng.integers(0, m, m) for _ in range(n))]
    return float(np.percentile(d, 2.5)), float(np.percentile(d, 97.5))
