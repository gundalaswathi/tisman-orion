"""TISMAN core: SDT with Eqs. (1)-(5), Pattern-DB matching, Dynamic Risk Score Eq. (6).
Notes for the paper (implementation choices that must be disclosed):
 * Pruning (Alg.1 lines 8/12) runs every PRUNE_EVERY transactions, not after every packet.
 * Expiry (Alg.1 line 5) decrements X only if tid(X) < tid_1 AND tid(X) <= tid(Y); otherwise a transaction that
   arrived before X was inserted would be subtracted from X.
 * Lattice T_A is not materialised; depth_TA(X) = |X| (path length from the root of a prefix tree).
   The 'precursor/persistence verification' of Sec. 4.2 is NOT implemented here."""
from itertools import combinations
from collections import deque
import config as C

class TISMAN:
    def __init__(self, sigma=C.SIGMA, eps=C.EPS, W=C.W_BLOCKS, prune_every=C.PRUNE_EVERY):
        self.sigma, self.eps, self.W, self.prune_every = sigma, eps, W, prune_every
        self.sdt = {}            # X(tuple) -> [freq, err, tid]
        self.win = deque()       # (first_tid, transactions)
        self.N = 0; self.tid = 0; self.since_prune = 0; self.peak = 0
    def _tid1(self): return self.win[0][0] if self.win else self.tid + 1
    def _expire(self):
        old_first, old_tx = self.win.popleft()
        self.N -= len(old_tx); tid1 = self._tid1(); sdt = self.sdt
        for off, Y in enumerate(old_tx):
            tidY = old_first + off
            for r in range(1, len(Y) + 1):
                for X in combinations(Y, r):
                    e = sdt.get(X)
                    if e is not None and e[2] < tid1 and e[2] <= tidY:
                        e[0] -= 1
                        if e[0] <= 0: del sdt[X]
    def _prune(self):
        tid1 = self._tid1(); N = self.N; eps = self.eps; sdt = self.sdt; dead = set()
        by_len = {}
        for k in sdt:
            if len(k) >= 2: by_len.setdefault(len(k), []).append(k)
        for L in sorted(by_len):
            for X in by_len[L]:
                f, err, t = sdt[X]
                drop = L > 2 and any(S in dead for S in combinations(X, L - 1))
                if not drop:
                    drop = f < eps * N if t <= tid1 else f < eps * (N - min(t - tid1, N))
                if drop: dead.add(X)
        for X in dead: sdt.pop(X, None)
    def _add(self, Y):
        self.tid += 1; self.N += 1; sdt = self.sdt; tid1 = self._tid1()
        existing = set()
        for r in range(1, len(Y) + 1):
            for X in combinations(Y, r):
                e = sdt.get(X)
                if e is not None: e[0] += 1; existing.add(X)
        for r in range(1, len(Y) + 1):
            for X in combinations(Y, r):
                if X in existing: continue
                if r == 1: sdt[X] = [1, 0, self.tid]; continue
                subs = list(combinations(X, r - 1))
                if all(S in existing for S in subs):
                    bound = min(sdt[S][0] + sdt[S][1] for S in subs) - 1
                    sdt[X] = [1, max(0, min(bound, min(self.tid - tid1, self.N))), self.tid]
        self.since_prune += 1
        if self.since_prune >= self.prune_every: self._prune(); self.since_prune = 0
    def process_block(self, tx):
        """tx: list of int tuples. Returns F_out: {X: (freq, err)}"""
        if len(self.win) == self.W: self._expire()
        self.win.append((self.tid + 1, tx))
        for Y in tx: self._add(Y)
        self.peak = max(self.peak, len(self.sdt))
        tid1 = self._tid1(); N = self.N; out = {}
        for X, (f, err, t) in self.sdt.items():
            if t <= tid1:
                if f >= self.sigma * N: out[X] = (f, err)
            elif f >= 2 and f + err >= self.sigma * N: out[X] = (f, err)
        return out

def risk(X, freq, err, N, cls, dst_weight, w_sev):
    frac = min(1.0, (freq + err) / (C.RHO * max(N, 1)))
    return min(1.0, w_sev * dst_weight * frac * (1 + C.ALPHA * len(X) / C.D_ATTR))

def build_pattern_db(tx_calib, cats_calib, inv, min_class_n=0):
    """Mine signatures (itemsets of size 2..MAX_SIG_LEN) frequent in an attack class, rare in benign. Calibration data only."""
    import random, collections
    random.seed(0)
    by = collections.defaultdict(list)
    for t, c in zip(tx_calib, cats_calib): by[c].append(t)
    benign = by.pop('', [])
    by = {c: v for c, v in by.items() if len(v) >= min_class_n}
    if len(benign) > C.MAX_CALIB_BENIGN: benign = random.sample(benign, C.MAX_CALIB_BENIGN)
    def count(txs):
        cnt = collections.Counter()
        for Y in txs:
            for r in range(2, min(C.MAX_SIG_LEN, len(Y)) + 1): cnt.update(combinations(Y, r))
        return cnt
    bc = count(benign); nb = max(len(benign), 1); db = []
    for c, txs in by.items():
        if len(txs) > C.MAX_CALIB_PER_CLASS: txs = random.sample(txs, C.MAX_CALIB_PER_CLASS)
        cc = count(txs); n = len(txs); cand = []
        for X, k in cc.items():
            sup, bsup = k / n, bc.get(X, 0) / nb
            if sup >= C.SIG_MIN_CLASS_SUP and bsup <= C.SIG_MAX_BENIGN_SUP: cand.append((sup - bsup, X))
        cand.sort(reverse=True)
        db += [(frozenset(X), c) for _, X in cand[:C.SIG_TOP_K]]
    return db

def alerts_for_block(F_out, N, pdb, inv):
    """Match F_out against Pattern DB; return (max_risk, class) or None."""
    best = None
    for X, (f, e) in F_out.items():
        Xs = set(X)
        dst = next((inv[i][4:] for i in X if inv[i].startswith('dst=')), None)
        wa = C.W_ASSET.get(dst, C.W_ASSET_DEFAULT) if dst else C.W_ASSET_DEFAULT
        for P, c in pdb:
            if P <= Xs:
                r = risk(X, f, e, N, c, wa, C.W_SEV.get(c, C.W_SEV_DEFAULT))
                if best is None or r > best[0]: best = (r, c, X, f, e)
    return best
