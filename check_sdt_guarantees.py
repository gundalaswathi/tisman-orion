"""Brute-force check of the SDT guarantees (Section 4.4): true count <= freq+err, freq <= true count, no missed frequent itemset.
Run:  python check_sdt_guarantees.py   (needs tisman.py in the same folder; takes a few minutes)"""
import sys, random, itertools, collections
sys.path.insert(0,'.')
from tisman import TISMAN
def run(seed, prune_every, sigma=0.10, eps=0.01, W=5, blocks=120, bs=150, d=5, dom=4):
    rnd=random.Random(seed); tm=TISMAN(sigma=sigma,eps=eps,W=W,prune_every=prune_every)
    win=collections.deque(); stats=dict(ub_viol=0, lb_viol=0, fn=0, fp_bound=0, checks=0, missed_true=0, true_freq_sets=0)
    for b in range(blocks):
        # regime shift: skew towards different values every 40 blocks
        hot=(b//40)%dom
        tx=[]
        for _ in range(bs):
            row=[]
            for a in range(d):
                v = hot if rnd.random()<0.55 else rnd.randrange(dom)
                row.append(a*dom+v)
            tx.append(tuple(sorted(row)))
        F=tm.process_block(tx); win.append(tx)
        if len(win)>W: win.popleft()
        N=sum(len(t) for t in win); assert N==tm.N,(N,tm.N)
        exact=collections.Counter()
        for blk in win:
            for Y in blk:
                for r in range(1,len(Y)+1):
                    for X in itertools.combinations(Y,r): exact[X]+=1
        for X,(f,e,t) in tm.sdt.items():
            stats['checks']+=1
            if exact[X] > f+e: stats['ub_viol']+=1      # true count must be <= freq+err
            if f > exact[X]: stats['lb_viol']+=1          # freq counts since insertion, cannot exceed true count
        truef={X for X,c in exact.items() if c>=sigma*N}
        stats['true_freq_sets']+=len(truef)
        for X in truef:
            if X not in F: stats['missed_true']+=1       # false negatives of F_out
        for X,(f,e) in F.items():
            if exact[X] < (sigma-eps)*N: stats['fp_bound']+=1   # reported but true count below (sigma-eps)N
    return stats
for pe in (1,1000):
    tot=collections.Counter()
    for s in range(4):
        for k,v in run(s,pe).items(): tot[k]+=v
    print('prune_every',pe,dict(tot))
