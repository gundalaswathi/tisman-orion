"""Orion 2026 (IEEE Access 2026, Schiavon et al.) flow CSV loader -> 8-attribute transactions.
Attributes: src host, dst host, protocol, src-port class, dst port, TCP-flag set, payload-size bin, response seen."""
import pandas as pd, numpy as np, re
COLS = ['timestamp','src_ip','src_port','dst_ip','dst_port','protocol','syn_flag_cnt','ack_flag_cnt','fin_flag_cnt',
        'rst_flag_cnt','psh_flag_cnt','urg_flag_cnt','fwd_seg_size_avg','bwd_pkts_s','str_label','bin_label']
T0 = pd.Timestamp('2025-11-03')
# Day 1/2 use another column naming (e.g. syn_flag_count, fwd_segment_size_avg, bwd_packets/s) than Day 3-5 (syn_flag_cnt, ...)
ALIASES = {'syn_flag_cnt': 'syn_flag_count', 'ack_flag_cnt': 'ack_flag_count', 'fin_flag_cnt': 'fin_flag_count',
           'rst_flag_cnt': 'rst_flag_count', 'psh_flag_cnt': 'psh_flag_count', 'urg_flag_cnt': 'urg_flag_count',
           'fwd_seg_size_avg': 'fwd_segment_size_avg', 'bwd_pkts_s': 'bwd_packets/s'}
def load_day(path, sample_every=1, seed=0):
    hdr = set(pd.read_csv(path, nrows=0).columns); use = {}
    for c in COLS:
        if c in hdr: use[c] = c
        elif ALIASES.get(c) in hdr: use[c] = ALIASES[c]
        else: raise ValueError(f'{path}: column {c} (or alias) not found')
    rng = np.random.default_rng(seed); parts = []
    for ch in pd.read_csv(path, usecols=list(use.values()), chunksize=1_000_000):
        parts.append(ch[rng.random(len(ch)) < 1.0 / sample_every].rename(columns={v: k for k, v in use.items()}))
    df = pd.concat(parts, ignore_index=True)
    df['t'] = (pd.to_datetime(df['timestamp'], format='ISO8601') - T0).dt.total_seconds()
    df['atype'] = df['str_label'].map(attack_type)
    return df
def attack_type(s):
    s = str(s).strip()
    if s.lower() == 'benign': return ''
    return re.sub(r'^D?DoS[\s_-]*', '', s, flags=re.I) or s
def build_transactions(df):
    f = np.full(len(df), '', dtype=object)
    for col, ch in (('syn_flag_cnt','S'),('ack_flag_cnt','A'),('fin_flag_cnt','F'),('rst_flag_cnt','R'),('psh_flag_cnt','P'),('urg_flag_cnt','U')):
        f = f + np.where(df[col].values > 0, ch, '')
    f = np.where(f == '', '-', f)
    sp = pd.to_numeric(df['src_port'], errors='coerce').fillna(-1).astype(int).values
    dp = pd.to_numeric(df['dst_port'], errors='coerce').fillna(-1).astype(int).values
    cols = {'src': df['src_ip'].astype(str).values, 'dst': df['dst_ip'].astype(str).values, 'proto': df['protocol'].astype(str).values,
            'sp': np.where(sp < 0, 'na', np.where(sp < 1024, 'wk', np.where(sp < 49152, 'reg', 'eph'))),
            'dp': np.where(dp < 0, 'na', np.where(dp < 10000, dp.astype(str), 'hi')),
            'flags': f,
            'len': pd.cut(pd.to_numeric(df['fwd_seg_size_avg'], errors='coerce').fillna(0), [-1, 0, 64, 256, 1024, 1e12], labels=False).astype(str).values,
            'resp': np.where(df['bwd_pkts_s'].values > 0, 'y', 'n')}
    vocab = {}; inv = []; names = list(cols); tx = []
    for row in zip(*[cols[k] for k in names]):
        ids = []
        for n, v in zip(names, row):
            k = f'{n}={v}'
            if k not in vocab: vocab[k] = len(inv); inv.append(k)
            ids.append(vocab[k])
        tx.append(tuple(sorted(set(ids))))
    return tx, vocab, inv
