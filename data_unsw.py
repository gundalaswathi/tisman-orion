"""UNSW-NB15 flow-CSV loader -> 8-attribute transactions. (Flow-level, NOT packet-level: say so in the paper.)"""
import pandas as pd, numpy as np
COLS = ['srcip','sport','dstip','dsport','proto','state','dur','sbytes','dbytes','sttl','dttl','sloss','dloss','service',
 'Sload','Dload','Spkts','Dpkts','swin','dwin','stcpb','dtcpb','smeansz','dmeansz','trans_depth','res_bdy_len','Sjit','Djit',
 'Stime','Ltime','Sintpkt','Dintpkt','tcprtt','synack','ackdat','is_sm_ips_ports','ct_state_ttl','ct_flw_http_mthd',
 'is_ftp_login','ct_ftp_cmd','ct_srv_src','ct_srv_dst','ct_dst_ltm','ct_src_ltm','ct_src_dport_ltm','ct_dst_sport_ltm',
 'ct_dst_src_ltm','attack_cat','Label']
USE = ['srcip','sport','dstip','dsport','proto','state','smeansz','sttl','Stime','attack_cat','Label']
def _read(path):
    with open(path,'r',errors='ignore') as f: first=f.readline()
    if 'srcip' in first.lower():
        df=pd.read_csv(path,low_memory=False); df.columns=[c.strip() for c in df.columns]
        df=df.rename(columns={c:{'stime':'Stime','attack_cat':'attack_cat'}.get(c.lower(),c) for c in df.columns})
    else:
        df=pd.read_csv(path,header=None,names=COLS,usecols=USE,low_memory=False)
    return df[USE]
def load(paths, max_flows=None):
    df=pd.concat([_read(p) for p in paths], ignore_index=True)
    df['attack_cat']=df['attack_cat'].fillna('').astype(str).str.strip().replace({'Backdoor':'Backdoors'})
    df['Label']=pd.to_numeric(df['Label'],errors='coerce').fillna(0).astype(int)
    df.loc[df['Label']==0,'attack_cat']=''
    df.loc[(df['Label']==1)&(df['attack_cat']==''),'attack_cat']='Unknown'
    df['Stime']=pd.to_numeric(df['Stime'],errors='coerce'); df=df.dropna(subset=['Stime'])
    df=df.sort_values('Stime',kind='stable').reset_index(drop=True)
    if max_flows: df=df.iloc[:max_flows].copy()
    return df
def _p24(ip):
    p=str(ip).split('.'); return '.'.join(p[:3])+'.0/24' if len(p)==4 else str(ip)
def _portbin(s, exact=False):
    v=pd.to_numeric(s,errors='coerce').fillna(-1).astype(int)
    out=np.where(v<0,'na',np.where(v<1024,'wk',np.where(v<49152,'reg','eph')))
    if exact: out=np.where((v>=0)&(v<1024),v.astype(str),out)
    return out
def build_transactions(df):
    """returns (list of sorted int tuples, vocab dict item->id, inverse list)"""
    cols={
     'src':df['srcip'].map(_p24).values, 'dst':df['dstip'].map(_p24).values,
     'proto':df['proto'].astype(str).values, 'sp':_portbin(df['sport']), 'dp':_portbin(df['dsport'],exact=True),
     'len':pd.cut(pd.to_numeric(df['smeansz'],errors='coerce').fillna(0),[-1,64,128,256,512,1024,1e9],labels=False).astype(str).values,
     'ttl':pd.to_numeric(df['sttl'],errors='coerce').fillna(-1).astype(int).astype(str).values,
     'state':df['state'].astype(str).values}
    vocab={}; inv=[]; names=list(cols); arrs=[cols[k] for k in names]
    tx=[]
    for row in zip(*arrs):
        ids=[]
        for n,v in zip(names,row):
            k=f'{n}={v}'
            if k not in vocab: vocab[k]=len(inv); inv.append(k)
            ids.append(vocab[k])
        tx.append(tuple(sorted(set(ids))))
    return tx,vocab,inv
