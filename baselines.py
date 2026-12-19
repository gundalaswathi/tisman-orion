"""Stream baselines via `river` (Python). OzaBagASHT_approx was REMOVED: in a first run it gave results identical to OzaBag (max_size had no effect). NOTE: these are PROXIES, not the MOA implementations used in the paper:
 - OzaBag      = river BaggingClassifier(HoeffdingTree)         (Oza & Russell online bagging)
 - OzaBagAdwin = river ADWINBaggingClassifier(HoeffdingTree)    (Bifet et al. 2009)
 - OzaBagASHT  = river has no ASHT bagging; approximated with size-limited Hoeffding trees (max_size). Label as approximation,
   or run the real OzaBagASHT / OzaBagAdwin in MOA (Java) on the same split and import their predictions.
SNORT is not run here (needs packet captures + rules); see README."""
from river import ensemble, tree
ATTR=['src','dst','proto','sp','dp','len','ttl','state','flags','resp']
def _ht(**k): return tree.HoeffdingTreeClassifier(nominal_attributes=ATTR, **k)
import config as C
def make(name):
    if name == 'OzaBag': return ensemble.BaggingClassifier(_ht(), n_models=C.N_MODELS, seed=1)
    if name == 'OzaBagAdwin': return ensemble.ADWINBaggingClassifier(_ht(), n_models=C.N_MODELS, seed=1)
    if name == 'OzaBagASHT_approx':
        return ensemble.BaggingClassifier(_ht(max_size=0.5), n_models=C.N_MODELS, seed=1)
    raise ValueError(name)
def feats(tx, inv):
    return {inv[i].split('=')[0]: inv[i].split('=', 1)[1] for i in tx}
