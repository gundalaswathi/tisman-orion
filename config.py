"""All experiment parameters. Fix these BEFORE running and do not tune them on the test split.
Whatever values you use must be the ones reported in the paper (Sec. 8.2)."""
SIGMA = 0.05; EPS = 0.005; P_SECONDS = 1.0; W_BLOCKS = 10; D_ATTR = 8
TAU_ALERT = 0.50; TAU_BLOCK = 0.75; ALPHA = 0.25
RHO = 0.20                      # saturation support level of Eq. (6), rho > sigma
PRUNE_EVERY = 1000              # Alg. 1 prunes per packet; here every N transactions (disclose in paper)
CALIB_FRAC = 0.30               # chronological calibration split (Pattern DB + baseline training)
GAP_SECONDS = 5.0               # flows of one class closer than this form one attack instance
# Pattern DB mining (calibration split only)
MAX_SIG_LEN = 4; SIG_MIN_CLASS_SUP = 0.10; SIG_MAX_BENIGN_SUP = 0.01; SIG_TOP_K = 20
MAX_CALIB_PER_CLASS = 20000; MAX_CALIB_BENIGN = 100000
# DEFAULT severity weights: placeholders. Finalise, justify, and report them in the paper.
W_SEV = {'Exploits':1.0,'Shellcode':1.0,'Worms':1.0,'Backdoors':1.0,'DoS':0.9,
         'Generic':0.7,'Fuzzers':0.6,'Reconnaissance':0.5,'Analysis':0.5}
W_SEV_DEFAULT = 0.6
# Asset weights per destination /24 (UNSW-NB15 topology: VERIFY against the dataset documentation)
W_ASSET = {'149.171.126.0/24':1.0, '59.166.0.0/24':0.75}
W_ASSET_DEFAULT = 0.5           # other destinations; also used when X contains no dst item
# Baselines: block raises an alert if >= K_POS flows in the block are predicted attack
K_POS = 3; N_MODELS = 10
FP_GRACE_BLOCKS = 0              # alerts within this many blocks AFTER an attack block are not counted as FP (apply to ALL methods; disclose if >0)
CAPTURE_BREAK_SECONDS = 3600     # gaps longer than this between consecutive flows (e.g. between the two UNSW-NB15 capture days) are excluded from the traffic duration

# ---- Orion 2026 (flow-level DoS/DDoS benchmark) ----
ORION_SAMPLE_EVERY = 10          # uniform random flow sampling (1 in N) applied identically to calibration and test streams
ORION_MIN_CLASS_N = 50           # attack types with fewer sampled calibration flows get no signature
ORION_W_ASSET_DEFAULT = 0.75     # destinations that were NOT victims in the calibration day
ORION_W_ASSET_VICTIM = 1.0       # destinations attacked in the calibration day
ORION_W_SEV = 1.0                # all flood variants share one severity
