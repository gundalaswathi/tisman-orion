# TISMAN: time-sensitive stream mining with dynamic risk scoring (code and experiment scripts)

Code accompanying the manuscript *"A Dynamic Risk-Aware Framework for Detecting Network Threats in High-Velocity Data Environments"*
(TISMAN). It contains the TISMAN detector, the online-ensemble baselines, the evaluation code, and the exact commands used for the
reported experiments on **Orion 2026**.

## Dataset (not included, download it yourself)
* **Orion 2026**, ORION Research Group, Universidade Estadual de Londrina. Licence CC BY 4.0.
  Page: https://www.uel.br/grupos/orion/datasets/orion-2026.html
  CSV (ZIP, 2.8 GB): https://proenca.uel.br/datasets/orion-2026/dataset_orion_2026_csv.zip  (verify the SHA-256 shown on the page)
* Cite: Schiavon V. F. et al., "Orion 2026: An IP flow dataset for network traffic analysis and DDoS intrusion detection",
  IEEE Access 14, 150503-150517, 2026, doi:10.1109/ACCESS.2026.3738009.
* Used here: Day 3 (calibration: single-source DoS), Days 4 and 5 (test: distributed DDoS), Day 1 (benign-only false-alarm test).

## Reproduce (Google Colab or any Linux machine, CPU only; the reported run used Python 3.13)
    pip install -r requirements.txt
    wget https://proenca.uel.br/datasets/orion-2026/dataset_orion_2026_csv.zip
    unzip -o -q dataset_orion_2026_csv.zip -d orion
    apt-get install -y zstd
    for d in 1 3 4 5; do zstd -d -q -f orion/dataset_orion_2026_csv/day$d.csv.zst -o day$d.csv; done
    python run_orion.py --dir . --calib 3 --test 4 5 --out results_orion_v2        # about 2 h
    python run_orion.py --dir . --calib 3 --test 1 --out results_orion_day1        # benign day, about 30 min
    python posthoc_bootstrap.py --dir . --test 4 5 --results results_orion_v2      # corrected bootstrap CIs from the saved alerts

All settings are in `config.py` and were fixed before the test days were evaluated (flows sampled 1 in 10 with fixed seeds,
|W| = 10 s, sigma = 0.05, epsilon = 0.005, tau_alert = 0.50, tau_block = 0.75, alpha = 0.25, rho = 0.20, K = 3 for the baselines).

## Numbers the run must reproduce (the full run was repeated and gave identical detection counts)
| | TISMAN | OzaBag | OzaBagAdwin |
|---|---|---|---|
| TP / FP / FN (attack blocks, primary truth) | 22110 / 3389 / 10 | 21925 / 0 / 195 | 21922 / 2 / 198 |
Calibration 539,002 flows (382,153 attack), test 1,709,333 flows (1,397,028 attack), 140 signatures, 25 attack episodes, 172,797 blocks.
Benign Day 1: 159,421 sampled flows, 86,394 blocks, TISMAN 70 alert blocks, baselines 0. CPU utilization varies between runs (about +-5%).

## What the files are
* `tisman.py` TISMAN (SDT with Eqs. 1-5, Pattern DB mining and matching, risk score Eq. 6). Implementation choices that differ from Algorithm 1:
  pruning every 1,000 transactions, expiry decrements only itemsets with tid(X) <= tid(Y), lattice depth = |X| (no precursor verification).
* `run_orion.py`, `data_orion.py`, `evaluate_block.py`, `posthoc_bootstrap.py` Orion experiment, block-level metrics, bootstrap.
  Day 1/2 CSV files use other column names; `data_orion.py` maps them (`ALIASES`).
* `check_sdt_guarantees.py` brute-force test of the counting guarantees reported in Section 4.4 (ub_viol, lb_viol, missed_true should be 0; fp_bound shows the overestimate).
* `baselines.py` OzaBag and OzaBagAdwin from `river`.
* `run_experiment.py`, `data_unsw.py`, `evaluate.py`, `synthetic.py` an earlier UNSW-NB15 pipeline. Only an interim run on the first 300,000 flows was made,
  it is NOT reported in the paper. `synthetic.py` makes fake data for smoke tests only.
* `results/` put the output folders of the reported runs here (`results.json`, `table_block.csv`, `table_interval_truth.csv`, `bootstrap_ci_fixed.csv`,
  `episodes_delay_s.csv`, `per_type_recall.csv`, `sensitivity.csv`, `alerts_*.json`).
  ## Reported results (Orion 2026, Days 4-5 test)
The files `table_block.csv`, `table_interval_truth.csv`, `bootstrap_ci_fixed.csv`, `episodes_delay_s.csv`, `per_type_recall.csv`,
`sensitivity.csv`, `results.json` and `alerts_*.json` in the repository root are the outputs of the reported run
(`run_orion.py --calib 3 --test 4 5`, followed by `posthoc_bootstrap.py`). Confidence intervals in the paper come from `bootstrap_ci_fixed.csv`.

## Known limitations (see Section 8.4 of the paper)
Single easy DoS/DDoS dataset, two ground-truth definitions that rank the methods differently, baselines learn from labels at test time, ICMP not detected,
70 unexplained false-alarm seconds on the benign day, Python implementation measured on the sampled stream.

## Licence
Code: MIT (see LICENSE). The dataset has its own CC BY 4.0 licence.
