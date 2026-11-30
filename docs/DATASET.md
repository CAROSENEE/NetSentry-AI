# Dataset guide

NetSentry AI ships **no dataset and no trained model**, so it makes no accuracy claims. Until you train one, every
alert comes from the transparent rules and the UI says so ("Rule-based detection only").

## Supported public datasets

| Dataset | Publisher | Notes |
|---|---|---|
| **CIC-IDS2017** | Canadian Institute for Cybersecurity (University of New Brunswick) | Flow CSVs (the "MachineLearningCVE"/"TrafficLabelling" files). Full feature set supported. |
| **UNSW-NB15** | UNSW Canberra Cyber | Training/testing-set CSVs. Only a reduced subset is usable (no ports, TCP flags or inter-arrival times). |

Download them from the publishers' own pages and respect their licences/citation requests. This build could not
download them, so **the column mapping in `backend/app/ml/schema.py` follows the published column names but has not
been verified against the real files here**. If a column is not recognised the trainer stops with a clear message;
run `python -m app.ml.train --dataset <file> --list-columns` to inspect names and adjust the alias table.

## Training

```bash
cd backend
python -m app.ml.train --dataset ../datasets/            # a CSV file or a folder of CSVs
# options: --schema cic|unsw  --max-rows 200000 (0 = all)  --min-class-samples 50  --trees 150
```

The script:

1. Loads the CSVs, normalises column names and maps them to 25 flow features NetSentry can compute from a PCAP
   (CIC times are microseconds and are converted to seconds). Rows with missing/infinite values are dropped.
2. Maps labels to NetSentry categories: BENIGN/Normal -> Benign; PortScan/Reconnaissance -> Port Scanning; DoS*/DDoS ->
   DDoS / DoS; *-Patator -> Brute Force; Web Attack* -> Web Attack; Bot -> Botnet; everything else -> Other Attack.
3. Takes a stratified 75/25 split and trains four models: **Random Forest, Gradient Boosting (hist), Decision Tree,
   Logistic Regression**.
4. Compares them on the hold-out set (accuracy, macro precision/recall/F1, weighted F1) and saves the best by
   **macro-F1** (so rare attack classes matter) to `trained_models/netsentry_model.joblib`, with all metrics, the class
   report and confusion matrix in `trained_models/model_meta.json`.

Restart the backend afterwards. The Intrusion Detection page then shows the comparison table computed from your data.

## Known gaps (please read)

- **Feature mismatch.** NetSentry recomputes flow features from packet headers; CICFlowMeter uses payload lengths,
  its own flow-termination logic and bidirectional timing details. Expect a distribution shift, so hold-out metrics
  will usually overstate performance on your own captures.
- **Dataset artefacts.** Public datasets contain known labelling issues and lab-specific patterns. Treat results as a
  starting point, not a validated detector.
- **Probabilities are uncalibrated**; the UI says "model score", not "probability of attack".
- ML alerts are capped at 50 grouped alerts per analysis and are never rated above High.
