"""Exercises the ML code path with a tiny throwaway dataset created in a temp dir.
The model it produces is never shipped and its metrics mean nothing."""
import json
import random

import pandas as pd
import pytest

from app.core.config import get_settings
from app.ml import inference
from app.ml.schema import build_training_frame, detect_schema, normalize_col, normalize_label
from app.ml.train import main as train_main
from app.network.analyzer import analyze
from app.network.flows import FLOW_FEATURES
from tests.helpers import rec


def cic_frame(n=240):
    rnd = random.Random(0)
    rows = []
    for i in range(n):
        attack = i % 3 == 0
        rows.append({" Destination Port": rnd.choice([22, 80]) if attack else rnd.choice([443, 53]),
                     " Flow Duration": rnd.randint(1, 3000) if attack else rnd.randint(1_000_000, 9_000_000),
                     " Total Fwd Packets": rnd.randint(1, 3) if attack else rnd.randint(5, 30),
                     " Total Backward Packets": 0 if attack else rnd.randint(5, 30),
                     "Total Length of Fwd Packets": rnd.randint(0, 100) if attack else rnd.randint(500, 9000),
                     " Total Length of Bwd Packets": 0 if attack else rnd.randint(500, 9000),
                     " Fwd Packet Length Max": 60, " Fwd Packet Length Min": 0, " Fwd Packet Length Mean": 30,
                     " Bwd Packet Length Max": 0 if attack else 1400, " Bwd Packet Length Min": 0, " Bwd Packet Length Mean": 0 if attack else 700,
                     "Flow Bytes/s": float("inf") if i == 5 else rnd.random() * 1e5, " Flow Packets/s": rnd.random() * 1e4,
                     " Flow IAT Mean": rnd.randint(1, 100), " Flow IAT Std": 3, " Flow IAT Max": 200, " Flow IAT Min": 1,
                     " FIN Flag Count": 0, " SYN Flag Count": 1 if attack else 0, " RST Flag Count": 0, " PSH Flag Count": 0,
                     " ACK Flag Count": 0 if attack else 1, " URG Flag Count": 0, " Average Packet Size": 40 if attack else 700,
                     " Label": "PortScan" if attack and i % 2 else ("SSH-Patator" if attack else "BENIGN")})
    return pd.DataFrame(rows)


def test_schema_helpers():
    assert normalize_col(" Flow Bytes/s") == "flow_bytes_s" and normalize_col("Total Length of Fwd Packets") == "total_length_of_fwd_packets"
    assert detect_schema([" Flow Duration", " Label"]) == "cic" and detect_schema(["dur", "spkts", "dpkts", "sbytes"]) == "unsw"
    with pytest.raises(ValueError):
        detect_schema(["a", "b"])
    cases = {"BENIGN": "Benign", "Normal": "Benign", "PortScan": "Port Scanning", "DDoS": "DDoS / DoS", "DoS Hulk": "DDoS / DoS",
             "SSH-Patator": "Brute Force", "FTP-Patator": "Brute Force", "Web Attack \ufffd Brute Force": "Web Attack",
             "Web Attack - XSS": "Web Attack", "Bot": "Botnet", "Heartbleed": "Other Attack", "Backdoor": "Other Attack"}
    assert {k: normalize_label(k) for k in cases} == cases


def test_build_frame_converts_units_and_drops_bad_rows():
    X, y, feats, schema, notes = build_training_frame(cic_frame())
    assert schema == "cic" and set(feats) <= set(FLOW_FEATURES) and len(feats) == len(FLOW_FEATURES)
    assert X["duration"].max() < 10 and len(X) == 239  # microseconds -> seconds; the inf row dropped
    assert set(y) == {"Benign", "Port Scanning", "Brute Force"} and any("Dropped 1" in n for n in notes)


def test_unsw_uses_reduced_feature_subset():
    df = pd.DataFrame({"dur": [1.0, 2.0] * 10, "spkts": [3, 4] * 10, "dpkts": [2, 5] * 10, "sbytes": [300, 400] * 10, "dbytes": [200, 500] * 10,
                       "smean": [100, 100] * 10, "dmean": [100, 100] * 10, "rate": [5, 3] * 10, "attack_cat": ["Normal", "DoS"] * 10})
    X, y, feats, schema, notes = build_training_frame(df)
    assert schema == "unsw" and "dst_port" not in feats and "bytes_per_s" in feats and set(y) == {"Benign", "DDoS / DoS"}


def test_train_compare_save_and_infer(tmp_path, monkeypatch):
    csv = tmp_path / "cic.csv"
    cic_frame().to_csv(csv, index=False)
    mp, meta_p = tmp_path / "m.joblib", tmp_path / "meta.json"
    train_main(["--dataset", str(csv), "--trees", "20", "--min-class-samples", "10", "--out-model", str(mp), "--out-meta", str(meta_p)])
    meta = json.loads(meta_p.read_text())
    assert {r["model"] for r in meta["comparison"]} == {"Random Forest", "Gradient Boosting (hist)", "Decision Tree", "Logistic Regression"}
    assert meta["model_name"] == meta["comparison"][0]["model"] and 0 <= meta["comparison"][0]["macro_f1"] <= 1
    assert set(meta["classes"]) == {"Benign", "Brute Force", "Port Scanning"} and meta["n_samples"] == 239

    s = get_settings()
    monkeypatch.setattr(s, "model_path", mp); monkeypatch.setattr(s, "model_meta_path", meta_p)
    inference.reload_model()
    try:
        st = inference.model_status()
        assert st["ml_available"] and st["detection_mode"] == "rules + ML"
        # a flood of tiny one-way SYN flows should resemble the "attack" rows of the throwaway dataset
        recs = [rec(1000 + i * 0.001, "203.0.113.5", "192.0.2.10", sport=40000 + i, dport=22, length=60) for i in range(60)]
        res = analyze(recs)
        assert res.engine["ml"] is True and res.engine["ml_flows_classified"] == 60
        ml = [d for d in res.detections if d.rule_id == "ml_flow_classifier"]
        assert ml and "uncalibrated" in ml[0].reason and ml[0].category in meta["classes"] and ml[0].severity in ("High", "Medium")
    finally:
        monkeypatch.undo(); inference.reload_model()


def test_without_model_everything_is_rule_based():
    inference.reload_model()
    st = inference.model_status()
    assert st["ml_available"] is False and st["detection_mode"] == "rule-based"
    res = analyze([rec(1000 + i * 0.05, "203.0.113.5", "192.0.2.10", dport=1 + i) for i in range(40)])
    assert res.engine["ml"] is False and all(d.rule_id != "ml_flow_classifier" for d in res.detections) and res.detections


def test_train_cli_errors(tmp_path):
    with pytest.raises(SystemExit):
        train_main(["--dataset", str(tmp_path / "missing.csv")])
    odd = tmp_path / "odd.csv"
    pd.DataFrame({"a": [1], "b": [2]}).to_csv(odd, index=False)
    with pytest.raises(SystemExit):
        train_main(["--dataset", str(odd)])
