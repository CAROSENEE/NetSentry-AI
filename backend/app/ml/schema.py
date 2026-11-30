"""Maps public intrusion-dataset columns onto the flow features NetSentry can compute from a PCAP."""
import re

import numpy as np
import pandas as pd

from app.network.flows import FLOW_FEATURES

# internal feature -> candidate normalised column names (CIC-IDS2017 / CICFlowMeter naming)
CIC_ALIASES = {
    "dst_port": ["destination_port", "dst_port"],
    "duration": ["flow_duration"],  # microseconds in CIC-IDS2017
    "fwd_packets": ["total_fwd_packets", "total_fwd_packet"],
    "bwd_packets": ["total_backward_packets", "total_bwd_packets"],
    "fwd_bytes": ["total_length_of_fwd_packets", "total_length_of_fwd_packet"],
    "bwd_bytes": ["total_length_of_bwd_packets", "total_length_of_bwd_packet"],
    "fwd_pkt_len_max": ["fwd_packet_length_max"], "fwd_pkt_len_min": ["fwd_packet_length_min"], "fwd_pkt_len_mean": ["fwd_packet_length_mean"],
    "bwd_pkt_len_max": ["bwd_packet_length_max"], "bwd_pkt_len_min": ["bwd_packet_length_min"], "bwd_pkt_len_mean": ["bwd_packet_length_mean"],
    "bytes_per_s": ["flow_bytes_s"], "packets_per_s": ["flow_packets_s"],
    "iat_mean": ["flow_iat_mean"], "iat_std": ["flow_iat_std"], "iat_max": ["flow_iat_max"], "iat_min": ["flow_iat_min"],
    "fin_flags": ["fin_flag_count"], "syn_flags": ["syn_flag_count"], "rst_flags": ["rst_flag_count"],
    "psh_flags": ["psh_flag_count"], "ack_flags": ["ack_flag_count"], "urg_flags": ["urg_flag_count"],
    "avg_packet_size": ["average_packet_size", "avg_packet_size"],
}
CIC_TIME_FEATURES = ["duration", "iat_mean", "iat_std", "iat_max", "iat_min"]  # microseconds -> seconds

# UNSW-NB15 (training/testing-set CSV naming); only a reduced subset is available
UNSW_ALIASES = {
    "duration": ["dur"], "fwd_packets": ["spkts"], "bwd_packets": ["dpkts"], "fwd_bytes": ["sbytes"], "bwd_bytes": ["dbytes"],
    "fwd_pkt_len_mean": ["smean"], "bwd_pkt_len_mean": ["dmean"], "packets_per_s": ["rate"],
}


def normalize_col(name: str) -> str:
    return re.sub(r"_+", "_", re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower())).strip("_")


def normalize_label(raw) -> str:
    s = str(raw).strip().lower()
    s = re.sub(r"[^a-z0-9 ]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    if s in ("benign", "normal", "0", ""):
        return "Benign"
    if "web attack" in s or "xss" in s or "sql injection" in s:
        return "Web Attack"
    if "portscan" in s or "port scan" in s or "reconnaissance" in s:
        return "Port Scanning"
    if re.search(r"\bdos\b|ddos|slowloris|slowhttp|hulk|goldeneye", s):
        return "DDoS / DoS"
    if "patator" in s or "brute" in s:
        return "Brute Force"
    if re.search(r"\bbot", s):
        return "Botnet"
    return "Other Attack"


def detect_schema(columns) -> str:
    cols = {normalize_col(c) for c in columns}
    if "flow_duration" in cols:
        return "cic"
    if {"spkts", "dpkts", "sbytes"} <= cols:
        return "unsw"
    raise ValueError("Unrecognised dataset layout. Expected CIC-IDS2017 (e.g. 'Flow Duration') or UNSW-NB15 (e.g. 'spkts') columns. "
                     "Use --list-columns to inspect the file.")


def build_training_frame(df: pd.DataFrame, schema: str = "auto"):
    """Returns (X, y, features_used, schema, notes)."""
    df = df.copy()
    df.columns = [normalize_col(c) for c in df.columns]
    df = df.loc[:, ~df.columns.duplicated()]
    schema = detect_schema(df.columns) if schema == "auto" else schema
    aliases = CIC_ALIASES if schema == "cic" else UNSW_ALIASES
    data, notes = {}, []
    for feat, names in aliases.items():
        col = next((n for n in names if n in df.columns), None)
        if col is not None:
            data[feat] = pd.to_numeric(df[col], errors="coerce")
    if schema == "cic":
        for f in CIC_TIME_FEATURES:
            if f in data:
                data[f] = data[f] / 1e6
        label_col = "label"
    else:
        if {"fwd_bytes", "bwd_bytes", "duration"} <= data.keys():
            dur = data["duration"].replace(0, np.nan)
            data["bytes_per_s"] = ((data["fwd_bytes"] + data["bwd_bytes"]) / dur).fillna(0)
        if {"fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes"} <= data.keys():
            n = (data["fwd_packets"] + data["bwd_packets"]).replace(0, np.nan)
            data["avg_packet_size"] = ((data["fwd_bytes"] + data["bwd_bytes"]) / n).fillna(0)
        label_col = "attack_cat" if "attack_cat" in df.columns else "label"
        notes.append("UNSW-NB15 provides no port, TCP-flag or inter-arrival columns, so only a reduced feature subset is used.")
    if label_col not in df.columns:
        raise ValueError(f"Label column '{label_col}' not found.")
    features = [f for f in FLOW_FEATURES if f in data]
    missing = [f for f in FLOW_FEATURES if f not in data]
    if len(features) < 8:
        raise ValueError(f"Only {len(features)} usable features found; need at least 8. Missing: {missing}")
    X = pd.DataFrame({f: data[f] for f in features}).replace([np.inf, -np.inf], np.nan)
    y = df[label_col].fillna("Normal").map(normalize_label)
    ok = X.notna().all(axis=1)
    notes.append(f"Dropped {int((~ok).sum())} rows with missing/infinite feature values.")
    if missing:
        notes.append(f"Features not available in this dataset (not used): {', '.join(missing)}")
    return X[ok].clip(-1e12, 1e12), y[ok], features, schema, notes
