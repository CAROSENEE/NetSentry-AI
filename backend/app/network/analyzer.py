"""Turns packet records into a full analysis (statistics + rule detections + optional ML detections)."""
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass

from app.core.config import get_settings
from app.detection.rules import Detection, DetectionConfig, run_rules
from app.ml.inference import ml_detections
from app.network.flows import FlowTable
from app.network.records import ACK, FIN, PSH, RST, SYN, URG, PacketRecord, service_name

SIZE_BINS = [(0, 64), (65, 128), (129, 256), (257, 512), (513, 1024), (1025, 1518), (1519, 10**9)]
BUCKET_CHOICES = [1, 2, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600, 86400]
_FLAG_NAMES = [(SYN, "SYN"), (ACK, "ACK"), (FIN, "FIN"), (RST, "RST"), (PSH, "PSH"), (URG, "URG")]


@dataclass
class AnalysisResult:
    records_count: int
    total_bytes: int
    start_ts: float
    end_ts: float
    normal: int
    suspicious: int
    attack: int
    summary: dict
    detections: list[Detection]
    engine: dict


def flags_str(f: int) -> str:
    return ",".join(n for bit, n in _FLAG_NAMES if f & bit)


def _attribute(records, dets):
    pair, src_l, dst_l = {}, {}, {}
    for d in dets:
        lvl = 2 if d.is_attack else 1
        if d.match_src and d.match_dst:
            pair[(d.match_src, d.match_dst)] = max(lvl, pair.get((d.match_src, d.match_dst), 0))
        elif d.match_src:
            src_l[d.match_src] = max(lvl, src_l.get(d.match_src, 0))
        elif d.match_dst:
            dst_l[d.match_dst] = max(lvl, dst_l.get(d.match_dst, 0))
    levels = []
    for r in records:
        lv = max(pair.get((r.src, r.dst), 0), pair.get((r.dst, r.src), 0), src_l.get(r.src, 0), src_l.get(r.dst, 0),
                 dst_l.get(r.dst, 0), dst_l.get(r.src, 0))
        levels.append(lv)
    return levels


def analyze(records: list[PacketRecord], cfg: DetectionConfig | None = None, use_ml: bool = True) -> AnalysisResult:
    records.sort(key=lambda r: r.ts)
    start, end = records[0].ts, records[-1].ts
    duration = max(end - start, 0.0)

    dets = run_rules(records, cfg)
    ft = FlowTable(get_settings().max_flows)
    for r in records:
        ft.add(r)
    flows = ft.flows()
    ml_dets, ml_info = ml_detections(flows) if use_ml else ([], {"ml": False, "ml_model": None, "ml_flows_classified": 0})
    dets = dets + ml_dets
    levels = _attribute(records, dets)
    attack, susp = levels.count(2), levels.count(1)

    sizes = [r.length for r in records]
    total_bytes = sum(sizes)
    protocols = Counter(r.proto for r in records)
    services = Counter(service_name(r) for r in records)
    src_pk, src_by, dst_pk, dst_by = Counter(), Counter(), Counter(), Counter()
    for r in records:
        src_pk[r.src] += 1; src_by[r.src] += r.length
        dst_pk[r.dst] += 1; dst_by[r.dst] += r.length

    width = next((b for b in BUCKET_CHOICES if duration / b <= 120), BUCKET_CHOICES[-1])
    tl = defaultdict(lambda: [0, 0, 0])
    for r, lv in zip(records, levels):
        k = int((r.ts - start) // width)
        c = tl[k]
        c[0] += 1; c[1] += r.length; c[2] += 1 if lv else 0
    timeline = [{"t": start + k * width, "packets": c[0], "bytes": c[1], "flagged": c[2]} for k, c in sorted(tl.items())]

    hist = [{"range": f"{lo}-{hi}" if hi < 10**8 else f">{lo - 1}", "count": sum(lo <= s <= hi for s in sizes)} for lo, hi in SIZE_BINS]
    summary = {
        "unique_hosts": len({r.src for r in records} | {r.dst for r in records}), "unique_flows": len(flows),
        "flows_dropped": ft.dropped, "bucket_seconds": width,
        "protocols": dict(protocols.most_common()), "services": dict(services.most_common(12)),
        "top_sources": [{"ip": ip, "packets": n, "bytes": src_by[ip]} for ip, n in src_pk.most_common(10)],
        "top_destinations": [{"ip": ip, "packets": n, "bytes": dst_by[ip]} for ip, n in dst_pk.most_common(10)],
        "packet_size": {"min": min(sizes), "max": max(sizes), "mean": round(statistics.fmean(sizes), 1), "median": statistics.median(sizes), "histogram": hist},
        "timeline": timeline,
        "packet_sample": [{"time": r.ts, "src": r.src, "dst": r.dst, "proto": r.proto, "sport": r.sport, "dport": r.dport,
                           "length": r.length, "flags": flags_str(r.flags)} for r in records[:100]],
        "attribution_note": "Suspicious/attack packet counts include all packets between hosts that a detection flagged (flow-level, not per-packet verdicts).",
    }
    engine = {"rules": True, **ml_info}
    return AnalysisResult(len(records), total_bytes, start, end, len(records) - attack - susp, susp, attack, summary, dets, engine)
