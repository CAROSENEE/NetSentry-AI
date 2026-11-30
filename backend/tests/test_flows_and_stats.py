from app.network.analyzer import analyze
from app.network.flows import FLOW_FEATURES, FlowTable
from app.network.records import ACK, FIN, PSH, SYN
from tests.helpers import background, rec


def test_flow_features_for_one_session():
    ft = FlowTable()
    for r in [rec(10.0, "192.0.2.1", "192.0.2.2", sport=5000, dport=80, length=74, flags=SYN),
              rec(10.1, "192.0.2.2", "192.0.2.1", sport=80, dport=5000, length=74, flags=SYN | ACK),
              rec(10.2, "192.0.2.1", "192.0.2.2", sport=5000, dport=80, length=500, flags=PSH | ACK),
              rec(10.5, "192.0.2.1", "192.0.2.2", sport=5000, dport=80, length=66, flags=FIN | ACK)]:
        ft.add(r)
    (flow,) = ft.flows()
    f = flow.features()
    assert set(f) == set(FLOW_FEATURES)
    assert (f["fwd_packets"], f["bwd_packets"], f["dst_port"]) == (3, 1, 80)
    assert f["fwd_bytes"] == 640 and f["bwd_bytes"] == 74 and abs(f["duration"] - 0.5) < 1e-9
    assert f["syn_flags"] == 2 and f["fin_flags"] == 1 and f["psh_flags"] == 1
    assert f["fwd_pkt_len_max"] == 500 and f["fwd_pkt_len_min"] == 66
    assert abs(f["iat_mean"] - 0.5 / 3) < 1e-9 and f["packets_per_s"] == 8.0


def test_idle_timeout_splits_flows_and_cap_drops():
    ft = FlowTable()
    ft.add(rec(0, "a", "b", sport=1, dport=2))
    ft.add(rec(500, "a", "b", sport=1, dport=2))
    assert len(ft.flows()) == 2
    small = FlowTable(max_flows=1)
    small.add(rec(0, "a", "b", sport=1, dport=2)); small.add(rec(0, "c", "d", sport=1, dport=2))
    assert len(small.flows()) == 1 and small.dropped == 1


def test_analysis_statistics():
    res = analyze(background(40))
    s = res.summary
    assert res.records_count == 120 and s["protocols"] == {"TCP": 120} and s["services"]["HTTPS"] == 120
    assert s["packet_size"]["min"] == 60 and s["packet_size"]["max"] == 900
    assert sum(h["count"] for h in s["packet_size"]["histogram"]) == 120
    assert s["top_destinations"][0]["ip"] == "198.51.100.10" and s["unique_flows"] == 40
    assert sum(t["packets"] for t in s["timeline"]) == 120 and len(s["packet_sample"]) == 100
    assert res.normal + res.suspicious + res.attack == 120 and res.detections == []
