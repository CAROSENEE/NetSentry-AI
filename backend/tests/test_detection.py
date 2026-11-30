from app.detection.rules import DetectionConfig, describe_rules, run_rules
from app.network.analyzer import analyze
from app.network.records import ACK, FIN, PSH, SYN, URG
from tests.helpers import background, rec

CFG = DetectionConfig()


def rules_hit(recs):
    return {d.rule_id: d for d in run_rules(recs, CFG)}


def test_benign_traffic_raises_nothing():
    assert run_rules(background(), CFG) == []


def test_port_scan_threshold_boundaries():
    base = lambda n, gap=0.1: [rec(1000 + i * gap, "203.0.113.5", "192.0.2.10", dport=1000 + i) for i in range(n)]
    assert "port_scan_vertical" not in rules_hit(base(19))
    d = rules_hit(base(20))["port_scan_vertical"]
    assert d.severity == "Medium" and d.evidence["distinct_ports"] == 20 and "20 distinct ports" in d.reason
    assert rules_hit(base(120))["port_scan_vertical"].severity == "High"
    assert rules_hit(base(600, 0.01))["port_scan_vertical"].severity == "Critical"


def test_slow_scan_outside_window_not_flagged():
    slow = [rec(1000 + i * 2.0, "203.0.113.5", "192.0.2.10", dport=1000 + i) for i in range(40)]  # 5 ports per 10s
    assert "port_scan_vertical" not in rules_hit(slow)


def test_host_sweep():
    sweep = [rec(1000 + i * 0.1, "203.0.113.5", f"192.0.2.{i + 1}", dport=445) for i in range(30)]
    d = rules_hit(sweep)["port_scan_horizontal"]
    assert d.category == "Port Scanning" and d.evidence["distinct_hosts"] == 30


def test_brute_force_on_ssh_and_not_on_web():
    ssh = [rec(1000 + i * 0.5, "203.0.113.7", "192.0.2.22", sport=40000 + i, dport=22) for i in range(30)]
    d = rules_hit(ssh)["brute_force_connections"]
    assert d.category == "Brute Force" and d.evidence["service"] == "SSH" and d.evidence["attempts"] == 30
    web = [rec(1000 + i * 0.5, "203.0.113.7", "192.0.2.22", sport=40000 + i, dport=443) for i in range(30)]
    assert "brute_force_connections" not in rules_hit(web)


def test_ddos_distributed_vs_single_source():
    dist = [rec(2000 + (i % 3) + i / 4000, f"203.0.113.{i % 50}", "192.0.2.80", sport=1024 + i, dport=80) for i in range(3 * 1200)]
    d = rules_hit(dist)["ddos_traffic_flood"]
    assert d.category == "DDoS / DoS" and "many sources" in d.reason and d.evidence["sources"] == 50 and d.match_src is None
    single = [rec(2000 + i / 1000, "203.0.113.9", "192.0.2.80", sport=1024 + i, dport=80) for i in range(2000)]
    s = rules_hit(single)["ddos_traffic_flood"]
    assert "few sources" in s.reason and s.match_src == "203.0.113.9"


def test_volume_anomaly_needs_baseline_and_ignores_ddos_windows():
    quiet = [rec(1000 + i, "192.0.2.1", "192.0.2.2", dport=443, length=1000, flags=ACK) for i in range(30)]
    spike = [rec(1015 + i / 100, "192.0.2.3", "192.0.2.4", dport=443, length=1500, flags=ACK) for i in range(300)]  # ~450KB in one second
    d = rules_hit(quiet + spike)["volume_anomaly"]
    assert d.category == "Abnormal Traffic Volume" and d.evidence["ratio_to_median"] > 10 and d.src == "192.0.2.3"
    assert "volume_anomaly" not in rules_hit(spike[:50])  # too little data for a baseline


def test_suspicious_port_and_beaconing():
    mal = [rec(1000 + i, "192.0.2.50", "203.0.113.99", dport=4444) for i in range(6)]
    d = rules_hit(mal)["suspicious_port"]
    assert d.severity == "Medium" and "Metasploit" in d.reason
    beacon = [rec(1000 + i * 30.0, "192.0.2.51", "203.0.113.98", dport=8443) for i in range(12)]
    b = rules_hit(beacon)["beaconing"]
    assert b.severity == "Low" and b.evidence["events"] == 12 and b.evidence["interval_variation_pct"] < 1
    jittery = [rec(1000 + i * 30.0 + (i % 4) * 9, "192.0.2.51", "203.0.113.98", dport=8443) for i in range(12)]
    assert "beaconing" not in rules_hit(jittery)
    ntp = [rec(1000 + i * 64.0, "192.0.2.51", "203.0.113.97", proto="UDP", dport=123, flags=0) for i in range(12)]
    assert "beaconing" not in rules_hit(ntp)  # periodic by design


def test_anomalies():
    recs = [rec(1, "203.0.113.1", "192.0.2.1", flags=0), rec(2, "203.0.113.1", "192.0.2.1", flags=FIN | PSH | URG),
            rec(3, "203.0.113.1", "192.0.2.1", flags=SYN | FIN),
            rec(4, "192.0.2.9", "192.0.2.1", proto="ARP", sport=0, dport=0, flags=0, mac="aa:aa:aa:aa:aa:01"),
            rec(5, "192.0.2.9", "192.0.2.1", proto="ARP", sport=0, dport=0, flags=0, mac="aa:aa:aa:aa:aa:02"),
            rec(6, "203.0.113.2", "192.0.2.1", proto="ICMP", sport=0, dport=0, length=1400, flags=0)]
    dets = [d for d in run_rules(recs, CFG) if d.category == "Network Anomaly"]
    assert {d.rule_id for d in dets} == {"tcp_flag_anomaly", "arp_conflict", "icmp_oversize"}
    assert sum(d.rule_id == "tcp_flag_anomaly" for d in dets) == 3


def test_every_detection_explains_itself():
    recs = background() + [rec(5000 + i * 0.05, "203.0.113.5", "192.0.2.10", dport=1 + i) for i in range(50)]
    for d in run_rules(recs, CFG):
        assert d.reason and d.evidence and d.severity in ("Critical", "High", "Medium", "Low") and d.rule_id


def test_attribution_counts_flagged_flows_only():
    scan = [rec(1000 + i * 0.05, "203.0.113.5", "192.0.2.10", dport=1 + i) for i in range(60)]
    res = analyze(background(30) + scan)
    assert res.attack == 60 and res.normal == 90 and res.suspicious == 0
    assert any(t["flagged"] for t in res.summary["timeline"])


def test_rule_catalogue_matches_detectors():
    ids = {r["id"] for r in describe_rules()}
    assert {"port_scan_vertical", "port_scan_horizontal", "brute_force_connections", "ddos_traffic_flood", "volume_anomaly",
            "suspicious_port", "beaconing", "tcp_flag_anomaly", "arp_conflict", "icmp_oversize"} == ids


def test_corrupt_timestamp_gaps_do_not_hang_or_crash():
    import time
    recs = [rec(0.0, "192.0.2.1", "192.0.2.2", dport=443), rec(1_700_000_000.0, "192.0.2.1", "192.0.2.2", dport=443)] + \
        [rec(1_700_000_000.0 + i, "192.0.2.3", "192.0.2.4", dport=443, length=1000, flags=ACK) for i in range(1, 20)]
    t0 = time.time()
    res = analyze(recs)
    assert time.time() - t0 < 5 and res.records_count == 21 and len(res.summary["timeline"]) <= 121
