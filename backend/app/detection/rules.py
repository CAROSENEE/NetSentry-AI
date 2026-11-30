"""Transparent, threshold-based intrusion detection rules.

Every detection carries the numbers that triggered it, so analysts can see exactly why it fired.
These rules look at traffic *metadata only* and can produce false positives (e.g. vulnerability
scanners run by your own team, load tests, backup jobs) and false negatives (slow/low-and-slow attacks,
encrypted application-layer attacks). Thresholds are deliberately conservative defaults, not tuned
against a specific network.
"""
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from app.network.records import ACK, FIN, PSH, SERVICES, SYN, URG, PacketRecord

ATTACK_CATEGORIES = {"Port Scanning", "DDoS / DoS", "Brute Force", "Web Attack", "Botnet", "Other Attack"}
AUTH_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 110: "POP3", 143: "IMAP", 445: "SMB", 1433: "MSSQL", 3306: "MySQL",
              3389: "RDP", 5432: "PostgreSQL", 5900: "VNC"}
SUSPICIOUS_PORTS = {4444: "Metasploit default listener", 1337: "common backdoor/'elite' port", 31337: "Back Orifice / 'elite' port",
                    6667: "IRC (often used for botnet C2)", 6666: "IRC/backdoor range", 12345: "NetBus", 5555: "ADB / commonly abused"}
PERIODIC_BENIGN_PORTS = {53, 67, 68, 123, 137, 138, 161, 514, 1900, 5353, 5355}


@dataclass
class DetectionConfig:
    scan_window: float = 10.0
    scan_min_ports: int = 20
    scan_high_ports: int = 100
    scan_critical_ports: int = 500
    sweep_min_hosts: int = 20
    sweep_high_hosts: int = 100
    brute_window: float = 60.0
    brute_min_attempts: int = 15
    brute_high_attempts: int = 50
    brute_critical_attempts: int = 200
    ddos_pps: int = 500
    ddos_high_pps: int = 2000
    ddos_critical_pps: int = 5000
    ddos_min_sources: int = 10
    volume_min_buckets: int = 10
    volume_mad_k: float = 6.0
    volume_min_bytes_per_s: int = 50_000
    suspicious_port_medium: int = 5
    beacon_min_events: int = 8
    beacon_max_cv: float = 0.10
    beacon_min_interval: float = 1.0
    beacon_max_interval: float = 3600.0
    icmp_max_len: int = 1000


@dataclass
class Detection:
    rule_id: str
    category: str
    severity: str
    src: str
    dst: str
    protocol: str
    timestamp: float
    reason: str
    evidence: dict = field(default_factory=dict)
    match_src: str | None = None  # packet attribution: None = wildcard
    match_dst: str | None = None

    @property
    def is_attack(self) -> bool:
        return self.category in ATTACK_CATEGORIES


def _is_syn(r: PacketRecord) -> bool:
    return r.proto == "TCP" and bool(r.flags & SYN) and not (r.flags & ACK)


def _tier(value: float, medium: float, high: float, critical: float) -> str:
    return "Critical" if value >= critical else "High" if value >= high else "Medium"


def _max_distinct_window(events: list[tuple[float, object]], window: float):
    """events sorted by time -> (max distinct values in any window, window start time)."""
    counts: Counter = Counter()
    best, best_t, left = 0, events[0][0], 0
    for right, (t, v) in enumerate(events):
        counts[v] += 1
        while t - events[left][0] > window:
            lv = events[left][1]
            counts[lv] -= 1
            if counts[lv] == 0:
                del counts[lv]
            left += 1
        if len(counts) > best:
            best, best_t = len(counts), events[left][0]
    return best, best_t


def _max_count_window(times: list[float], window: float):
    best, best_t, left = 0, times[0], 0
    for right, t in enumerate(times):
        while t - times[left] > window:
            left += 1
        if right - left + 1 > best:
            best, best_t = right - left + 1, times[left]
    return best, best_t


# ---------------------------------------------------------------- individual rules
def detect_port_scans(recs, cfg):
    out = []
    vert, horiz = defaultdict(list), defaultdict(list)
    for r in recs:
        if _is_syn(r) or r.proto == "UDP":
            vert[(r.src, r.dst)].append((r.ts, (r.proto, r.dport)))
        if _is_syn(r):
            horiz[(r.src, r.dport)].append((r.ts, r.dst))
    for (src, dst), ev in vert.items():
        n, t0 = _max_distinct_window(ev, cfg.scan_window)
        if n >= cfg.scan_min_ports:
            out.append(Detection(
                "port_scan_vertical", "Port Scanning", _tier(n, cfg.scan_min_ports, cfg.scan_high_ports, cfg.scan_critical_ports),
                src, dst, "TCP/UDP", t0,
                f"{src} probed {n} distinct ports on {dst} within {cfg.scan_window:g} seconds (threshold {cfg.scan_min_ports}). "
                "Rapid sequential probing of many ports is typical of port scanning.",
                {"distinct_ports": n, "window_seconds": cfg.scan_window, "threshold": cfg.scan_min_ports}, src, dst))
    for (src, dport), ev in horiz.items():
        n, t0 = _max_distinct_window(ev, cfg.scan_window)
        if n >= cfg.sweep_min_hosts:
            out.append(Detection(
                "port_scan_horizontal", "Port Scanning", "High" if n >= cfg.sweep_high_hosts else "Medium",
                src, "multiple hosts", "TCP", t0,
                f"{src} sent connection attempts to port {dport} on {n} distinct hosts within {cfg.scan_window:g} seconds "
                f"(threshold {cfg.sweep_min_hosts}). This host-sweep pattern is typical of network scanning.",
                {"distinct_hosts": n, "port": dport, "window_seconds": cfg.scan_window, "threshold": cfg.sweep_min_hosts}, src, None))
    return out


def detect_brute_force(recs, cfg):
    out, groups = [], defaultdict(list)
    for r in recs:
        if _is_syn(r) and r.dport in AUTH_PORTS:
            groups[(r.src, r.dst, r.dport)].append(r.ts)
    for (src, dst, port), times in groups.items():
        n, t0 = _max_count_window(times, cfg.brute_window)
        if n >= cfg.brute_min_attempts:
            svc = AUTH_PORTS[port]
            out.append(Detection(
                "brute_force_connections", "Brute Force", _tier(n, cfg.brute_min_attempts, cfg.brute_high_attempts, cfg.brute_critical_attempts),
                src, dst, "TCP", t0,
                f"{src} opened {n} new connections to {svc} ({port}/tcp) on {dst} within {cfg.brute_window:g} seconds "
                f"(threshold {cfg.brute_min_attempts}). Repeated rapid logins attempts are consistent with credential guessing. "
                "Login failures are not visible in encrypted traffic, so this is a connection-rate heuristic.",
                {"attempts": n, "service": svc, "port": port, "window_seconds": cfg.brute_window, "threshold": cfg.brute_min_attempts}, src, dst))
    return out


def detect_ddos(recs, cfg):
    per = defaultdict(lambda: defaultdict(lambda: [0, Counter(), 0]))  # dst -> second -> [pkts, src counter, syn]
    for r in recs:
        b = per[r.dst][int(r.ts)]
        b[0] += 1
        b[1][r.src] += 1
        b[2] += _is_syn(r)
    out = []
    for dst, secs in per.items():
        flagged = sorted(s for s, (n, _, _) in secs.items() if n >= cfg.ddos_pps)
        if not flagged:
            continue
        runs, cur = [], [flagged[0]]
        for s in flagged[1:]:
            (cur.append(s) if s - cur[-1] <= 1 else (runs.append(cur), cur := [s]))
        runs.append(cur)
        for run in runs:
            peak_s = max(run, key=lambda s: secs[s][0])
            peak, srcs, syn = secs[peak_s]
            all_src = set().union(*(set(secs[s][1]) for s in run))
            total = sum(secs[s][0] for s in run)
            distributed = len(all_src) >= cfg.ddos_min_sources
            top_src = srcs.most_common(1)[0][0]
            kind = "DDoS-like (many sources)" if distributed else "DoS-like (few sources)"
            out.append(Detection(
                "ddos_traffic_flood", "DDoS / DoS", _tier(peak, cfg.ddos_pps, cfg.ddos_high_pps, cfg.ddos_critical_pps),
                top_src if not distributed else f"{len(all_src)} sources", dst, "TCP/UDP/ICMP", float(run[0]),
                f"{kind}: {dst} received a peak of {peak:,} packets/second for {len(run)}s ({total:,} packets) from {len(all_src)} source(s) "
                f"(threshold {cfg.ddos_pps} pps; {syn} SYN-only packets in the peak second). "
                "Flash crowds or load tests can look similar; confirm against expected traffic.",
                {"peak_pps": peak, "duration_seconds": len(run), "total_packets": total, "sources": len(all_src), "syn_only_in_peak": syn,
                 "window_start": float(run[0]), "window_end": float(run[-1] + 1), "threshold_pps": cfg.ddos_pps},
                None if distributed else top_src, dst))
    return out


def detect_volume_anomaly(recs, cfg, ddos_dets):
    buckets, by_pair = defaultdict(int), defaultdict(Counter)
    for r in recs:
        s = int(r.ts)
        buckets[s] += r.length
        by_pair[s][(r.src, r.dst)] += r.length
    if len(buckets) < cfg.volume_min_buckets:
        return []
    first, last = min(buckets), max(buckets)
    if last - first <= 100_000:  # include idle seconds in the baseline
        secs = list(range(first, last + 1))
    else:  # absurd timestamp gaps (corrupt/merged captures): baseline over active seconds only
        secs = sorted(buckets)
    series = [buckets.get(s, 0) for s in secs]
    med = statistics.median(series)
    mad = statistics.median(abs(v - med) for v in series)
    thr = max(med + cfg.volume_mad_k * 1.4826 * mad, med * 5 if mad == 0 else 0, cfg.volume_min_bytes_per_s)
    flagged = [s for s, v in zip(secs, series) if v > thr]
    if not flagged:
        return []
    out, runs, cur = [], [], [flagged[0]]
    for s in flagged[1:]:
        (cur.append(s) if s - cur[-1] <= 1 else (runs.append(cur), cur := [s]))
    runs.append(cur)
    for run in runs:
        peak_s = max(run, key=lambda s: buckets[s])
        if any(d.evidence["window_start"] <= peak_s < d.evidence["window_end"] for d in ddos_dets):
            continue  # already explained by a DDoS/DoS detection
        (src, dst), _ = by_pair[peak_s].most_common(1)[0]
        ratio = buckets[peak_s] / max(med, 1)
        out.append(Detection(
            "volume_anomaly", "Abnormal Traffic Volume", "High" if ratio >= 50 else "Medium" if ratio >= 10 else "Low",
            src, dst, "ALL", float(run[0]),
            f"Traffic volume peaked at {buckets[peak_s]:,} bytes/second, {ratio:.1f}x the capture median of {int(med):,} bytes/second "
            f"(adaptive threshold {int(thr):,}). Largest contributor: {src} -> {dst}. Bulk transfers and backups can cause legitimate spikes.",
            {"peak_bytes_per_s": buckets[peak_s], "median_bytes_per_s": int(med), "threshold_bytes_per_s": int(thr),
             "ratio_to_median": round(ratio, 1), "duration_seconds": len(run)}, src, dst))
    return out


def detect_suspicious_connections(recs, cfg):
    out, ports, periodic = [], defaultdict(list), defaultdict(list)
    for r in recs:
        if _is_syn(r) and r.dport in SUSPICIOUS_PORTS:
            ports[(r.src, r.dst, r.dport)].append(r.ts)
        if (_is_syn(r) or r.proto == "UDP") and r.dport not in PERIODIC_BENIGN_PORTS and r.sport not in PERIODIC_BENIGN_PORTS:
            periodic[(r.src, r.dst, r.dport, r.proto)].append(r.ts)
    for (src, dst, port), times in ports.items():
        out.append(Detection(
            "suspicious_port", "Suspicious Connection", "Medium" if len(times) >= cfg.suspicious_port_medium else "Low",
            src, dst, "TCP", min(times),
            f"{src} attempted {len(times)} connection(s) to {dst} on port {port}/tcp, commonly associated with {SUSPICIOUS_PORTS[port]}. "
            "Legitimate software can also use this port.",
            {"port": port, "attempts": len(times), "associated_with": SUSPICIOUS_PORTS[port]}, src, dst))
    for (src, dst, port, proto), times in periodic.items():
        if len(times) < cfg.beacon_min_events:
            continue
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.fmean(gaps)
        if not (cfg.beacon_min_interval <= mean <= cfg.beacon_max_interval) or mean == 0:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv <= cfg.beacon_max_cv:
            out.append(Detection(
                "beaconing", "Suspicious Connection", "Medium" if len(times) >= 20 else "Low", src, dst, proto, times[0],
                f"{src} contacted {dst}:{port}/{proto.lower()} {len(times)} times at very regular intervals (mean {mean:.1f}s, "
                f"variation {cv * 100:.1f}%, threshold {cfg.beacon_max_cv * 100:.0f}%). Regular check-ins can indicate beaconing to a "
                "control server, but monitoring agents, heartbeats and polling apps look the same. Low confidence.",
                {"events": len(times), "mean_interval_s": round(mean, 2), "interval_variation_pct": round(cv * 100, 2), "port": port}, src, dst))
    return out


def detect_anomalies(recs, cfg):
    out, flag_groups = [], defaultdict(list)
    arp_macs, arp_first = defaultdict(set), {}
    icmp_big = defaultdict(list)
    for r in recs:
        if r.proto == "TCP":
            f = r.flags
            kind = ("TCP NULL scan packet (no flags set)" if f == 0 else
                    "TCP XMAS packet (FIN+PSH+URG)" if f & (FIN | PSH | URG) == (FIN | PSH | URG) else
                    "TCP SYN+FIN packet (illegal flag combination)" if f & (SYN | FIN) == (SYN | FIN) else None)
            if kind:
                flag_groups[(r.src, r.dst, kind)].append(r.ts)
        elif r.proto == "ARP" and r.mac and r.mac != "00:00:00:00:00:00" and r.src != "0.0.0.0":
            arp_macs[r.src].add(r.mac)
            arp_first.setdefault(r.src, (r.ts, r.dst))
        elif r.proto == "ICMP" and r.length > cfg.icmp_max_len:
            icmp_big[(r.src, r.dst)].append(r.ts)
    for (src, dst, kind), ts in flag_groups.items():
        out.append(Detection("tcp_flag_anomaly", "Network Anomaly", "Medium", src, dst, "TCP", min(ts),
                             f"{len(ts)} {kind} from {src} to {dst}. Normal TCP stacks do not send this; it is used by scanning and evasion tools.",
                             {"packets": len(ts), "pattern": kind}, src, dst))
    for ip, macs in arp_macs.items():
        if len(macs) >= 2:
            ts, dst = arp_first[ip]
            out.append(Detection("arp_conflict", "Network Anomaly", "Medium", ip, dst, "ARP", ts,
                                 f"IP address {ip} was announced by {len(macs)} different MAC addresses ({', '.join(sorted(macs))}). "
                                 "This can indicate ARP spoofing, but also failover, DHCP changes or virtualization.",
                                 {"mac_addresses": sorted(macs)}, ip, None))
    for (src, dst), ts in icmp_big.items():
        out.append(Detection("icmp_oversize", "Network Anomaly", "Low", src, dst, "ICMP", min(ts),
                             f"{len(ts)} unusually large ICMP packets (> {cfg.icmp_max_len} bytes) from {src} to {dst}; "
                             "oversized ICMP is used for tunnelling or ping-based attacks.", {"packets": len(ts), "limit_bytes": cfg.icmp_max_len}, src, dst))
    return out


def run_rules(recs: list[PacketRecord], cfg: DetectionConfig | None = None) -> list[Detection]:
    cfg = cfg or DetectionConfig()
    if not recs:
        return []
    ddos = detect_ddos(recs, cfg)
    dets = detect_port_scans(recs, cfg) + detect_brute_force(recs, cfg) + ddos + detect_volume_anomaly(recs, cfg, ddos) \
        + detect_suspicious_connections(recs, cfg) + detect_anomalies(recs, cfg)
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    return sorted(dets, key=lambda d: (order[d.severity], d.timestamp))


def describe_rules(cfg: DetectionConfig | None = None) -> list[dict]:
    c = cfg or DetectionConfig()
    return [
        {"id": "port_scan_vertical", "category": "Port Scanning", "name": "Port scan (one host, many ports)",
         "logic": f"One source sends TCP SYN-only or UDP packets to >= {c.scan_min_ports} distinct ports of one destination within {c.scan_window:g}s.",
         "severity": f"Medium >= {c.scan_min_ports} ports, High >= {c.scan_high_ports}, Critical >= {c.scan_critical_ports}",
         "limits": "Authorised vulnerability scanners trigger this by design."},
        {"id": "port_scan_horizontal", "category": "Port Scanning", "name": "Host sweep (one port, many hosts)",
         "logic": f"One source sends SYN-only packets to the same port on >= {c.sweep_min_hosts} distinct hosts within {c.scan_window:g}s.",
         "severity": f"Medium >= {c.sweep_min_hosts} hosts, High >= {c.sweep_high_hosts}", "limits": "Network inventory tools look the same."},
        {"id": "brute_force_connections", "category": "Brute Force", "name": "Repeated login connections",
         "logic": f"One source opens >= {c.brute_min_attempts} new connections to the same authentication service ({', '.join(str(p) for p in AUTH_PORTS)}) within {c.brute_window:g}s.",
         "severity": f"Medium >= {c.brute_min_attempts}, High >= {c.brute_high_attempts}, Critical >= {c.brute_critical_attempts}",
         "limits": "Cannot see failed logins inside encrypted sessions; automation scripts can trigger it."},
        {"id": "ddos_traffic_flood", "category": "DDoS / DoS", "name": "Traffic flood against one destination",
         "logic": f"A destination receives >= {c.ddos_pps} packets in one second; 'DDoS-like' if >= {c.ddos_min_sources} sources, otherwise 'DoS-like'.",
         "severity": f"Medium >= {c.ddos_pps} pps, High >= {c.ddos_high_pps}, Critical >= {c.ddos_critical_pps}",
         "limits": "Load tests and flash crowds are indistinguishable by volume alone."},
        {"id": "volume_anomaly", "category": "Abnormal Traffic Volume", "name": "Bandwidth spike",
         "logic": f"Bytes/second exceeds median + {c.volume_mad_k:g} x robust spread (MAD) and {c.volume_min_bytes_per_s:,} B/s; needs >= {c.volume_min_buckets} seconds of data.",
         "severity": "Low < 10x median, Medium >= 10x, High >= 50x", "limits": "Backups and large downloads are legitimate spikes."},
        {"id": "suspicious_port", "category": "Suspicious Connection", "name": "Connection to commonly abused port",
         "logic": f"TCP SYN to one of: {', '.join(str(p) for p in SUSPICIOUS_PORTS)}.", "severity": f"Low, Medium >= {c.suspicious_port_medium} attempts",
         "limits": "Legitimate software may use these ports."},
        {"id": "beaconing", "category": "Suspicious Connection", "name": "Regular-interval check-ins (beaconing)",
         "logic": f">= {c.beacon_min_events} connections to the same destination:port with interval variation <= {c.beacon_max_cv * 100:.0f}% and mean interval {c.beacon_min_interval:g}-{c.beacon_max_interval:g}s (DNS/NTP/DHCP-style ports excluded).",
         "severity": "Low, Medium >= 20 events", "limits": "Monitoring agents and heartbeats are periodic too. Low confidence."},
        {"id": "tcp_flag_anomaly", "category": "Network Anomaly", "name": "Illegal TCP flag combinations",
         "logic": "TCP NULL (no flags), XMAS (FIN+PSH+URG) or SYN+FIN packets.", "severity": "Medium", "limits": "Rare broken stacks can emit these."},
        {"id": "arp_conflict", "category": "Network Anomaly", "name": "IP announced by multiple MAC addresses",
         "logic": "The same IP address appears in ARP packets from two or more different MAC addresses.", "severity": "Medium",
         "limits": "Failover pairs, DHCP changes and VMs cause false positives."},
        {"id": "icmp_oversize", "category": "Network Anomaly", "name": "Oversized ICMP packets",
         "logic": f"ICMP packets larger than {c.icmp_max_len} bytes.", "severity": "Low", "limits": "Path-MTU tests can be large."},
    ]
