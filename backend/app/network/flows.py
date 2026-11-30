"""Bidirectional flow aggregation and flow-level feature computation (for the ML classifier)."""
import math
from dataclasses import dataclass, field

from app.network.records import ACK, FIN, PSH, RST, SYN, URG, PacketRecord

FLOW_IDLE_TIMEOUT = 120.0  # seconds of inactivity that end a flow

FLOW_FEATURES = [
    "dst_port", "duration", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "fwd_pkt_len_max", "fwd_pkt_len_min", "fwd_pkt_len_mean", "bwd_pkt_len_max", "bwd_pkt_len_min", "bwd_pkt_len_mean",
    "bytes_per_s", "packets_per_s", "iat_mean", "iat_std", "iat_max", "iat_min",
    "fin_flags", "syn_flags", "rst_flags", "psh_flags", "ack_flags", "urg_flags", "avg_packet_size",
]


@dataclass(slots=True)
class Flow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: str
    first_ts: float
    last_ts: float
    fwd_n: int = 0
    bwd_n: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_max: int = 0
    fwd_min: int = 1 << 30
    bwd_max: int = 0
    bwd_min: int = 1 << 30
    iat_n: int = 0
    iat_mean: float = 0.0
    iat_m2: float = 0.0
    iat_max: float = 0.0
    iat_min: float = 1e18
    flags: dict = field(default_factory=lambda: {FIN: 0, SYN: 0, RST: 0, PSH: 0, ACK: 0, URG: 0})

    def add(self, r: PacketRecord, forward: bool):
        if self.fwd_n + self.bwd_n > 0:
            d = max(r.ts - self.last_ts, 0.0)
            self.iat_n += 1
            delta = d - self.iat_mean
            self.iat_mean += delta / self.iat_n
            self.iat_m2 += delta * (d - self.iat_mean)
            self.iat_max, self.iat_min = max(self.iat_max, d), min(self.iat_min, d)
        self.last_ts = max(self.last_ts, r.ts)
        if forward:
            self.fwd_n += 1; self.fwd_bytes += r.length
            self.fwd_max, self.fwd_min = max(self.fwd_max, r.length), min(self.fwd_min, r.length)
        else:
            self.bwd_n += 1; self.bwd_bytes += r.length
            self.bwd_max, self.bwd_min = max(self.bwd_max, r.length), min(self.bwd_min, r.length)
        for bit in self.flags:
            if r.flags & bit:
                self.flags[bit] += 1

    def features(self) -> dict:
        dur = max(self.last_ts - self.first_ts, 0.0)
        n, total = self.fwd_n + self.bwd_n, self.fwd_bytes + self.bwd_bytes
        fmin = self.fwd_min if self.fwd_n else 0
        bmin = self.bwd_min if self.bwd_n else 0
        return {
            "dst_port": self.dport, "duration": dur, "fwd_packets": self.fwd_n, "bwd_packets": self.bwd_n,
            "fwd_bytes": self.fwd_bytes, "bwd_bytes": self.bwd_bytes,
            "fwd_pkt_len_max": self.fwd_max, "fwd_pkt_len_min": fmin, "fwd_pkt_len_mean": self.fwd_bytes / self.fwd_n if self.fwd_n else 0,
            "bwd_pkt_len_max": self.bwd_max, "bwd_pkt_len_min": bmin, "bwd_pkt_len_mean": self.bwd_bytes / self.bwd_n if self.bwd_n else 0,
            "bytes_per_s": total / dur if dur > 0 else 0.0, "packets_per_s": n / dur if dur > 0 else 0.0,
            "iat_mean": self.iat_mean if self.iat_n else 0.0,
            "iat_std": math.sqrt(self.iat_m2 / self.iat_n) if self.iat_n > 1 else 0.0,
            "iat_max": self.iat_max if self.iat_n else 0.0, "iat_min": self.iat_min if self.iat_n else 0.0,
            "fin_flags": self.flags[FIN], "syn_flags": self.flags[SYN], "rst_flags": self.flags[RST],
            "psh_flags": self.flags[PSH], "ack_flags": self.flags[ACK], "urg_flags": self.flags[URG],
            "avg_packet_size": total / n if n else 0.0,
        }


class FlowTable:
    """Aggregates TCP/UDP packets into bidirectional flows with bounded memory."""

    def __init__(self, max_flows: int = 100_000):
        self.max_flows = max_flows
        self.active: dict = {}
        self.done: list[Flow] = []
        self.dropped = 0

    def add(self, r: PacketRecord):
        if r.proto not in ("TCP", "UDP"):
            return
        a, b = (r.src, r.sport), (r.dst, r.dport)
        key = (a, b, r.proto) if a <= b else (b, a, r.proto)
        flow = self.active.get(key)
        if flow is not None and r.ts - flow.last_ts > FLOW_IDLE_TIMEOUT:
            self.done.append(flow)
            flow = None
        if flow is None:
            if len(self.active) + len(self.done) >= self.max_flows:
                self.dropped += 1
                return
            flow = Flow(r.src, r.dst, r.sport, r.dport, r.proto, r.ts, r.ts)
            self.active[key] = flow
        flow.add(r, forward=(r.src == flow.src and r.sport == flow.sport))

    def flows(self) -> list[Flow]:
        return self.done + list(self.active.values())
