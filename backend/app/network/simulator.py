"""Synthetic traffic generator for demos and tests.

Everything here is SIMULATED and uses RFC 5737 documentation addresses (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24). Results are always stored with source_type='simulated' and shown as such in the UI.
No packets are ever sent on a network.
"""
import random
import time

from app.network.records import ACK, FIN, PSH, RST, SYN, PacketRecord

SCENARIOS = ("normal", "port_scan", "ddos", "brute_force", "mixed")
CLIENTS = [f"192.0.2.{i}" for i in range(100, 130)]
SERVERS = [("198.51.100.10", 443), ("198.51.100.11", 80), ("198.51.100.53", 53)]


def _background(rng, t0, seconds=60, sessions=150):
    out = []
    for _ in range(sessions):
        c, (s, port) = rng.choice(CLIENTS), rng.choice(SERVERS)
        t, sp = t0 + rng.uniform(0, seconds - 3), rng.randint(40000, 60000)
        out += [PacketRecord(t, c, s, "TCP", sp, port, 74, SYN), PacketRecord(t + 0.02, s, c, "TCP", port, sp, 74, SYN | ACK),
                PacketRecord(t + 0.04, c, s, "TCP", sp, port, 66, ACK)]
        for k in range(rng.randint(2, 8)):
            out.append(PacketRecord(t + 0.1 + k * 0.05, c, s, "TCP", sp, port, rng.randint(100, 1400), PSH | ACK))
            out.append(PacketRecord(t + 0.12 + k * 0.05, s, c, "TCP", port, sp, rng.randint(100, 1500), ACK))
        out.append(PacketRecord(t + 0.7, c, s, "TCP", sp, port, 66, FIN | ACK))
    return out


def _port_scan(rng, t0):
    a, v = "203.0.113.50", "192.0.2.10"
    return [PacketRecord(t0 + 20 + i * 0.03, a, v, "TCP", 50000, 1 + i * 7, 60, SYN) for i in range(120)] + \
           [PacketRecord(t0 + 20.01 + i * 0.03, v, a, "TCP", 1 + i * 7, 50000, 54, RST | ACK) for i in range(0, 120, 3)]


def _ddos(rng, t0):
    srcs, v, out = [f"203.0.113.{i}" for i in range(100, 140)], "192.0.2.80", []
    for sec in range(5):
        for i in range(1500):
            out.append(PacketRecord(t0 + 30 + sec + i / 1500, rng.choice(srcs), v, "TCP", rng.randint(1024, 65000), 80, 60, SYN))
    return out


def _brute_force(rng, t0):
    a, v, out = "203.0.113.77", "192.0.2.22", []
    for i in range(120):
        t, sp = t0 + 10 + i * 0.35, 40000 + i
        out += [PacketRecord(t, a, v, "TCP", sp, 22, 74, SYN), PacketRecord(t + 0.01, v, a, "TCP", 22, sp, 74, SYN | ACK),
                PacketRecord(t + 0.2, a, v, "TCP", sp, 22, 66, RST | ACK)]
    return out


def generate(scenario: str, seed: int = 1234) -> list[PacketRecord]:
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario}")
    rng, t0 = random.Random(seed), time.time() - 120
    recs = _background(rng, t0)
    if scenario in ("port_scan", "mixed"):
        recs += _port_scan(rng, t0)
    if scenario in ("ddos", "mixed"):
        recs += _ddos(rng, t0)
    if scenario in ("brute_force", "mixed"):
        recs += _brute_force(rng, t0)
    return recs
