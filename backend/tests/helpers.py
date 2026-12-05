"""Builders for real PCAP/PCAPNG files (synthetic packets written with Scapy) and PacketRecords."""
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapNgWriter, wrpcap

from app.network.records import ACK, SYN, PacketRecord


def eth(src="02:00:00:00:00:01", dst="02:00:00:00:00:02"):
    """Explicit MACs: without them Scapy would send a real ARP request to resolve the destination."""
    return Ether(src=src, dst=dst)

 

def tcp_pkt(src, dst, sport, dport, flags, t, size=0):
    p = eth() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags) / Raw(b"x" * size)
    p.time = t
    return p


def udp_pkt(src, dst, sport, dport, t, size=10):
    p = eth() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport) / Raw(b"u" * size)
    p.time = t
    return p


def icmp_pkt(src, dst, t, size=20):
    p = eth() / IP(src=src, dst=dst) / ICMP() / Raw(b"i" * size)
    p.time = t
    return p


def arp_pkt(ip, mac, t):
    p = eth(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=ip, hwsrc=mac, pdst="192.0.2.1")
    p.time = t
    return p


def write_pcap(path, pkts):
    wrpcap(str(path), pkts)
    return path


def write_pcapng(path, pkts):
    with PcapNgWriter(str(path)) as w:
        for p in pkts:
            w.write(p)
    return path


def scan_pcap_packets(n_ports=60, t0=1_700_000_000.0):
    """Background web session + a clear port scan."""
    pk = [tcp_pkt("192.0.2.100", "198.51.100.10", 50000, 443, "S", t0), tcp_pkt("198.51.100.10", "192.0.2.100", 443, 50000, "SA", t0 + 0.01),
          tcp_pkt("192.0.2.100", "198.51.100.10", 50000, 443, "A", t0 + 0.02)]
    pk += [tcp_pkt("203.0.113.50", "192.0.2.10", 40000, 1 + i * 3, "S", t0 + 1 + i * 0.05) for i in range(n_ports)]
    return pk


def rec(ts, src, dst, proto="TCP", sport=40000, dport=80, length=60, flags=SYN, **kw):
    return PacketRecord(ts, src, dst, proto, sport, dport, length, flags, **kw)


def background(n=120, t0=1000.0, seed=7):
    """Benign-looking, irregular web traffic with replies; should trigger no rule."""
    import random
    rnd = random.Random(seed)
    out = []
    for i in range(n):
        t = t0 + i * 0.5 + rnd.uniform(0, 1.5)
        c, s, sp = f"192.0.2.{100 + rnd.randint(0, 7)}", "198.51.100.10", 41000 + i
        out += [rec(t, c, s, sport=sp, dport=443, flags=SYN), rec(t + 0.01, s, c, sport=443, dport=sp, flags=SYN | ACK),
                rec(t + 0.02, c, s, sport=sp, dport=443, flags=ACK, length=900)]
    return out
