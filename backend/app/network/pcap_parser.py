"""Safe PCAP/PCAPNG parsing.

Files are only read as data (headers are dissected with Scapy); nothing inside is executed.
Limits on packet count and wall-clock time keep resource use bounded.
"""
import time
from struct import error as struct_error
from dataclasses import dataclass, field
from pathlib import Path

from scapy.error import Scapy_Exception
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.utils import PcapReader

from app.network.records import PacketRecord

PCAP_MAGICS = {b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1"}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
ALLOWED_EXTENSIONS = (".pcap", ".pcapng", ".cap")


class InvalidCapture(ValueError):
    pass


@dataclass
class ParseResult:
    records: list = field(default_factory=list)
    packets_read: int = 0
    skipped: int = 0  # non-IP/ARP or malformed packets
    truncated: bool = False
    truncated_reason: str = ""
    file_format: str = ""


def detect_format(path: Path) -> str:
    with open(path, "rb") as f:
        magic = f.read(4)
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    raise InvalidCapture("File is not a valid PCAP or PCAPNG capture (unrecognised header).")


def packet_to_record(pkt) -> PacketRecord | None:
    try:
        ts = float(pkt.time)
        length = int(getattr(pkt, "wirelen", None) or len(pkt))
        if pkt.haslayer(ARP):
            a = pkt[ARP]
            return PacketRecord(ts, str(a.psrc), str(a.pdst), "ARP", 0, 0, length, mac=str(a.hwsrc).lower())
        if pkt.haslayer(IP):
            ip = pkt[IP]
            src, dst, nxt = ip.src, ip.dst, ip.proto
        elif pkt.haslayer(IPv6):
            ip = pkt[IPv6]
            src, dst, nxt = ip.src, ip.dst, ip.nh
        else:
            return None
        if pkt.haslayer(TCP):
            t = pkt[TCP]
            return PacketRecord(ts, src, dst, "TCP", int(t.sport), int(t.dport), length, int(t.flags) & 0x3F)
        if pkt.haslayer(UDP):
            u = pkt[UDP]
            return PacketRecord(ts, src, dst, "UDP", int(u.sport), int(u.dport), length)
        if pkt.haslayer(ICMP):
            return PacketRecord(ts, src, dst, "ICMP", 0, 0, length, icmp_type=int(pkt[ICMP].type))
        return PacketRecord(ts, src, dst, "ICMPv6" if nxt == 58 else "OTHER", 0, 0, length)
    except Exception:  # malformed packet: skip, never crash the analysis
        return None


def parse_pcap(path: Path, max_packets: int, timeout_s: float) -> ParseResult:
    fmt = detect_format(path)
    res = ParseResult(file_format=fmt)
    deadline = time.monotonic() + timeout_s
    try:
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                res.packets_read += 1
                rec = packet_to_record(pkt)
                if rec is None:
                    res.skipped += 1
                else:
                    res.records.append(rec)
                if res.packets_read >= max_packets:
                    res.truncated, res.truncated_reason = True, f"Packet limit reached ({max_packets:,}); remaining packets were not analysed."
                    break
                if res.packets_read % 500 == 0 and time.monotonic() > deadline:
                    res.truncated, res.truncated_reason = True, f"Processing time limit reached ({int(timeout_s)}s); remaining packets were not analysed."
                    break
    except (Scapy_Exception, OSError, EOFError, struct_error) as e:
        if not res.records:
            raise InvalidCapture(f"Could not read capture file: {type(e).__name__}") from e
        res.truncated, res.truncated_reason = True, "Capture file is corrupted or incomplete; analysed packets read before the error."
    if not res.records:
        raise InvalidCapture("The capture contains no IP or ARP packets that can be analysed.")
    return res

