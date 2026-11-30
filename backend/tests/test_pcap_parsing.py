import pytest

from app.network.pcap_parser import InvalidCapture, detect_format, parse_pcap
from tests.helpers import arp_pkt, icmp_pkt, scan_pcap_packets, tcp_pkt, udp_pkt, write_pcap, write_pcapng


def test_parse_pcap_and_pcapng(tmp_path):
    pk = scan_pcap_packets(10)
    for writer, fmt in ((write_pcap, "pcap"), (write_pcapng, "pcapng")):
        p = writer(tmp_path / f"t.{fmt}", pk)
        assert detect_format(p) == fmt
        res = parse_pcap(p, 1000, 30)
        assert len(res.records) == len(pk) and res.file_format == fmt and not res.truncated
        r = res.records[0]
        assert (r.src, r.dst, r.proto, r.dport) == ("192.0.2.100", "198.51.100.10", "TCP", 443) and r.flags == 0x02


def test_protocols_extracted(tmp_path):
    pk = [udp_pkt("192.0.2.1", "192.0.2.2", 5000, 53, 1.0), icmp_pkt("192.0.2.1", "192.0.2.2", 2.0), arp_pkt("192.0.2.9", "aa:bb:cc:dd:ee:01", 3.0),
          tcp_pkt("192.0.2.1", "192.0.2.2", 1, 22, "S", 4.0)]
    recs = parse_pcap(write_pcap(tmp_path / "m.pcap", pk), 100, 30).records
    assert [r.proto for r in recs] == ["UDP", "ICMP", "ARP", "TCP"]
    assert recs[2].mac == "aa:bb:cc:dd:ee:01" and recs[0].dport == 53


def test_packet_limit_truncates(tmp_path):
    p = write_pcap(tmp_path / "big.pcap", scan_pcap_packets(50))
    res = parse_pcap(p, 20, 30)
    assert res.truncated and len(res.records) == 20 and "limit" in res.truncated_reason.lower()


def test_rejects_non_capture_files(tmp_path):
    bad = tmp_path / "x.pcap"
    bad.write_bytes(b"MZ\x90\x00 this is an executable, not a capture" * 10)
    with pytest.raises(InvalidCapture):
        parse_pcap(bad, 100, 30)
    empty = tmp_path / "e.pcap"
    empty.write_bytes(b"")
    with pytest.raises(Exception):
        parse_pcap(empty, 100, 30)


def test_truncated_file_is_handled(tmp_path):
    p = write_pcap(tmp_path / "ok.pcap", scan_pcap_packets(30))
    data = p.read_bytes()
    p.write_bytes(data[: len(data) // 2 + 7])  # cut mid-packet
    res = parse_pcap(p, 1000, 30)
    assert 0 < len(res.records) < 33


def test_no_analysable_packets(tmp_path):
    from scapy.layers.l2 import Ether
    from scapy.packet import Raw
    p = write_pcap(tmp_path / "raw.pcap", [Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / Raw(b"nothing useful")])
    with pytest.raises(InvalidCapture):
        parse_pcap(p, 100, 30)
