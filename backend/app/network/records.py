from dataclasses import dataclass

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP",
    110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 587: "SMTP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5432: "PostgreSQL", 5900: "VNC",
    8080: "HTTP-alt", 8443: "HTTPS-alt",
}


@dataclass(slots=True)
class PacketRecord:
    """Compact per-packet metadata. No payload is ever kept."""
    ts: float
    src: str
    dst: str
    proto: str  # TCP | UDP | ICMP | ICMPv6 | ARP | OTHER
    sport: int
    dport: int
    length: int
    flags: int = 0
    mac: str = ""
    icmp_type: int = -1


def service_name(rec: PacketRecord) -> str:
    """Port-based service guess (NOT deep packet inspection)."""
    if rec.proto in ("TCP", "UDP"):
        return SERVICES.get(rec.dport) or SERVICES.get(rec.sport) or f"{rec.proto} other"
    return rec.proto
