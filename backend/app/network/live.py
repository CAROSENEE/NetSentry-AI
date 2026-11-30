"""Optional, passive, authorised live capture.

Disabled unless LIVE_CAPTURE_ENABLED=true AND the interface is in LIVE_ALLOWED_INTERFACES.
Requires root/Administrator and a capture driver (libpcap / Npcap). Packets are only listened to;
nothing is ever transmitted. Only metadata is kept (no payloads).
"""
import os

from app.core.config import get_settings
from app.network.pcap_parser import packet_to_record
from app.network.records import PacketRecord


class LiveCaptureError(RuntimeError):
    pass


def has_privileges() -> bool:
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def available_interfaces() -> list[str]:
    try:
        from scapy.arch import get_if_list
        return list(get_if_list())
    except Exception:
        return []


def capability() -> dict:
    s = get_settings()
    allowed = s.live_interfaces
    reasons = []
    if not s.live_capture_enabled:
        reasons.append("Live capture is disabled (set LIVE_CAPTURE_ENABLED=true in backend/.env to opt in).")
    if s.live_capture_enabled and not allowed:
        reasons.append("No interfaces are authorised (set LIVE_ALLOWED_INTERFACES).")
    priv = has_privileges()
    if s.live_capture_enabled and not priv:
        reasons.append("The backend is not running with capture privileges (root/Administrator).")
    present = available_interfaces()
    return {"enabled": s.live_capture_enabled, "privileged": priv, "allowed_interfaces": [i for i in allowed if not present or i in present],
            "max_seconds": s.max_live_seconds, "ready": s.live_capture_enabled and bool(allowed) and priv, "reasons": reasons}


def capture(interface: str, duration: int, max_packets: int) -> list[PacketRecord]:
    s = get_settings()
    if not s.live_capture_enabled:
        raise LiveCaptureError("Live capture is disabled on this server.")
    if interface not in s.live_interfaces:
        raise LiveCaptureError("That interface is not in the authorised list.")
    if not has_privileges():
        raise LiveCaptureError("Capture privileges are required (root/Administrator).")
    duration = min(duration, s.max_live_seconds)
    out: list[PacketRecord] = []

    def on_packet(pkt):
        r = packet_to_record(pkt)
        if r:
            out.append(r)

    try:
        from scapy.sendrecv import sniff
        sniff(iface=interface, prn=on_packet, store=False, timeout=duration, count=max_packets, promisc=False)
    except Exception as e:
        raise LiveCaptureError(f"Capture failed ({type(e).__name__}). Check the interface name and capture driver.") from e
    if not out:
        raise LiveCaptureError("No IP/ARP packets were captured in the time window.")
    return out
