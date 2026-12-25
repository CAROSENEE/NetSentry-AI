"""Explainable stateful firewall policy simulator.

This engine evaluates synthetic packet metadata only. It does not open sockets,
capture traffic, forward packets, or modify operating-system firewall rules.
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timezone
import ipaddress
import threading
import time
import uuid
from typing import Any


FLOW_TTL_SECONDS = 300
LOG_LIMIT = 250
MAX_RULES = 100
MAX_TRACKED_SOURCES = 4096
MAX_TRACKED_FLOWS = 10000
PROTOCOLS = {"TCP", "UDP", "ICMP"}
DIRECTIONS = {"INBOUND", "OUTBOUND"}
ACTIONS = {"ALLOW", "DENY"}


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _network(value: Any, label: str) -> str:
    text = str(value or "*").strip()
    if text.lower() in {"", "*", "any"}:
        return "*"
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError as exc:
        raise ValueError(f"{label} must be an IP address, CIDR range, or '*'.") from exc


def _ports(value: Any) -> str:
    text = str(value if value is not None else "*").strip().lower()
    if text in {"", "*", "any"}:
        return "*"
    result: list[str] = []
    for item in text.split(","):
        item = item.strip()
        if not item:
            continue
        if "-" in item:
            low_text, high_text = item.split("-", 1)
            if not low_text.isdigit() or not high_text.isdigit():
                raise ValueError("Ports must look like 443 or 8000-8100, separated by commas.")
            low, high = int(low_text), int(high_text)
            if not 1 <= low <= high <= 65535:
                raise ValueError("Port ranges must stay between 1 and 65535.")
            result.append(f"{low}-{high}")
        else:
            if not item.isdigit() or not 1 <= int(item) <= 65535:
                raise ValueError("Ports must be whole numbers between 1 and 65535.")
            result.append(str(int(item)))
    return ",".join(result) if result else "*"


def _port_matches(expression: str, port: int) -> bool:
    if expression == "*":
        return True
    for item in expression.split(","):
        if "-" in item:
            low, high = (int(value) for value in item.split("-", 1))
            if low <= port <= high:
                return True
        elif port == int(item):
            return True
    return False


def _rule(raw: dict[str, Any], *, system: bool = False) -> dict[str, Any]:
    name = str(raw.get("name", "")).strip()
    action = str(raw.get("action", "DENY")).upper().strip()
    direction = str(raw.get("direction", "ANY")).upper().strip()
    protocol = str(raw.get("protocol", "ANY")).upper().strip()
    if not name:
        raise ValueError("Give the rule a short name.")
    if action not in ACTIONS:
        raise ValueError("Action must be ALLOW or DENY.")
    if direction not in DIRECTIONS | {"ANY"}:
        raise ValueError("Direction must be inbound, outbound, or any.")
    if protocol not in PROTOCOLS | {"ANY"}:
        raise ValueError("Protocol must be TCP, UDP, ICMP, or any.")
    try:
        priority = int(raw.get("priority", 100))
    except (TypeError, ValueError) as exc:
        raise ValueError("Priority must be a whole number.") from exc
    if not 1 <= priority <= 9999:
        raise ValueError("Priority must be between 1 and 9999.")
    port_expression = _ports(raw.get("ports", "*"))
    if protocol == "ICMP" and port_expression != "*":
        raise ValueError("ICMP rules do not use TCP/UDP destination ports; use '*'.")
    return {
        "id": str(raw.get("id") or uuid.uuid4().hex[:8]),
        "name": name[:64],
        "action": action,
        "priority": priority,
        "direction": direction,
        "protocol": protocol,
        "source": _network(raw.get("source", "*"), "Source"),
        "destination": _network(raw.get("destination", "*"), "Destination"),
        "ports": port_expression,
        "enabled": bool(raw.get("enabled", True)),
        "description": str(raw.get("description", "")).strip()[:180],
        "system": system or bool(raw.get("system", False)),
    }


def _starter_rules() -> list[dict[str, Any]]:
    definitions = [
        {"id": "fw-threat", "name": "Block simulated threat host", "action": "DENY", "priority": 10,
         "source": "203.0.113.66/32", "description": "Reserved documentation IP used to demonstrate a threat block."},
        {"id": "fw-smb", "name": "Block inbound SMB", "action": "DENY", "priority": 20,
         "direction": "INBOUND", "protocol": "TCP", "ports": "139,445",
         "description": "Blocks common file-sharing ports at the example perimeter."},
        {"id": "fw-ssh", "name": "Allow admin SSH", "action": "ALLOW", "priority": 30,
         "direction": "INBOUND", "protocol": "TCP", "source": "192.0.2.0/24",
         "destination": "198.51.100.10/32", "ports": "22",
         "description": "Only the example admin subnet may reach the example server SSH port."},
        {"id": "fw-web", "name": "Allow outbound web", "action": "ALLOW", "priority": 40,
         "direction": "OUTBOUND", "protocol": "TCP", "source": "192.0.2.0/24", "ports": "80,443",
         "description": "Allows example LAN clients to start HTTP and HTTPS sessions."},
        {"id": "fw-dns", "name": "Allow outbound DNS", "action": "ALLOW", "priority": 50,
         "direction": "OUTBOUND", "protocol": "UDP", "source": "192.0.2.0/24", "ports": "53",
         "description": "Allows example LAN clients to query DNS over UDP."},
    ]
    return [_rule(item, system=True) for item in definitions]


class FirewallEngine:
    """Per-user in-memory policy, flow table, and audit view."""

    def __init__(self) -> None:
        self.rules = _starter_rules()
        self.events: deque[dict[str, Any]] = deque(maxlen=LOG_LIMIT)
        self.flows: dict[tuple[str, str, str, int, int], float] = {}
        self.source_events: dict[str, deque[tuple[float, int]]] = defaultdict(deque)
        self.total_inspected = 0
        self.total_allowed = 0
        self.total_denied = 0
        self.total_alerts = 0
        self.lock = threading.RLock()

    @staticmethod
    def _matches_network(expression: str, address: str) -> bool:
        if expression == "*":
            return True
        try:
            return ipaddress.ip_address(address) in ipaddress.ip_network(expression, strict=False)
        except ValueError:
            return False

    def _matches(self, rule: dict[str, Any], packet: dict[str, Any]) -> bool:
        return (
            rule["enabled"]
            and (rule["direction"] == "ANY" or rule["direction"] == packet["direction"])
            and (rule["protocol"] == "ANY" or rule["protocol"] == packet["protocol"])
            and self._matches_network(rule["source"], packet["source_ip"])
            and self._matches_network(rule["destination"], packet["destination_ip"])
            and (packet["protocol"] == "ICMP" or _port_matches(rule["ports"], packet["destination_port"]))
        )

    @staticmethod
    def _flow_key(packet: dict[str, Any]) -> tuple[str, str, str, int, int]:
        return (packet["source_ip"], packet["destination_ip"], packet["protocol"], packet["source_port"], packet["destination_port"])

    @staticmethod
    def _reverse_flow_key(packet: dict[str, Any]) -> tuple[str, str, str, int, int]:
        return (packet["destination_ip"], packet["source_ip"], packet["protocol"], packet["destination_port"], packet["source_port"])

    def _purge_flows(self, now: float) -> None:
        for key in [key for key, expiry in self.flows.items() if expiry <= now]:
            self.flows.pop(key, None)

    def _behavior_signal(self, packet: dict[str, Any], now: float) -> tuple[int, list[str]]:
        source = packet["source_ip"]
        if source not in self.source_events and len(self.source_events) >= MAX_TRACKED_SOURCES:
            oldest_source = min(self.source_events, key=lambda key: self.source_events[key][-1][0] if self.source_events[key] else now)
            self.source_events.pop(oldest_source, None)
        events = self.source_events[source]
        events.append((now, packet["destination_port"]))
        while events and now - events[0][0] > 30:
            events.popleft()
        count_10s = sum(1 for stamp, _ in events if now - stamp <= 10)
        ports_30s = {port for stamp, port in events if now - stamp <= 30 and port > 0}
        score = 0
        reasons: list[str] = []
        if count_10s >= 8:
            score = max(score, 70)
            reasons.append(f"Burst rate: {count_10s} packets from this source in 10 seconds")
        if len(ports_30s) >= 6:
            score = max(score, 85)
            reasons.append(f"Port sweep: {len(ports_30s)} destination ports in 30 seconds")
        return score, reasons

    @staticmethod
    def _packet(raw: dict[str, Any]) -> dict[str, Any]:
        try:
            source_ip = str(ipaddress.ip_address(str(raw.get("source_ip", "")).strip()))
            destination_ip = str(ipaddress.ip_address(str(raw.get("destination_ip", "")).strip()))
        except ValueError as exc:
            raise ValueError("Source and destination must be valid IPv4 or IPv6 addresses.") from exc
        protocol = str(raw.get("protocol", "TCP")).upper().strip()
        direction = str(raw.get("direction", "OUTBOUND")).upper().strip()
        if protocol not in PROTOCOLS:
            raise ValueError("Choose TCP, UDP, or ICMP.")
        if direction not in DIRECTIONS:
            raise ValueError("Choose inbound or outbound.")

        def number(name: str, default: int) -> int:
            try:
                value = int(raw.get(name, default))
            except (TypeError, ValueError) as exc:
                raise ValueError("Ports and packet size must be whole numbers.") from exc
            return value

        source_port = number("source_port", 51514)
        destination_port = number("destination_port", 443)
        size_bytes = number("size_bytes", 512)
        if protocol in {"TCP", "UDP"} and not (1 <= source_port <= 65535 and 1 <= destination_port <= 65535):
            raise ValueError("TCP and UDP ports must be between 1 and 65535.")
        if protocol == "ICMP":
            source_port = destination_port = 0
        if not 1 <= size_bytes <= 65535:
            raise ValueError("Packet size must be between 1 and 65535 bytes.")
        return {"source_ip": source_ip, "destination_ip": destination_ip, "protocol": protocol,
                "direction": direction, "source_port": source_port, "destination_port": destination_port,
                "size_bytes": size_bytes}

    def inspect(self, raw_packet: dict[str, Any]) -> dict[str, Any]:
        packet = self._packet(raw_packet)
        with self.lock:
            now = time.monotonic()
            self._purge_flows(now)
            score, reasons = self._behavior_signal(packet, now)
            match = next((item for item in sorted(self.rules, key=lambda rule: (rule["priority"], rule["id"]))
                          if self._matches(item, packet)), None)
            if match:
                action, rule_id, rule_name = match["action"], match["id"], match["name"]
                explanation = f"Matched rule {rule_name} (priority {match['priority']})."
            elif packet["protocol"] == "TCP" and self._reverse_flow_key(packet) in self.flows:
                action, rule_id, rule_name = "ALLOW", "stateful-session", "Stateful session"
                explanation = "Reply packet belongs to an allowed TCP session (stateful flow table)."
                self.flows[self._reverse_flow_key(packet)] = now + FLOW_TTL_SECONDS
            else:
                action, rule_id, rule_name = "DENY", "default-deny", "Default deny"
                explanation = "No enabled policy rule matched; default policy is deny."
            if action == "ALLOW" and packet["protocol"] == "TCP" and rule_id != "stateful-session":
                if len(self.flows) >= MAX_TRACKED_FLOWS and self._flow_key(packet) not in self.flows:
                    oldest_flow = min(self.flows, key=self.flows.get)
                    self.flows.pop(oldest_flow, None)
                self.flows[self._flow_key(packet)] = now + FLOW_TTL_SECONDS
            if action == "DENY":
                score = max(score, 25)
                reasons.append("Packet was denied by policy.")
            severity = "high" if score >= 80 else "watch" if score >= 50 else "normal"
            event = {"id": uuid.uuid4().hex[:10], "timestamp": _timestamp(), "packet": packet,
                     "action": action, "reason": explanation, "rule_id": rule_id, "rule_name": rule_name,
                     "anomaly_score": score, "severity": severity, "anomaly_reasons": reasons}
            self.events.appendleft(event)
            self.total_inspected += 1
            self.total_allowed += int(action == "ALLOW")
            self.total_denied += int(action == "DENY")
            self.total_alerts += int(severity != "normal")
            return event

    def add_rule(self, raw: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if len(self.rules) >= MAX_RULES:
                raise ValueError(f"A lab can contain at most {MAX_RULES} policy rules.")
            item = _rule(raw)
            if any(existing["id"] == item["id"] for existing in self.rules):
                raise ValueError("That rule ID already exists.")
            self.rules.append(item)
            self.rules.sort(key=lambda rule: (rule["priority"], rule["id"]))
            return item.copy()

    def remove_rule(self, rule_id: str) -> None:
        with self.lock:
            selected = next((item for item in self.rules if item["id"] == rule_id), None)
            if selected is None:
                raise KeyError("Rule not found.")
            if selected["system"]:
                raise ValueError("Starter rules cannot be deleted. Add a custom rule to change policy behavior.")
            self.rules.remove(selected)

    def run_demo(self) -> list[dict[str, Any]]:
        packets = [
            {"source_ip": "192.0.2.25", "destination_ip": "198.51.100.20", "protocol": "TCP", "direction": "OUTBOUND", "source_port": 51514, "destination_port": 443},
            {"source_ip": "198.51.100.20", "destination_ip": "192.0.2.25", "protocol": "TCP", "direction": "INBOUND", "source_port": 443, "destination_port": 51514},
            {"source_ip": "192.0.2.25", "destination_ip": "198.51.100.53", "protocol": "UDP", "direction": "OUTBOUND", "source_port": 51515, "destination_port": 53},
            {"source_ip": "192.0.2.42", "destination_ip": "198.51.100.10", "protocol": "TCP", "direction": "INBOUND", "source_port": 52002, "destination_port": 22},
            {"source_ip": "203.0.113.23", "destination_ip": "198.51.100.10", "protocol": "TCP", "direction": "INBOUND", "source_port": 52110, "destination_port": 22},
            {"source_ip": "203.0.113.42", "destination_ip": "198.51.100.10", "protocol": "TCP", "direction": "INBOUND", "source_port": 52111, "destination_port": 445},
            {"source_ip": "203.0.113.66", "destination_ip": "198.51.100.10", "protocol": "TCP", "direction": "INBOUND", "source_port": 52112, "destination_port": 443},
            {"source_ip": "192.0.2.25", "destination_ip": "198.51.100.20", "protocol": "TCP", "direction": "OUTBOUND", "source_port": 51520, "destination_port": 3389},
        ]
        for index, port in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 445]):
            packets.append({"source_ip": "203.0.113.77", "destination_ip": "198.51.100.10", "protocol": "TCP",
                            "direction": "INBOUND", "source_port": 53000 + index, "destination_port": port})
        return [self.inspect(packet) for packet in packets]

    def state(self) -> dict[str, Any]:
        with self.lock:
            logs = list(self.events)
            now = datetime.now(timezone.utc).timestamp()
            chart = []
            for age in reversed(range(12)):
                start, end = now - (age + 1) * 5, now - age * 5
                selected = [event for event in logs if start <= _epoch(event["timestamp"]) < end]
                chart.append({"label": f"-{age * 5}s" if age else "now",
                              "allow": sum(event["action"] == "ALLOW" for event in selected),
                              "deny": sum(event["action"] == "DENY" for event in selected)})
            self._purge_flows(time.monotonic())
            return {"mode": "simulation", "default_policy": "DENY",
                    "metrics": {"inspected": self.total_inspected, "allowed": self.total_allowed,
                                "blocked": self.total_denied, "alerts": self.total_alerts,
                                "active_flows": len(self.flows)},
                    "rules": [item.copy() for item in sorted(self.rules, key=lambda rule: (rule["priority"], rule["id"]))],
                    "logs": logs[:30], "chart": chart, "updated_at": _timestamp()}


def _epoch(value: str) -> float:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0
