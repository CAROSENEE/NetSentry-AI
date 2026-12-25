# NetSentry AI — Firewall Policy Lab Report

## Project title

**NetSentry AI Firewall Policy Lab: An Explainable Stateful Firewall Simulator**

## Abstract

The NetSentry AI Firewall Policy Lab is an authenticated, browser-based educational simulator for learning ordered network firewall policies. A user submits synthetic packet metadata, and the policy engine applies source/destination CIDR, protocol, direction, and destination-port rules. The first matching rule decides the result; unmatched traffic is denied by default. Allowed TCP flows are kept in a short-lived state table so matching replies can be recognized. The system also presents transparent rate and port-sweep signals with the reason behind each score. Firewall lab state is scoped to the signed-in user and remains in server memory for the current process. The feature is integrated into the existing FastAPI and React application and does not capture or block live network traffic.

## Problem statement

Firewall outcomes depend on rule order, scope, and connection state. A final allow/deny value alone does not show why a packet matched a rule, why an unmatched packet was denied, or how an allowed TCP response was recognized. Students need a safe tool to experiment with these concepts and inspect each decision without changing firewall settings on their computer.

## Objectives

1. Model synthetic packets with addresses, ports, protocol, direction, and size.
2. Match packets against ordered allow/deny rules.
3. Use default deny when no explicit policy matches.
4. Recognize replies to allowed TCP flows for a limited time.
5. Record an event with the selected rule and an explanation.
6. Show transparent burst-rate and port-sweep signals.
7. Integrate the lab with the existing NetSentry AI authentication and React interface.

## Scope

### Included

- IPv4/IPv6 address validation and CIDR matching.
- TCP, UDP, and ICMP packet metadata.
- Inbound/outbound direction and priority-based policy rules.
- In-memory TCP flow tracking with a five-minute expiry.
- Per-user in-memory policy and event state.
- Explainable rule, default-deny, and stateful-session decisions.
- Explicit burst-rate and destination-port sweep heuristics.
- JSON export, demo traffic, custom rule management, and responsive UI.

### Excluded

- Live traffic capture or packet forwarding from the firewall lab.
- Operating-system firewall modifications.
- A trained ML model for firewall decisions.
- Durable storage of firewall rules, events, or flow state.
- Production firewall performance, multi-worker synchronization, or high availability.

## Requirements

### Functional

- Validate addresses, protocol, direction, ports, and packet size.
- Evaluate rules in ascending priority order and stop at the first full match.
- Deny traffic if no rule or matching TCP reply applies.
- Record matched rule, action, timestamp, score, and explanation.
- Allow analysts and administrators to add/remove custom rules and inspect packets.
- Let a viewer read lab state without changing it.
- Keep one in-memory lab instance per authenticated account.

### Non-functional

- Use the existing Python/FastAPI and React application structure.
- Preserve existing authentication and writer/viewer role checks.
- Use documentation IP ranges in bundled examples.
- Clearly label all firewall lab traffic as simulated.

## Architecture

```mermaid
flowchart LR
  UI[Firewall Policy Lab page] --> API[Authenticated FastAPI routes]
  API --> V[Packet/rule validation]
  V --> P[Priority ordered policy engine]
  P -->|TCP allow| F[Per-user flow table]
  P --> H[Explainable behavior checks]
  F --> E[Per-user event log and metrics]
  H --> E
  E --> UI
```

## Decision sequence

1. Validate and normalize packet inputs.
2. Sort enabled policy rules by priority and stable rule ID.
3. Apply the action from the first rule whose fields all match.
4. If no policy matches, check for the reverse tuple of an unexpired allowed TCP flow.
5. If neither matches, apply default deny.
6. Evaluate the source's recent packet rate and distinct destination ports.
7. Append the decision and explanation to the per-user in-memory event view.

## Starter policy

| Priority | Policy | Example effect |
| ---: | --- | --- |
| 10 | Block simulated threat host | Denies source `203.0.113.66/32` |
| 20 | Block inbound SMB | Denies inbound TCP ports 139 and 445 |
| 30 | Allow admin SSH | Allows `192.0.2.0/24` to example server `198.51.100.10:22` |
| 40 | Allow outbound web | Allows example LAN TCP ports 80 and 443 |
| 50 | Allow outbound DNS | Allows example LAN UDP port 53 |
| — | Default deny | Denies unmatched packets |

All sample addresses are documentation-only values. The app evaluates records in memory; it does not send them.

## Explainable behavior heuristics

- At least 8 packets from one source in 10 seconds: score at least 70.
- At least 6 distinct nonzero destination ports from one source in 30 seconds: score at least 85.
- A denied packet gets a score of at least 25.

These checks are fixed thresholds, not a trained classifier. A signal is an investigation hint and does not prove malicious activity. The existing NetSentry AI ML model remains a separate traffic-classification feature.

## Demonstration plan

1. Log in as an analyst and open Firewall Policy Lab.
2. Run demo traffic and show HTTPS allow plus its stateful reply.
3. Compare allowed admin SSH with denied SSH from another network.
4. Show SMB and threat-host deny decisions.
5. Explain burst and port-sweep signals in the traffic trace.
6. Inspect an unlisted service such as TCP/3389 and show default deny.
7. Add a custom rule and test a packet against its priority.
8. Export a JSON snapshot.

## Suggested presentation outline

1. Project motivation: make firewall decisions inspectable.
2. Firewall versus intrusion detection: show the separate roles in NetSentry AI.
3. Packet fields and L3/L4 rule scope.
4. Architecture: React page, authenticated API, policy engine, flow state, behavior signals.
5. First-match priority, stateful TCP reply, and default deny.
6. Demo results and explainable evidence.
7. Limitations and next steps: persistence, rule conflict analysis, tests, isolated VM adapter.

## Limitations and future work

Firewall lab state is in memory and clears when the backend restarts. UDP state is not tracked. Fixed thresholds may produce false positives or miss slow behavior. Rule shadowing and conflict analysis are not implemented. The lab does not enforce rules on the host or a real network. Future work can add SQLite persistence, import/export, automated engine tests, rule shadowing checks, then a separately reviewed `nftables` adapter inside an isolated Linux virtual network.

## Conclusion

The Firewall Policy Lab makes firewall policy behavior visible inside the existing NetSentry AI platform. It demonstrates ordered rules, default deny, TCP flow tracking, and readable behavior signals through synthetic records. It gives students a safe way to explain policy decisions while keeping firewall simulation separate from PCAP analysis and intrusion detection.
