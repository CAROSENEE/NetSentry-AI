# NetSentry AI Firewall Policy Lab — বাংলা গাইড

এই feature-টি মূল NetSentry AI app-এর ভেতরে **Firewall Policy Lab** নামে যোগ হয়েছে। আগের NetSentry AI মূলত traffic analysis ও intrusion detection platform; এই lab ordered firewall rules দিয়ে synthetic packet allow/deny করে। Dashboard-এ প্রতিটি সিদ্ধান্তের কারণ দেখায়।

## ১. Firewall আর IDS-এর পার্থক্য

- **IDS (Intrusion Detection System)** traffic দেখে suspicious pattern খুঁজে alert দেয়। NetSentry AI-এর PCAP analyzer, detection rules আর ML pipeline এই কাজ করে.
- **Firewall** policy অনুযায়ী traffic pass বা block করার সিদ্ধান্ত নেয়.
- এই project-এর Firewall Policy Lab firewall-এর সিদ্ধান্ত simulate করে। Synthetic packet metadata দেওয়া হয়; live traffic capture বা computer-এর OS firewall rule পরিবর্তন করা হয় না.

এই পার্থক্য viva-তে পরিষ্কারভাবে বলবে। NetSentry AI-র আগের intrusion detection rules-কে firewall policy বলে দাবি করবে না.

## ২. Packet-এর field

| Field | অর্থ | উদাহরণ |
| --- | --- | --- |
| Source IP | packet পাঠানো host | `192.0.2.25` |
| Destination IP | packet-এর গন্তব্য | `198.51.100.20` |
| Protocol | transport/network protocol | TCP, UDP, ICMP |
| Source port | sender-side port | `51514` |
| Destination port | target service port | HTTPS `443` |
| Direction | firewall-এর দৃষ্টিতে যাতায়াত | INBOUND / OUTBOUND |
| Size | packet length metadata | `512` bytes |

TCP/UDP flow চেনার জন্য source IP, source port, destination IP, destination port আর protocol একসাথে মেলানো হয়। Demo-তে সব IP documentation range থেকে নেওয়া হয়েছে; real host-এ packet পাঠানো হয় না.

## ৩. Stateless ও stateful filtering

**Stateless** firewall প্রতিটি packet আলাদা করে বিচার করে; আগের request-এর কথা মনে রাখে না.

**Stateful** firewall অনুমোদিত connection-এর flow কিছু সময় মনে রাখে। NetSentry-তে কোনো TCP packet allow হলে তার flow tuple ৫ মিনিটের জন্য রাখা হয়। Reverse tuple-এ matching reply এলে, অন্য কোনো explicit policy rule আগে match না করলে, সেটি `Stateful session` হিসেবে allow হয়.

Demo-তে outbound HTTPS request-এর ঠিক পরের reverse-direction reply-টি দেখো। Request-এর source port reply-এর destination port হয়ে যায়.

## ৪. Rule engine কীভাবে সিদ্ধান্ত নেয়

প্রতিটি rule-এ priority, action, direction, protocol, source CIDR, destination CIDR ও destination port থাকে.

1. Enabled rules ছোট priority number থেকে বড় number-এ দেখা হয়.
2. প্রতিটি rule-এর সব শর্ত মিলে গেলে সেটিই first match.
3. First matching rule-এর ALLOW বা DENY action ফলাফল হয়.
4. কোনো rule না মিললে TCP reply flow table পরীক্ষা হয়.
5. Rule বা matching TCP reply না থাকলে default policy DENY.

অতএব priority গুরুত্বপূর্ণ। Broad allow rule কোনো specific deny rule-এর আগে থাকলে সেটি আগে match হয়ে যেতে পারে. Custom rule যোগের সময় priority এবং source/destination scope বুঝে দেবে.

## ৫. Starter policy

| Priority | Rule | সিদ্ধান্তের উদাহরণ |
| ---: | --- | --- |
| 10 | Block simulated threat host | `203.0.113.66` source deny |
| 20 | Block inbound SMB | TCP destination port 139/445 deny |
| 30 | Allow admin SSH | `192.0.2.0/24` থেকে `198.51.100.10:22` allow |
| 40 | Allow outbound web | example LAN থেকে TCP 80/443 allow |
| 50 | Allow outbound DNS | example LAN থেকে UDP 53 allow |
| — | Default deny | অন্য unmatched traffic deny |

এগুলো demonstration rules; কোনো production environment-এর ready-to-use policy নয়.

## ৬. Behavior signals

Firewall lab-এর alert checks সহজে ব্যাখ্যা করা যায় এমন fixed thresholds ব্যবহার করে:

- একই source থেকে ১০ সেকেন্ডে ৮ বা বেশি packet এলে burst-rate score কমপক্ষে ৭০.
- ৩০ সেকেন্ডে ৬ বা বেশি আলাদা destination port এলে port-sweep score কমপক্ষে ৮৫.
- Deny হওয়া packet-এর score কমপক্ষে ২৫.

এগুলো **trained machine learning নয়**; suspicious behavior review করার heuristic signal। Signal মানেই আক্রমণ প্রমাণিত নয়। Existing NetSentry AI-এর ML flow classifier আর এই policy simulator-এর heuristic আলাদা feature.

## ৭. Project structure

```text
backend/app/firewall/engine.py       packet, policy, TCP state, behavior checks
backend/app/api/firewall.py          authenticated per-user firewall API
backend/app/main.py                  firewall API router registration
frontend/src/pages/FirewallLab.jsx   policy dashboard and packet lab
frontend/src/services/api.js         firewall API calls
frontend/src/App.jsx                 /firewall route
frontend/src/layouts/AppLayout.jsx   sidebar entry
docs/FIREWALL_LAB_BN.md              এই বাংলা শেখার গাইড
reports/firewall_policy_lab.md      university project report draft
```

Policy, flow table ও events authenticated user অনুযায়ী process memory-তে থাকে। Backend restart হলে lab state reset হয়. JSON export দিয়ে snapshot download করা যায়. Writer role হলো admin/analyst; viewer read-only.

## ৮. App চালানো

Project root README-র install steps follow করো. Development-এ backend terminal-এ:

```powershell
cd backend
uvicorn app.main:app --reload --port 8000
```

দ্বিতীয় terminal-এ:

```powershell
cd frontend
npm run dev
```

Browser-এ Vite URL খোলো, account দিয়ে login করো, sidebar-এর **Firewall Policy Lab** page খোলো. Analyst/admin role দিয়ে packet inspect ও rule management করা যায়. Viewer state দেখতে পারে.

## ৯. Showcase demo sequence

1. **Run demo traffic** চাপো; synthetic packet গুলো একই lab policy engine দিয়ে evaluate হবে.
2. HTTPS request-এর `Allow outbound web` decision দেখাও.
3. তার reply-তে `Stateful session` দেখিয়ে TCP flow tracking বোঝাও.
4. Admin subnet-এর SSH allow আর অন্য subnet-এর SSH deny compare করো.
5. Inbound SMB আর threat-host deny দেখাও.
6. Traffic log-এ demo source-এর burst/port-sweep signal দেখাও.
7. Packet form-এ outbound TCP port 3389 inspect করে default deny ব্যাখ্যা করো.
8. Custom allow/deny rule যোগ করে matching packet দিয়ে priority effect দেখাও.
9. Export JSON করে rules, decisions, scores-এর snapshot দেখাও.

## ১০. viva প্রস্তুতি

**Firewall আর IDS-এর পার্থক্য কী?**

IDS traffic দেখে alert দেয়; firewall policy দিয়ে allow/deny decision দেয়. NetSentry AI-তে দুটো feature আলাদা page ও engine-এ আছে.

**Default deny কেন?**

Explicitly allowed নয় এমন traffic বন্ধ থাকে। এতে অজানা service accidentalভাবে allow হয় না; তবে rules-কে ঠিকভাবে সাজাতে হয়.

**Stateful table কী রাখে?**

অনুমোদিত TCP flow-এর source/destination address ও port, protocol এবং expiry time. Reverse tuple মিলে গেলে reply হিসেবে চেনে.

**Rule priority ভুল হলে কী হবে?**

আগে মেলা broad rule পরে থাকা specific rule-কে ছাপিয়ে যেতে পারে. তাই order এবং CIDR scope review দরকার.

**এটি কি AI firewall?**

না. Policy decision ordered rules চালায় এবং rate/port-sweep threshold signal দেখায়. এই feature-এ trained model নেই. Existing NetSentry ML আলাদা traffic classification pipeline.

**এটি কি real network protect করে?**

না. এটি synthetic packet metadata evaluate করে. Live packet enforcement আলাদা milestone হিসেবে isolated Linux VM-এ design ও test করতে হবে.

## ১১. সীমাবদ্ধতা ও পরের কাজ

- Firewall session state persistent database-এ রাখা হয় না.
- UDP connection state track করা হয় না.
- Fixed heuristic threshold-এর false positive/negative হতে পারে.
- Rule shadowing/conflict analysis নেই.
- Real `nftables`/Windows Firewall adapter নেই.

পরের milestone হিসেবে আগে rule conflict analysis, automated engine tests, persistence আর export/import যোগ করা যায়. Real enforcement চাইলে আলাদা isolated Linux VM ও virtual network-এ `nftables` adapter design করতে হবে এবং rollback path documentation রাখতে হবে.

