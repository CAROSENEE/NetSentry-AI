import io

import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import hash_password, verify_password
from app.database.session import SessionLocal
from app.models.models import Alert, Analysis, SystemLog, User
from tests.conftest import make_user
from tests.helpers import scan_pcap_packets, write_pcap, write_pcapng


def upload(client, headers, path, name=None):
    with open(path, "rb") as f:
        return client.post("/api/analyses/pcap", files={"file": (name or path.name, f, "application/octet-stream")}, headers=headers)


@pytest.fixture
def scan_pcap(tmp_path):
    return write_pcap(tmp_path / "scan.pcap", scan_pcap_packets(60))


# ------------------------------------------------------------------ auth
def test_health_reports_rule_based(client):
    assert client.get("/api/health").json() == {"status": "ok", "detection": "rule-based"}


def test_register_login_me_and_default_role(client):
    r = client.post("/api/auth/register", json={"email": "bob@test.com", "username": "bobby", "password": "Secret123"})
    assert r.status_code == 201 and r.json()["user"]["role"] == "analyst" and "password" not in r.text
    login = client.post("/api/auth/login", json={"email": "bob@test.com", "password": "Secret123"})
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {login.json()['access_token']}"})
    assert me.json()["username"] == "bobby"


def test_register_validation_duplicates_and_login_failures(client):
    ok = {"email": "v@test.com", "username": "validuser", "password": "Secret123"}
    assert client.post("/api/auth/register", json={**ok, "username": "ab"}).status_code == 422
    assert client.post("/api/auth/register", json={**ok, "password": "short"}).status_code == 422
    assert client.post("/api/auth/register", json={**ok, "password": "onlyletters"}).status_code == 422
    assert client.post("/api/auth/register", json={"email": "BOB@test.com", "username": "x1x1", "password": "Secret123"}).status_code == 409
    assert client.post("/api/auth/login", json={"email": "bob@test.com", "password": "nope"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "ghost@test.com", "password": "Secret123"}).status_code == 401


def test_protected_routes_and_rate_limit(client):
    for path in ["/api/auth/me", "/api/analyses", "/api/alerts", "/api/dashboard/summary", "/api/monitor/status", "/api/admin/users"]:
        assert client.get(path).status_code == 401
    assert client.get("/api/alerts", headers={"Authorization": "Bearer garbage"}).status_code == 401
    codes = [client.post("/api/auth/login", json={"email": "z@test.com", "password": "bad"}).status_code for _ in range(12)]
    assert 429 in codes


def test_password_hashing():
    h = hash_password("Secret123")
    assert h != "Secret123" and verify_password("Secret123", h) and not verify_password("nope", h)


# ------------------------------------------------------------------ pcap upload & analysis
def test_upload_pcap_end_to_end(client, auth, scan_pcap):
    r = upload(client, auth, scan_pcap)
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["source_type"] == "pcap" and a["total_packets"] == 63 and a["alert_count"] >= 1 and a["engine"]["ml"] is False
    assert len(a["sha256"]) == 64 and a["summary"]["protocols"] == {"TCP": 63} and a["summary"]["capture"]["format"] == "pcap"
    assert a["attack_packets"] >= 60 and a["normal_packets"] == 3
    alerts = client.get(f"/api/alerts?analysis_id={a['id']}", headers=auth).json()
    al = alerts["items"][0]
    assert al["event_id"].startswith("EVT-") and al["category"] == "Port Scanning" and al["src_ip"] == "203.0.113.50"
    assert al["status"] == "New" and al["detection_method"] == "rule" and al["source_type"] == "pcap" and "distinct ports" in al["reason"]
    assert client.get(f"/api/analyses/{a['id']}", headers=auth).json()["title"] == "scan.pcap"


def test_upload_pcapng(client, auth, tmp_path):
    r = upload(client, auth, write_pcapng(tmp_path / "s.pcapng", scan_pcap_packets(40)))
    assert r.status_code == 201 and r.json()["summary"]["capture"]["format"] == "pcapng"


def test_upload_validation(client, auth, tmp_path):
    exe = tmp_path / "evil.pcap"; exe.write_bytes(b"MZ" + b"\x00" * 200)
    assert upload(client, auth, exe).status_code == 422                                   # bad magic bytes
    txt = tmp_path / "notes.txt"; txt.write_bytes(b"hello")
    assert upload(client, auth, txt).status_code == 415                                   # bad extension
    empty = tmp_path / "e.pcap"; empty.write_bytes(b"")
    assert upload(client, auth, empty).status_code == 422
    big = tmp_path / "big.pcap"; big.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * (2 * 1024 * 1024))
    assert upload(client, auth, big).status_code == 413                                   # over MAX_UPLOAD_MB=1
    r = client.post("/api/analyses/pcap", headers=auth)
    assert r.status_code == 422                                                           # no file at all
    sneaky = upload(client, auth, exe, name="../../etc/passwd.pcap")
    assert sneaky.status_code == 422                                                      # path is sanitised, still rejected on content


def test_filename_is_sanitised(client, auth, scan_pcap):
    r = upload(client, auth, scan_pcap, name="../../tmp/<b>x</b>.pcap")
    assert r.status_code == 201 and "/" not in r.json()["title"] and "<" not in r.json()["title"]


def test_uploaded_files_are_not_kept(client, auth, scan_pcap):
    import glob, tempfile
    before = set(glob.glob(f"{tempfile.gettempdir()}/netsentry_*"))
    upload(client, auth, scan_pcap)
    assert set(glob.glob(f"{tempfile.gettempdir()}/netsentry_*")) == before


def test_packet_limit_reported(client, auth, tmp_path):
    r = upload(client, auth, write_pcap(tmp_path / "many.pcap", scan_pcap_packets(60)))
    assert r.json()["summary"]["capture"]["truncated"] is False
    from app.network.pcap_parser import parse_pcap
    assert parse_pcap(tmp_path / "many.pcap", 10, 30).truncated


def test_analysis_privacy_between_users(client, auth, scan_pcap):
    aid = upload(client, auth, scan_pcap).json()["id"]
    other, _ = make_user(client, "mallory")
    assert client.get(f"/api/analyses/{aid}", headers=other).status_code == 404
    assert client.delete(f"/api/analyses/{aid}", headers=other).status_code == 404
    assert client.get(f"/api/analyses/{aid}/report", headers=other).status_code == 404
    assert client.get("/api/alerts", headers=other).json()["total"] == 0


# ------------------------------------------------------------------ simulation (always labelled)
@pytest.mark.parametrize("scenario,category", [("port_scan", "Port Scanning"), ("ddos", "DDoS / DoS"), ("brute_force", "Brute Force")])
def test_simulated_scenarios_are_labelled_and_detected(client, auth, scenario, category):
    r = client.post("/api/analyses/simulate", json={"scenario": scenario}, headers=auth)
    assert r.status_code == 201
    a = r.json()
    assert a["source_type"] == "simulated" and a["title"].startswith("Simulated") and "SIMULATED" in a["summary"]["source_label"]
    items = client.get(f"/api/alerts?analysis_id={a['id']}", headers=auth).json()["items"]
    assert items and all(i["source_type"] == "simulated" for i in items) and category in {i["category"] for i in items}


def test_simulated_normal_traffic_has_no_alerts_and_bad_scenario_rejected(client, auth):
    a = client.post("/api/analyses/simulate", json={"scenario": "normal"}, headers=auth).json()
    assert a["alert_count"] == 0 and a["attack_packets"] == 0
    assert client.post("/api/analyses/simulate", json={"scenario": "nuke"}, headers=auth).status_code == 422


# ------------------------------------------------------------------ alerts
def test_alert_filters_and_status_management(client, auth):
    a = client.post("/api/analyses/simulate", json={"scenario": "mixed"}, headers=auth).json()
    allr = client.get(f"/api/alerts?analysis_id={a['id']}", headers=auth).json()
    assert allr["total"] == a["alert_count"] >= 3
    sev = [i["severity"] for i in allr["items"]]
    assert sev == sorted(sev, key=["Critical", "High", "Medium", "Low"].index)             # most severe first
    assert all(i["severity"] == "High" for i in client.get("/api/alerts?severity=High", headers=auth).json()["items"])
    assert client.get("/api/alerts?category=Brute Force", headers=auth).json()["total"] >= 1
    assert client.get("/api/alerts?search=203.0.113.77", headers=auth).json()["total"] >= 1
    assert client.get("/api/alerts?severity=Bogus", headers=auth).status_code == 422
    first = allr["items"][0]
    for st in ("Investigating", "Resolved", "False Positive"):
        r = client.patch(f"/api/alerts/{first['id']}", json={"status": st}, headers=auth)
        assert r.status_code == 200 and r.json()["status"] == st
    assert client.patch(f"/api/alerts/{first['id']}", json={"status": "Deleted"}, headers=auth).status_code == 422
    assert client.get(f"/api/alerts?status=False Positive&analysis_id={a['id']}", headers=auth).json()["total"] == 1


def test_search_is_injection_safe(client, auth):
    r = client.get("/api/alerts", params={"search": "' OR 1=1; DROP TABLE alerts;--"}, headers=auth)
    assert r.status_code == 200 and r.json()["total"] == 0
    assert client.get("/api/alerts", headers=auth).status_code == 200


# ------------------------------------------------------------------ RBAC
def test_viewer_is_read_only_and_roles_are_enforced(client, auth, admin):
    h, uid = make_user(client, "vera")
    assert client.patch(f"/api/admin/users/{uid}/role", json={"role": "viewer"}, headers=h).status_code == 403   # not an admin
    assert client.patch(f"/api/admin/users/{uid}/role", json={"role": "viewer"}, headers=admin).json()["role"] == "viewer"
    assert client.post("/api/analyses/simulate", json={"scenario": "normal"}, headers=h).status_code == 403
    assert client.get("/api/analyses", headers=h).status_code == 200 and client.get("/api/dashboard/summary", headers=h).status_code == 200
    aid = client.post("/api/analyses/simulate", json={"scenario": "port_scan"}, headers=auth).json()["id"]
    assert client.delete(f"/api/analyses/{aid}", headers=h).status_code == 403
    assert client.patch(f"/api/admin/users/{uid}/role", json={"role": "superuser"}, headers=admin).status_code == 422


def test_admin_endpoints_require_admin(client, auth, admin):
    for p in ["/api/admin/stats", "/api/admin/users", "/api/admin/analyses", "/api/admin/alerts", "/api/admin/logs"]:
        assert client.get(p).status_code == 401 and client.get(p, headers=auth).status_code == 403 and client.get(p, headers=admin).status_code == 200


def test_admin_cannot_demote_self_and_can_disable_users(client, admin):
    users = client.get("/api/admin/users", headers=admin).json()
    me = next(u for u in users if u["role"] == "admin")
    assert client.patch(f"/api/admin/users/{me['id']}/role", json={"role": "viewer"}, headers=admin).status_code == 400
    assert client.patch(f"/api/admin/users/{me['id']}/active", params={"active": False}, headers=admin).status_code == 400
    assert all("password" not in u and "password_hash" not in u for u in users)
    _, uid = make_user(client, "dave")
    assert client.patch(f"/api/admin/users/{uid}/active", params={"active": False}, headers=admin).json()["is_active"] is False
    assert client.post("/api/auth/login", json={"email": "dave@test.com", "password": "Passw0rd123"}).status_code == 401


def test_admin_sees_platform_wide_data_and_logs(client, auth, admin):
    client.post("/api/analyses/simulate", json={"scenario": "ddos"}, headers=auth)
    st = client.get("/api/admin/stats", headers=admin).json()
    assert st["total_users"] >= 2 and st["analyses"] >= 1 and st["analyses_by_source"].get("simulated", 0) >= 1 and "analyst" in st["users_by_role"]
    assert {"username", "event_id"} <= set(client.get("/api/admin/alerts", headers=admin).json()[0])
    assert client.get("/api/admin/analyses", headers=admin).json()[0]["username"]
    logs = client.get("/api/admin/logs", headers=admin).json()
    text = " ".join(f"{l['action']} {l['detail']}" for l in logs)
    assert "simulation" in text and "Passw0rd123" not in text and "Secret123" not in text and "Bearer" not in text   # no secrets in logs


# ------------------------------------------------------------------ dashboard, detection, reports
def test_dashboard_numbers_add_up(client):
    h, _ = make_user(client, "erin")
    client.post("/api/analyses/simulate", json={"scenario": "mixed"}, headers=h)
    client.post("/api/analyses/simulate", json={"scenario": "normal"}, headers=h)
    s = client.get("/api/dashboard/summary", headers=h).json()
    assert s["analyses"] == 2 and s["total_packets"] == s["normal_packets"] + s["suspicious_packets"] + s["attack_packets"]
    assert s["total_alerts"] == sum(s["by_category"].values()) == sum(s["by_severity"].values()) and s["detected_attacks"] >= 3
    assert s["protocols"]["TCP"] == s["total_packets"] and len(s["daily"]) == 14 and s["latest"]["timeline"] and len(s["recent_alerts"]) <= 8
    only_real = client.get("/api/dashboard/summary?source_type=pcap", headers=h).json()
    assert only_real["analyses"] == 0 and only_real["total_alerts"] == 0


def test_detection_overview_lists_rules_and_engine(client, auth):
    d = client.get("/api/detection/overview", headers=auth).json()
    assert len(d["rules"]) == 10 and d["engine"]["ml_available"] is False and "rule-based" in d["engine"]["detection_mode"]
    assert all({"id", "logic", "severity", "limits"} <= set(r) for r in d["rules"])


def test_pdf_reports(client, auth, scan_pcap):
    aid = upload(client, auth, scan_pcap).json()["id"]
    r = client.get(f"/api/analyses/{aid}/report", headers=auth)
    assert r.status_code == 200 and r.content[:5] == b"%PDF-" and r.headers["content-type"] == "application/pdf"
    sim = client.post("/api/analyses/simulate", json={"scenario": "mixed"}, headers=auth).json()["id"]
    assert client.get(f"/api/analyses/{sim}/report", headers=auth).content[:5] == b"%PDF-"
    s = client.get("/api/reports/summary", headers=auth)
    assert s.status_code == 200 and s.content[:5] == b"%PDF-"


def test_delete_analysis_removes_alerts(client, auth):
    aid = client.post("/api/analyses/simulate", json={"scenario": "port_scan"}, headers=auth).json()["id"]
    assert client.get(f"/api/alerts?analysis_id={aid}", headers=auth).json()["total"] >= 1
    assert client.delete(f"/api/analyses/{aid}", headers=auth).status_code == 204
    assert client.get(f"/api/analyses/{aid}", headers=auth).status_code == 404
    assert client.get(f"/api/alerts?analysis_id={aid}", headers=auth).json()["total"] == 0


# ------------------------------------------------------------------ live monitoring (opt-in, admin only)
LIVE = {"interface": "eth0", "duration_seconds": 3, "max_packets": 100, "authorized": True}


def test_live_capture_disabled_by_default(client, auth, admin):
    st = client.get("/api/monitor/status", headers=auth).json()
    assert st["live"]["enabled"] is False and st["live"]["ready"] is False and st["live"]["reasons"] and "port_scan" in st["scenarios"]
    assert client.post("/api/monitor/capture", json=LIVE, headers=auth).status_code == 403
    r = client.post("/api/monitor/capture", json=LIVE, headers=admin)
    assert r.status_code == 400 and "disabled" in r.json()["detail"].lower()
    assert client.post("/api/monitor/capture", json={**LIVE, "authorized": False}, headers=admin).status_code == 400


def test_live_capture_when_enabled_uses_passive_sniff(client, admin, monkeypatch):
    from app.network import live
    s = get_settings()
    monkeypatch.setattr(s, "live_capture_enabled", True)
    monkeypatch.setattr(s, "live_allowed_interfaces", "eth0")
    monkeypatch.setattr(live, "has_privileges", lambda: True)
    seen = {}

    def fake_sniff(**kw):
        seen.update(kw)
        for p in scan_pcap_packets(40):
            kw["prn"](p)

    monkeypatch.setattr("scapy.sendrecv.sniff", fake_sniff)
    assert client.post("/api/monitor/capture", json={**LIVE, "interface": "wlan9"}, headers=admin).status_code == 400   # not on the allow-list
    r = client.post("/api/monitor/capture", json=LIVE, headers=admin)
    assert r.status_code == 201 and r.json()["source_type"] == "live" and r.json()["total_packets"] == 43
    assert seen["promisc"] is False and seen["store"] is False and seen["timeout"] == 3 and seen["iface"] == "eth0"
    assert client.get("/api/alerts?source_type=live", headers=admin).json()["total"] >= 1


# ------------------------------------------------------------------ database
def test_database_integrity_and_cascades(client):
    with SessionLocal() as db:
        u = User(email="tmp@test.com", username="tmpuser", password_hash=hash_password("Passw0rd123"))
        db.add(u); db.commit()
        a = Analysis(user_id=u.id, title="t", source_type="pcap", summary={}, engine={})
        db.add(a); db.commit()
        db.add(Alert(event_id="EVT-UNIQUE0001", analysis_id=a.id, user_id=u.id, timestamp=a.created_at, src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     protocol="TCP", category="Port Scanning", severity="Low", reason="r", detection_method="rule", rule_id="x", source_type="pcap", evidence={}))
        db.commit()
        db.add(Alert(event_id="EVT-UNIQUE0001", analysis_id=a.id, user_id=u.id, timestamp=a.created_at, src_ip="1.1.1.1", dst_ip="2.2.2.2",
                     protocol="TCP", category="x", severity="Low", reason="r", detection_method="rule", rule_id="x", source_type="pcap", evidence={}))
        with pytest.raises(Exception):
            db.commit()                                   # duplicate event_id rejected
        db.rollback()
        uid = u.id
        db.delete(db.get(User, uid)); db.commit()
        assert db.scalar(select(Analysis).where(Analysis.user_id == uid)) is None and db.scalar(select(Alert).where(Alert.user_id == uid)) is None
        assert db.scalar(select(SystemLog)) is not None
