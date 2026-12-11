"""Step 3.4: The entire path via "api_gateway" following the implementation used in the demonstration web application
GP opens a record: a ticket(authentication) +encrypted text(data) +5 out of 8 shares(cryptography)"""


def open_rec(gateway, user, record="rec-1"):
    return gateway.post(f"/api/records/{record}/open", json={"user_id": user})


def test_web_app_is_served(gateway):
    r = gateway.get("/")
    assert r.status_code == 200 and "KeyMesh" in r.text


def test_page_has_no_inline_css_or_script(gateway):
    html = gateway.get("/").text
    assert "<style" not in html and "style=" not in html
    assert "<script>" not in html and "onclick=" not in html
    assert gateway.get("/static/css/style.css").status_code == 200
    js = gateway.get("/static/js/app.js")
    assert js.status_code == 200 and "refreshAdmin" in js.text


def test_patient_list_shows_only_masked_hints(gateway):
    records = gateway.get("/api/records").json()
    assert len(records) == 5
    assert set(records[0]) == {"record_id", "hint"}          # no ciphertext, no names
    assert "•" in records[0]["hint"]


def test_gp_opens_own_patient_record(gateway):
    r = open_rec(gateway, "gp-1")
    assert r.status_code == 200
    body = r.json()
    assert body["outcome"] == "opened" and body["record"]["synthetic"] is True
    # need-to-know: nothing about shares or key services reaches the GP
    assert "shares" not in r.text and "key-service" not in r.text


def test_gp_cannot_open_another_gps_patient(gateway):
    r = open_rec(gateway, "gp-2", "rec-1")
    assert r.status_code == 403 and r.json()["outcome"] == "denied"


def test_admin_can_never_open_a_record(gateway):
    r = open_rec(gateway, "admin-1")
    assert r.status_code == 403 and "cannot open patient records" in r.json()["message"]


def test_four_key_services_down_gives_support_code_not_details(cluster, gateway):
    cluster.stop(*(f"key-service-{i}" for i in (1, 2, 3, 4)))
    r = open_rec(gateway, "gp-1")
    assert r.status_code == 503
    body = r.json()
    assert body["outcome"] == "unavailable" and body["support_code"].startswith("KM-")
    assert "_detail" not in body and "insufficient" not in r.text


def test_admin_dashboard_status_and_audit(gateway):
    open_rec(gateway, "gp-1")
    status = gateway.get("/api/admin/status", params={"user_id": "admin-1"}).json()
    assert status["ready"] == 8 and status["margin"] == 3
    # in this test all services share one process, so each sees all events;
    #  a large limit keeps them all. In Docker every service has its own log
    events = {e["event"] for e in gateway.get("/api/admin/audit",
                                               params={"user_id": "admin-1", "limit": 500}).json()}
    assert {"ticket_issued", "share_released", "record_decrypted"} <= events


def test_gp_cannot_see_admin_dashboard(gateway):
    assert gateway.get("/api/admin/status", params={"user_id": "gp-1"}).status_code == 403
    assert gateway.get("/api/admin/audit", params={"user_id": "gp-1"}).status_code == 403


def test_admin_rotation_reaches_all_key_services(gateway):
    r = gateway.post("/api/admin/rotate", json={"user_id": "admin-1"})
    assert r.status_code == 200 and r.json()["epoch"] == 2
    assert set(r.json()["key_services"].values()) == {"ok"}
    assert open_rec(gateway, "gp-1").status_code == 200       # new tickets work
    assert gateway.post("/api/admin/rotate", json={"user_id": "gp-1"}).status_code == 403


def test_demo_replay_attack_is_blocked(gateway):
    r = gateway.post("/api/demo/replay", json={"user_id": "gp-1", "record_id": "rec-1"}).json()
    assert r["first_use"] == 200 and r["blocked"] is True
    assert set(r["detail"]["rejected"].values()) == {"replayed"}


def test_demo_forged_ticket_is_blocked(gateway):
    r = gateway.post("/api/demo/forged", json={"user_id": "gp-1", "record_id": "rec-1"}).json()
    assert r["blocked"] is True and set(r["detail"]["rejected"].values()) == {"bad_signature"}
