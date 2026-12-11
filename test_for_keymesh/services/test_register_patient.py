"""Step 3.5: a GP registers a new patient, from start to end.
form -> new id (data) -> ticket (auth) -> 5 of 8 shares + seal (crypto) -> store (data)."""
import json

from fastapi.testclient import TestClient

NEW = {"first_name": "Ciara", "last_name": "Byrne", "dob": "1995-04-12", "sex": "F",
       "address": "1 Invented Road, Dublin 2", "allergies": ["Aspirin"],
       "conditions": ["Migraine"], "medications": ["Sumatriptan 50 mg as needed"],
       "vaccinations": [], "procedures": []}


def register(gateway, user="gp-1", patient=None):
    return gateway.post("/api/patients", json={"user_id": user, "patient": patient or NEW})


def test_gp_registers_patient_and_can_open_it(gateway):
    r = register(gateway)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["record_id"] == "rec-6" and body["hint"] == "C. B•••E, born 1995"
    assert any(p["record_id"] == "rec-6" for p in gateway.get("/api/records").json())
    opened = gateway.post("/api/records/rec-6/open", json={"user_id": "gp-1"})
    assert opened.status_code == 200
    rec = opened.json()["record"]
    assert rec["name"] == "Ciara Byrne" and rec["allergies"] == ["Aspirin"] and rec["synthetic"]


def test_stored_record_is_ciphertext_only(cluster, gateway):
    register(gateway)
    stored = TestClient(cluster.apps["data_service"]).get("/records/rec-6").json()
    text = json.dumps(stored)
    assert "Ciara" not in text and "Migraine" not in text and "Aspirin" not in text
    assert set(stored["envelope"]) == {"record_id", "key_version", "data_nonce",
                                       "ciphertext", "dek_nonce", "wrapped_dek"}


def test_other_gp_cannot_open_the_new_patient(gateway):
    register(gateway, "gp-1")
    assert gateway.post("/api/records/rec-6/open", json={"user_id": "gp-2"}).status_code == 403


def test_admin_cannot_register(gateway):
    r = register(gateway, "admin-1")
    assert r.status_code == 403 and "cannot register" in r.json()["message"]


def test_register_cannot_steal_an_existing_patient(cluster):
    # Asking auth_service for a "register" ticket on rec-1 (gp-1's patient) as gp-2
    r = TestClient(cluster.apps["auth_service"]).post(
        "/tickets/register", json={"user_id": "gp-2", "record_id": "rec-1"})
    assert r.status_code == 409


def test_invalid_form_is_rejected_before_anything_happens(cluster, gateway):
    bad = {**NEW, "dob": "2999-01-01"}
    assert register(gateway, patient=bad).status_code == 422
    assert register(gateway, patient={**NEW, "first_name": ""}).status_code == 422
    assert len(TestClient(cluster.apps["data_service"]).get("/records").json()) == 5


def test_four_key_services_down_nothing_is_stored(cluster, gateway):
    cluster.stop(*(f"key-service-{i}" for i in (1, 2, 3, 4)))
    r = register(gateway)
    assert r.status_code == 503 and "Nothing was stored" in r.json()["message"]
    assert len(TestClient(cluster.apps["data_service"]).get("/records").json()) == 5


def test_trace_shows_every_step_without_patient_data(gateway):
    register(gateway)
    trace = gateway.get("/api/demo/trace").json()
    assert trace["action"] == "register patient" and trace["outcome"] == "registered"
    services = [s["service"] for s in trace["steps"]]
    for expected in ("web app", "api_gateway", "data_service", "auth_service", "key services", "crypto_service"):
        assert expected in services
    text = json.dumps(trace)
    assert "Ciara" not in text and "Migraine" not in text and "ticket\":" not in text


def test_trace_for_open_record_shows_fail_closed(cluster, gateway):
    cluster.stop("key-service-1", "key-service-2", "key-service-3", "key-service-4")
    gateway.post("/api/records/rec-1/open", json={"user_id": "gp-1"})
    trace = gateway.get("/api/demo/trace").json()
    assert trace["outcome"] == "unavailable"
    assert any(not s["ok"] and "only 4 of 5" in s["detail"] for s in trace["steps"])


def test_encrypt_refused_without_key_check(cluster):
    crypto = cluster.crypto_module.create_app(["http://key-service-1:8000"], key_check=None)
    r = TestClient(crypto).post("/encrypt", json={"ticket": "x", "record_id": "rec-9", "plaintext": "{}"})
    assert r.status_code == 503
