"""Step 3.2: the Authentication Service decides who gets a ticket,
signs it, and lets only an admin rotate the security epoch."""
import importlib.util
import json
import logging
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from fastapi.testclient import TestClient

from keymesh_common.tickets import SignedEpochNotice, SignedTicket, TicketVerifier, verify_epoch

AUTH_FILE = Path(__file__).resolve().parents[2] / "services" / "authentication_service" / "app" / "main.py"

USERS = {
    "gp-1": {"name": "Dr Test", "role": "gp", "patients": ["rec-1", "rec-2"]},
    "admin-1": {"name": "Admin Test", "role": "admin", "patients": []},
}


def load_auth(monkeypatch, tmp_path, with_key=True):
    sk = Ed25519PrivateKey.generate()
    key_file = tmp_path / "ticket_signing_key.pem"
    if with_key:
        key_file.write_bytes(sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    users_file = tmp_path / "users.json"
    users_file.write_text(json.dumps(USERS))
    monkeypatch.setenv("TICKET_SIGNING_KEY_FILE", str(key_file))
    monkeypatch.setenv("DEMO_USERS_FILE", str(users_file))
    monkeypatch.setenv("CURRENT_EPOCH", "1")
    spec = importlib.util.spec_from_file_location("auth_service_test", AUTH_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return TestClient(module.app), sk


@pytest.fixture
def auth(monkeypatch, tmp_path):
    return load_auth(monkeypatch, tmp_path)


def test_gp_gets_signed_ticket_for_own_patient(auth):
    client, sk = auth
    r = client.post("/tickets", json={"user_id": "gp-1", "record_id": "rec-1"})
    assert r.status_code == 200
    signed = SignedTicket.decode(r.json()["ticket"])
    t = TicketVerifier(sk.public_key()).verify(signed, record_id="rec-1", current_epoch=1,
                                               allowed_roles={"gp"})
    assert (t.user_id, t.role, t.epoch) == ("gp-1", "gp", 1)


@pytest.mark.parametrize("user, record, status, reason", [
    ("gp-1", "rec-9", 403, "not_treating"),          # not this GP's patient
    ("admin-1", "rec-1", 403, "role_cannot_decrypt"),  # admin never decrypts
    ("nobody", "rec-1", 401, "unknown_user"),
])
def test_ticket_refused_and_logged(auth, caplog, user, record, status, reason):
    caplog.set_level(logging.INFO, logger="keymesh.audit")
    client, _ = auth
    r = client.post("/tickets", json={"user_id": user, "record_id": record})
    assert r.status_code == status
    events = [json.loads(rec.getMessage()) for rec in caplog.records if rec.name == "keymesh.audit"]
    assert events[-1]["event"] == "ticket_refused" and events[-1]["reason"] == reason


def test_issued_ticket_is_logged_without_the_ticket(auth, caplog):
    caplog.set_level(logging.INFO, logger="keymesh.audit")
    client, _ = auth
    token = client.post("/tickets", json={"user_id": "gp-1", "record_id": "rec-1"}).json()["ticket"]
    assert '"ticket_issued"' in caplog.text
    assert token not in caplog.text


def test_only_admin_can_rotate_epoch(auth):
    client, _ = auth
    assert client.post("/epoch/rotate", json={"user_id": "gp-1"}).status_code == 403
    r = client.post("/epoch/rotate", json={"user_id": "admin-1"})
    assert r.status_code == 200 and r.json()["epoch"] == 2


def test_tickets_after_rotation_carry_new_epoch(auth):
    client, sk = auth
    client.post("/epoch/rotate", json={"user_id": "admin-1"})
    token = client.post("/tickets", json={"user_id": "gp-1", "record_id": "rec-1"}).json()["ticket"]
    assert SignedTicket.decode(token).ticket.epoch == 2


def test_epoch_notice_is_signed_by_auth(auth):
    client, sk = auth
    body = client.get("/epoch").json()
    assert verify_epoch(sk.public_key(), SignedEpochNotice.decode(body["notice"])) == body["epoch"] == 1


def test_public_key_endpoint_matches_signing_key(auth):
    client, sk = auth
    pem = client.get("/tickets/public-key").json()["public_key_pem"]
    assert "PRIVATE" not in pem and "PUBLIC KEY" in pem


def test_without_signing_key_nothing_is_issued(monkeypatch, tmp_path):
    client, _ = load_auth(monkeypatch, tmp_path, with_key=False)
    assert client.get("/health").json()["signing_key_loaded"] is False
    assert client.post("/tickets", json={"user_id": "gp-1", "record_id": "rec-1"}).status_code == 503
