"""Step 3.2 end to end: auth_service + a key service, both in memory.
Rotating the epoch stops old tickets; an admin can never get a share."""
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (Encoding, NoEncryption, PrivateFormat,
                                                          PublicFormat)
from fastapi.testclient import TestClient

from keymesh_common.crypto import AesGcmCipher, ShamirKeySplitter
from keymesh_common.tickets import TicketIssuer, sign_epoch

SERVICES = Path(__file__).resolve().parents[2] / "services"
USERS = {"gp-1": {"name": "Dr Test", "role": "gp", "patients": ["rec-1"]},
         "admin-1": {"name": "Admin Test", "role": "admin", "patients": []}}


def load(name, module_name):
    spec = importlib.util.spec_from_file_location(module_name, SERVICES / name / "app" / "main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return TestClient(module.app)


@pytest.fixture
def system(tmp_path, monkeypatch):
    sk = Ed25519PrivateKey.generate()
    (tmp_path / "sk.pem").write_bytes(sk.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    (tmp_path / "pk.pem").write_bytes(sk.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    (tmp_path / "users.json").write_text(json.dumps(USERS))
    share = ShamirKeySplitter(5, 8).split(AesGcmCipher.generate_key())[0]
    (tmp_path / "share_1.txt").write_text(share.to_hex())

    monkeypatch.setenv("CURRENT_EPOCH", "1")
    monkeypatch.setenv("TICKET_SIGNING_KEY_FILE", str(tmp_path / "sk.pem"))
    monkeypatch.setenv("DEMO_USERS_FILE", str(tmp_path / "users.json"))
    auth = load("authentication_service", "auth_e2e")

    monkeypatch.setenv("KEY_SERVICE_INDEX", "1")
    monkeypatch.setenv("SHARE_FILE", str(tmp_path / "share_1.txt"))
    monkeypatch.setenv("TICKET_PUBLIC_KEY_FILE", str(tmp_path / "pk.pem"))
    monkeypatch.delenv("ALLOWED_ROLES", raising=False)
    key = load("key_service", "key_e2e")
    return {"auth": auth, "key": key, "sk": sk}


def ticket(system, user="gp-1", record="rec-1"):
    return system["auth"].post("/tickets", json={"user_id": user, "record_id": record}).json()["ticket"]


def release(system, token, record="rec-1"):
    return system["key"].post("/shares/release", json={"ticket": token, "record_id": record})


def rotate(system):
    notice = system["auth"].post("/epoch/rotate", json={"user_id": "admin-1"}).json()["notice"]
    return system["key"].post("/epoch", json={"notice": notice})   # crypto_service will do this (3.3)


def test_ticket_from_auth_opens_share(system):
    assert release(system, ticket(system)).status_code == 200


def test_rotation_stops_tickets_issued_before_it(system):
    old = ticket(system)                      # issued at epoch 1, not used yet
    r = rotate(system)
    assert r.status_code == 200 and r.json() == {"index": 1, "epoch": 2, "updated": True}
    refused = release(system, old)
    assert refused.status_code == 403 and "wrong_epoch" in refused.json()["detail"]
    assert release(system, ticket(system)).status_code == 200   # new tickets work


def test_old_notice_cannot_roll_epoch_back(system):
    old_notice = system["auth"].get("/epoch").json()["notice"]   # genuine, epoch 1
    rotate(system)
    r = system["key"].post("/epoch", json={"notice": old_notice})
    assert r.status_code == 409
    assert system["key"].get("/health").json()["epoch"] == 2


def test_forged_epoch_notice_rejected(system):
    fake = sign_epoch(Ed25519PrivateKey.generate(), 50).encode()
    assert system["key"].post("/epoch", json={"notice": fake}).status_code == 403
    assert system["key"].get("/health").json()["epoch"] == 1


def test_admin_cannot_get_share_even_with_signed_ticket(system):
    # Simulate a bug or insider in auth_service that signs an admin ticket:
    admin_token = TicketIssuer(system["sk"]).issue("admin-1", "rec-1", 1, role="admin").encode()
    r = release(system, admin_token)
    assert r.status_code == 403 and "role_not_allowed" in r.json()["detail"]
