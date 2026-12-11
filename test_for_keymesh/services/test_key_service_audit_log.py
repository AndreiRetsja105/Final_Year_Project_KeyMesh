""" key service audit log: each decision is recorded as a single line in JSON format, 
with the log never containing any key share, the key itself, or a ticket"""
import importlib.util
import json
import logging
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from keymesh_common.crypto import AesGcmCipher, ShamirKeySplitter
from keymesh_common.tickets import TicketIssuer

KEY_SERVICE_FILE = Path(__file__).resolve().parents[2] / "services" / "key_service" / "app" / "main.py"


@pytest.fixture
def svc(tmp_path, monkeypatch):
    """ one provisioned key service (index 1) + the issuer that signs its tickets"""
    share = ShamirKeySplitter(5, 8).split(AesGcmCipher.generate_key())[0]
    (tmp_path / "share_1.txt").write_text(share.to_hex())
    signing_key = Ed25519PrivateKey.generate()
    pem = signing_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setenv("KEY_SERVICE_INDEX", "1")
    monkeypatch.setenv("CURRENT_EPOCH", "1")
    monkeypatch.setenv("SHARE_FILE", str(tmp_path / "share_1.txt"))
    # no key file -> the service falls back to the PEM in the environment
    monkeypatch.setenv("TICKET_PUBLIC_KEY_FILE", str(tmp_path / "no_such_file.pem"))
    monkeypatch.setenv("TICKET_PUBLIC_KEY_PEM", pem)
    spec = importlib.util.spec_from_file_location("key_service_audit", KEY_SERVICE_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {"client": TestClient(module.app), "issuer": TicketIssuer(signing_key), "share": share}


def audit_events(caplog):
    """all audit lines written during the test, parsed from JSON."""
    return [(r.levelname, json.loads(r.getMessage()))
            for r in caplog.records if r.name == "keymesh.audit"]


def release(svc, token, record_id="rec-1"):
    return svc["client"].post("/shares/release", json={"ticket": token, "record_id": record_id})


def test_released_share_is_logged(svc, caplog):
    caplog.set_level(logging.INFO, logger="keymesh.audit")
    token = svc["issuer"].issue("gp-1", "rec-1", epoch=1).encode()
    assert release(svc, token).status_code == 200
    [(level, event)] = audit_events(caplog)
    assert level == "INFO"
    assert event["event"] == "share_released"
    assert event["user_id"] == "gp-1" and event["record_id"] == "rec-1" and event["service"] == 1


@pytest.mark.parametrize("case, reason", [
    ("replay", "replayed"),
    ("other_record", "wrong_record"),
    ("forged", "bad_signature"),
    ("garbage", "malformed"),
])
def test_rejected_ticket_is_logged_as_warning(svc, caplog, case, reason):
    caplog.set_level(logging.INFO, logger="keymesh.audit")
    token = svc["issuer"].issue("gp-1", "rec-1", epoch=1).encode()
    if case == "replay":
        release(svc, token)                       # first use is fine
    if case == "forged":
        token = TicketIssuer(Ed25519PrivateKey.generate()).issue("gp-1", "rec-1", epoch=1).encode()
    if case == "garbage":
        token = "not-a-ticket"
    record = "rec-2" if case == "other_record" else "rec-1"

    assert release(svc, token, record).status_code == 403
    level, event = audit_events(caplog)[-1]
    assert level == "WARNING"
    assert event["event"] == "ticket_rejected" and event["reason"] == reason


def test_audit_log_never_contains_share_or_ticket(svc, caplog):
    caplog.set_level(logging.INFO, logger="keymesh.audit")
    token = svc["issuer"].issue("gp-1", "rec-1", epoch=1).encode()
    body = release(svc, token).json()
    release(svc, token)                           # replay -> rejection line too
    log_text = caplog.text
    assert body["left"] not in log_text and body["right"] not in log_text
    assert svc["share"].to_hex() not in log_text
    assert token not in log_text
