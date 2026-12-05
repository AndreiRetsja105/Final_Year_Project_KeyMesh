"""Step 3.1: init_keys.py creates the ticket key pair, and key services
load the public key from a file."""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from fastapi.testclient import TestClient

from keymesh_common.tickets import TicketIssuer

ROOT = Path(__file__).resolve().parents[2]
INIT_KEYS = ROOT / "scripts" / "init_keys.py"
KEY_SERVICE = ROOT / "services" / "key_service" / "app" / "main.py"


@pytest.fixture
def generated(tmp_path):
    """Run init_keys.py in an empty folder, like a developer would."""
    subprocess.run([sys.executable, str(INIT_KEYS)], cwd=tmp_path, check=True)
    return tmp_path / "secrets"


def test_init_keys_writes_both_pem_files(generated):
    assert (generated / "ticket_signing_key.pem").is_file()
    assert (generated / "ticket_public_key.pem").is_file()


def test_pem_files_are_a_matching_ed25519_pair(generated):
    private = load_pem_private_key((generated / "ticket_signing_key.pem").read_bytes(), password=None)
    public = load_pem_public_key((generated / "ticket_public_key.pem").read_bytes())
    assert isinstance(private, Ed25519PrivateKey)
    assert isinstance(public, Ed25519PublicKey)
    public.verify(private.sign(b"keymesh"), b"keymesh")  # raises if they do not match


def test_public_key_file_holds_no_private_key(generated):
    assert b"PRIVATE" not in (generated / "ticket_public_key.pem").read_bytes()


def start_key_service(monkeypatch, share_file, public_key_file):
    monkeypatch.setenv("SHARE_FILE", str(share_file))
    monkeypatch.setenv("TICKET_PUBLIC_KEY_FILE", str(public_key_file))
    monkeypatch.delenv("TICKET_PUBLIC_KEY_PEM", raising=False)  # file only
    monkeypatch.setenv("KEY_SERVICE_INDEX", "1")
    monkeypatch.setenv("CURRENT_EPOCH", "1")
    spec = importlib.util.spec_from_file_location("key_service_file_key", KEY_SERVICE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return TestClient(module.app)


def test_key_service_verifies_tickets_with_key_from_file(monkeypatch, generated):
    signing_key = load_pem_private_key((generated / "ticket_signing_key.pem").read_bytes(), password=None)
    token = TicketIssuer(signing_key).issue("u1", "rec-1", epoch=1).encode()
    client = start_key_service(monkeypatch, generated / "shares" / "share_1.txt",
                               generated / "ticket_public_key.pem")
    response = client.post("/shares/release", json={"ticket": token, "record_id": "rec-1"})
    assert response.status_code == 200


def test_key_service_without_public_key_is_not_provisioned(monkeypatch, generated, tmp_path):
    client = start_key_service(monkeypatch, generated / "shares" / "share_1.txt",
                               tmp_path / "missing.pem")
    response = client.post("/shares/release", json={"ticket": "x.y", "record_id": "rec-1"})
    assert response.status_code == 503