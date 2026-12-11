"""A whole KeyMesh system in memory, for end-to-end tests (step 3.3).

init_keys.py creates real keys, shares and encrypted synthetic records in a
temporary folder. Then auth_service, data_service, 8 key services and
crypto_service are started from their own main.py files. Instead of a network,
httpx sends each request straight into the right app (ASGITransport), so the
tests check exactly the code that runs in Docker."""
import importlib.util
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
SERVICES = ROOT / "services"
KEY_URLS = [f"http://key-service-{i}:8000" for i in range(1, 9)]
AUTH_URL, DATA_URL, CRYPTO_URL = "http://auth_service:8000", "http://data_service:8000", "http://crypto_service:8000"


def load_module(service: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, SERVICES / service / "app" / "main.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Switchable(httpx.AsyncBaseTransport):
    """Sends requests into an app - or fails like a stopped container."""

    def __init__(self, app, name, cluster):
        self.inner, self.name, self.cluster = httpx.ASGITransport(app=app), name, cluster

    async def handle_async_request(self, request):
        if self.name in self.cluster.down:
            raise httpx.ConnectError(f"{self.name} is down", request=request)
        return await self.inner.handle_async_request(request)


class Cluster:
    def __init__(self):
        self.down: set[str] = set()     # e.g. {"key-service-3"} = container stopped
        self.apps: dict[str, object] = {}

    def client_factory(self, names):
        def make():
            mounts = {url: Switchable(self.apps[name], name, self)
                      for name, url in names.items()}
            return httpx.AsyncClient(mounts=mounts, timeout=2.0)
        return make

    def stop(self, *names):
        self.down.update(names)


@pytest.fixture
def cluster(tmp_path, monkeypatch):
    subprocess.run([sys.executable, str(ROOT / "scripts" / "init_keys.py")], cwd=tmp_path,
                   check=True, capture_output=True)
    secrets = tmp_path / "secrets"
    c = Cluster()
    c.secrets = secrets

    monkeypatch.setenv("CURRENT_EPOCH", "1")
    monkeypatch.setenv("TICKET_SIGNING_KEY_FILE", str(secrets / "ticket_signing_key.pem"))
    monkeypatch.delenv("DEMO_USERS_FILE", raising=False)      # the real synthetic demo users
    c.apps["auth_service"] = load_module("authentication_service", "auth_cluster").app

    monkeypatch.setenv("DEMO_RECORDS_FILE", str(secrets / "demo_records.json"))
    c.apps["data_service"] = load_module("data_service", "data_cluster").app

    monkeypatch.setenv("TICKET_PUBLIC_KEY_FILE", str(secrets / "ticket_public_key.pem"))
    monkeypatch.delenv("ALLOWED_ROLES", raising=False)
    for i in range(1, 9):
        monkeypatch.setenv("KEY_SERVICE_INDEX", str(i))
        monkeypatch.setenv("SHARE_FILE", str(secrets / "shares" / f"share_{i}.txt"))
        c.apps[f"key-service-{i}"] = load_module("key_service", f"key_cluster_{i}").app

    crypto = load_module("crypto_service", "crypto_cluster")
    names = {f"key-service-{i}": KEY_URLS[i - 1] for i in range(1, 9)}
    names["auth_service"] = AUTH_URL
    import json
    from keymesh_common.crypto import EncryptedRecord
    key_check = EncryptedRecord.from_dict(json.loads((secrets / "key_check.json").read_text()))
    c.apps["crypto_service"] = crypto.create_app(KEY_URLS, auth_url=AUTH_URL,
                                                 client_factory=c.client_factory(names),
                                                 key_check=key_check)
    c.crypto_module = crypto
    c.urls = {"auth": AUTH_URL, "data": DATA_URL, "crypto": CRYPTO_URL}
    return c


@pytest.fixture
def gateway(cluster):
    """The api_gateway in front of the in-memory cluster, demo mode on."""
    from fastapi.testclient import TestClient
    gw = load_module("api_gateway", "gateway_cluster")
    names = {"auth_service": AUTH_URL, "data_service": DATA_URL, "crypto_service": CRYPTO_URL}
    app = gw.create_app(AUTH_URL, DATA_URL, CRYPTO_URL,
                        client_factory=cluster.client_factory(names), demo_mode=True)
    return TestClient(app)
