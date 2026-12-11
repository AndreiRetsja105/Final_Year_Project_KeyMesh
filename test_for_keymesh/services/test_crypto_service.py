"""Step 3.3: crypto_service rebuilds the key from any 5 of 8 shares,
fails closed with fewer, and never accepts a bad ticket."""
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from keymesh_common.tickets import TicketIssuer, sign_epoch


def ticket(cluster, user="gp-1", record="rec-1"):
    r = TestClient(cluster.apps["auth_service"]).post("/tickets", json={"user_id": user, "record_id": record})
    assert r.status_code == 200, r.text
    return r.json()["ticket"]


def envelope(cluster, record="rec-1"):
    return TestClient(cluster.apps["data_service"]).get(f"/records/{record}").json()["envelope"]


def decrypt(cluster, token, record="rec-1"):
    return TestClient(cluster.apps["crypto_service"]).post(
        "/decrypt", json={"ticket": token, "record_id": record, "envelope": envelope(cluster, record)})


def test_all_eight_up_record_is_decrypted(cluster):
    r = decrypt(cluster, ticket(cluster))
    assert r.status_code == 200
    body = r.json()
    record = json.loads(body["plaintext"])
    assert record["synthetic"] is True and record["ihi"] == "DEMO-IHI-000001"
    assert len(body["shares_used"]) == 5 and body["shares_received"] == 8


def test_three_key_services_down_still_works(cluster):
    cluster.stop("key-service-1", "key-service-2", "key-service-3")
    r = decrypt(cluster, ticket(cluster))
    assert r.status_code == 200 and r.json()["offline"] == [1, 2, 3]


def test_four_key_services_down_fails_closed(cluster):
    cluster.stop("key-service-1", "key-service-2", "key-service-3", "key-service-4")
    r = decrypt(cluster, ticket(cluster))
    assert r.status_code == 503
    assert r.json()["detail"]["reason"] == "insufficient_shares"
    assert r.json()["detail"]["shares"] == 4


def test_replayed_ticket_gets_no_shares(cluster):
    token = ticket(cluster)
    assert decrypt(cluster, token).status_code == 200
    again = decrypt(cluster, token)
    assert again.status_code == 503
    assert set(again.json()["detail"]["rejected"].values()) == {"replayed"}


def test_forged_ticket_gets_no_shares(cluster):
    forged = TicketIssuer(Ed25519PrivateKey.generate()).issue("gp-1", "rec-1", 1).encode()
    r = decrypt(cluster, forged)
    assert r.status_code == 503
    assert set(r.json()["detail"]["rejected"].values()) == {"bad_signature"}


def test_ticket_for_other_record_gets_no_shares(cluster):
    r = decrypt(cluster, ticket(cluster, record="rec-2"), record="rec-1")
    assert r.status_code == 503
    assert set(r.json()["detail"]["rejected"].values()) == {"wrong_record"}


def test_malicious_share_is_detected_and_skipped(cluster):
    # Key service 2 is compromised and returns a share with flipped bytes
    good = cluster.apps["key-service-2"]

    async def evil(scope, receive, send):
        if scope["type"] == "http" and scope["path"] == "/shares/release":
            import httpx, base64
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=good),
                                         base_url="http://x") as c:
                body = b""
                while True:
                    msg = await receive()
                    body += msg.get("body", b"")
                    if not msg.get("more_body"):
                        break
                r = await c.post("/shares/release", content=body,
                                 headers={"content-type": "application/json"})
            data = r.json()
            data["left"] = base64.b64encode(bytes(b ^ 0xFF for b in base64.b64decode(data["left"]))).decode()
            payload = json.dumps(data).encode()
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": payload})
            return
        await good(scope, receive, send)

    cluster.apps["key-service-2"] = evil
    r = decrypt(cluster, ticket(cluster))
    assert r.status_code == 200
    assert 2 not in r.json()["shares_used"]
    assert r.json()["suspect_shares"] == [2]


def test_status_shows_online_services_and_margin(cluster):
    cluster.stop("key-service-7")
    s = TestClient(cluster.apps["crypto_service"]).get("/keys/status").json()
    assert s["ready"] == 7 and s["margin"] == 2 and s["auth_epoch"] == 1
    assert [x["online"] for x in s["services"]].count(False) == 1


def test_rotation_broadcast_stops_old_tickets(cluster):
    old = ticket(cluster)
    notice = TestClient(cluster.apps["auth_service"]).post(
        "/epoch/rotate", json={"user_id": "admin-1"}).json()["notice"]
    b = TestClient(cluster.apps["crypto_service"]).post("/epoch/broadcast", json={"notice": notice})
    assert set(b.json()["results"].values()) == {"ok"}
    r = decrypt(cluster, old)
    assert r.status_code == 503 and set(r.json()["detail"]["rejected"].values()) == {"wrong_epoch"}
    assert decrypt(cluster, ticket(cluster)).status_code == 200


def test_restarted_key_service_is_resynced_to_current_epoch(cluster):
    # Key service 5 was down during the rotation, so it still has epoch 1
    cluster.stop("key-service-5")
    notice = TestClient(cluster.apps["auth_service"]).post(
        "/epoch/rotate", json={"user_id": "admin-1"}).json()["notice"]
    TestClient(cluster.apps["crypto_service"]).post("/epoch/broadcast", json={"notice": notice})
    cluster.down.clear()                                    # it comes back
    assert TestClient(cluster.apps["key-service-5"]).get("/health").json()["epoch"] == 1
    TestClient(cluster.apps["crypto_service"]).get("/keys/status")   # dashboard poll
    assert TestClient(cluster.apps["key-service-5"]).get("/health").json()["epoch"] == 2


def test_forged_epoch_broadcast_is_refused(cluster):
    fake = sign_epoch(Ed25519PrivateKey.generate(), 99).encode()
    b = TestClient(cluster.apps["crypto_service"]).post("/epoch/broadcast", json={"notice": fake})
    assert set(b.json()["results"].values()) == {"refused_403"}


def test_crypto_audit_collects_key_service_events(cluster):
    decrypt(cluster, ticket(cluster))
    events = TestClient(cluster.apps["crypto_service"]).get("/audit").json()
    names = {e["event"] for e in events}
    assert {"share_released", "record_decrypted"} <= names
    assert all("plaintext" not in json.dumps(e) for e in events)
