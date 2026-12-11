"""Crypto Service (step 3.3).

The only service that can reach the eight key services (network `keys`).
To decrypt a record it sends the same signed ticket to all eight in parallel,
rebuilds the master key from any 5 valid shares, unwraps the record's DEK,
decrypts, and drops the master key again. It never stores a key.

It also:
  * reports which key services are online (GET /keys/status),
  * carries the signed epoch notice from auth_service to the key services
    (POST /epoch/broadcast) and re-sends it to a key service that restarted
    with an older epoch (self-healing, done on every status check),
  * collects the audit events of all key services for the admin (GET /audit),
  * seals NEW records (POST /encrypt) with the same 5-of-8 rule (step 3.5)."""
import asyncio
import base64
import itertools
import json
import logging
import os
import time
from typing import Callable

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from keymesh_common.audit import audit, recent_events
from keymesh_common.crypto import (DecryptionError, EncryptedRecord, EnvelopeEncryptor,
                                   KeyShare, ShamirKeySplitter)
from keymesh_common.tickets import SignedTicket, TicketError

SERVICE_NAME = "crypto_service"
THRESHOLD, TOTAL = 5, 8


class DecryptRequest(BaseModel):
    ticket: str          # signed ticket from auth_service (passed through, never changed)
    record_id: str
    envelope: dict       # the encrypted record from data_service


class EncryptRequest(BaseModel):
    ticket: str          # signed ticket for the NEW record id
    record_id: str
    plaintext: str       # the new record (JSON text) - kept only in memory


class BroadcastRequest(BaseModel):
    notice: str          # signed epoch notice from auth_service


def _claimed_user(token: str) -> str | None:
    # Only for the audit log; the key services do the real verification
    try:
        return SignedTicket.decode(token).ticket.user_id
    except TicketError:
        return None


def create_app(key_urls: list[str], auth_url: str | None = None,
               client_factory: Callable[[], httpx.AsyncClient] | None = None,
               timeout: float = 2.0, key_check: EncryptedRecord | None = None) -> FastAPI:
    """key_check: a tiny record sealed by init_keys.py with the master key.
    Before sealing a new record, the rebuilt key must open it."""
    app = FastAPI(title=SERVICE_NAME)
    make_client = client_factory or (lambda: httpx.AsyncClient(timeout=timeout))
    splitter = ShamirKeySplitter(THRESHOLD, TOTAL)

    async def call_all(client, method: str, path: str, body: dict | None = None) -> list:
        """Ask all eight key services at once. Result per service (index 1..8):
        an httpx.Response, or the exception if the service did not answer."""
        async def one(url):
            try:
                return await client.request(method, url + path, json=body)
            except httpx.HTTPError as exc:
                return exc
        return await asyncio.gather(*(one(u) for u in key_urls))

    @app.get("/health")
    def health() -> dict:
        return {"service": SERVICE_NAME, "instance": os.getenv("INSTANCE_ID", "1"),
                "key_services": len(key_urls), "threshold": THRESHOLD, "status": "ok"}

    async def collect_shares(token: str, record_id: str):
        """Same ticket to all eight key services, in parallel.
        Returns (valid shares, {index: reason refused}, [offline indexes])."""
        async with make_client() as client:
            answers = await call_all(client, "POST", "/shares/release",
                                     {"ticket": token, "record_id": record_id})
        shares, rejected, offline = [], {}, []
        for i, answer in enumerate(answers, start=1):
            if isinstance(answer, Exception):
                offline.append(i)
            elif answer.status_code == 200:
                d = answer.json()
                shares.append(KeyShare(d["index"], base64.b64decode(d["left"]),
                                       base64.b64decode(d["right"]), d["key_version"]))
            else:
                detail = answer.json().get("detail", "") if answer.headers.get(
                    "content-type", "").startswith("application/json") else ""
                rejected[i] = detail.split(": ")[-1] if detail else f"http_{answer.status_code}"
        return shares, rejected, offline

    def with_rebuilt_key(shares: list[KeyShare], use_key):
        """Rebuild the master key from 5 shares and call use_key(key) once.
        A wrong (malicious) share gives a wrong key; the AES-GCM tag inside
        use_key detects it (KTD-2) and the next 5 shares are tried.
        Returns (result, shares used, suspect shares) or None if no 5 work."""
        failed: set[int] | None = None   # shares that were in EVERY failed combination
        for combo in itertools.combinations(sorted(shares, key=lambda s: s.index), THRESHOLD):
            used = [s.index for s in combo]
            try:
                master_key = splitter.combine(list(combo))
            except ValueError:          # e.g. shares of different key versions
                failed = set(used) if failed is None else failed & set(used)
                continue
            try:
                result = use_key(master_key)
            except DecryptionError:
                failed = set(used) if failed is None else failed & set(used)
                continue
            finally:
                # Drop the key at once. (Python cannot guarantee the bytes are
                # wiped from memory - a known limitation of the prototype.)
                del master_key
            # A share that was in every failed set but not in the good one is suspect
            return result, used, (sorted(failed - set(used)) if failed else [])
        return None

    def refuse(event: str, record_id: str, user, shares, rejected, offline):
        audit(logging.WARNING, event, reason="insufficient_shares", record_id=record_id,
              claimed_user=user, shares=len(shares), needed=THRESHOLD,
              rejected=rejected, offline=offline)
        raise HTTPException(503, {"reason": "insufficient_shares", "shares": len(shares),
                                  "needed": THRESHOLD, "rejected": rejected, "offline": offline})

    @app.post("/decrypt")
    async def decrypt(req: DecryptRequest) -> dict:
        started = time.perf_counter()
        try:
            record = EncryptedRecord.from_dict(req.envelope)
        except Exception:
            raise HTTPException(400, "malformed envelope")
        if record.record_id != req.record_id:
            raise HTTPException(400, "envelope belongs to another record")

        # 1. Ask all eight key services; 2. fewer than five shares: fail closed
        shares, rejected, offline = await collect_shares(req.ticket, req.record_id)
        user = _claimed_user(req.ticket)
        if len(shares) < THRESHOLD:
            refuse("decrypt_refused", req.record_id, user, shares, rejected, offline)

        # 3. Rebuild the key, unwrap the DEK, decrypt, drop the key
        encryptor = EnvelopeEncryptor()
        found = with_rebuilt_key(shares, lambda key: encryptor.decrypt(record, key))
        if found is None:
            audit(logging.ERROR, "decrypt_failed", reason="no_valid_key_combination",
                  record_id=req.record_id, claimed_user=user, shares=len(shares))
            raise HTTPException(500, {"reason": "integrity_failure"})
        plaintext, used, suspects = found
        ms = round((time.perf_counter() - started) * 1000)
        audit(logging.WARNING if suspects else logging.INFO, "record_decrypted",
              record_id=req.record_id, user_id=user, shares_used=used,
              shares_received=len(shares), rejected=rejected, offline=offline,
              suspect_shares=suspects, ms=ms)
        return {"record_id": req.record_id, "plaintext": plaintext.decode("utf-8"),
                "shares_used": used, "shares_received": len(shares),
                "rejected": rejected, "offline": offline, "suspect_shares": suspects, "ms": ms}

    @app.post("/encrypt")
    async def encrypt(req: EncryptRequest) -> dict:
        """Seal a NEW record: same ticket check and 5-of-8 rule as decryption.
        A fresh DEK encrypts the record; the master key wraps the DEK."""
        started = time.perf_counter()
        if key_check is None:
            # Without the key check we could not tell a wrong key from a right one
            # and might seal a record that nobody can ever open again.
            raise HTTPException(503, {"reason": "key_check_missing"})
        shares, rejected, offline = await collect_shares(req.ticket, req.record_id)
        user = _claimed_user(req.ticket)
        if len(shares) < THRESHOLD:
            refuse("encrypt_refused", req.record_id, user, shares, rejected, offline)

        encryptor = EnvelopeEncryptor()

        def seal(key: bytes):
            # First prove the key is right: it must open the key-check record
            encryptor.decrypt(key_check, key)
            return encryptor.encrypt(req.record_id, req.plaintext.encode("utf-8"), key)

        found = with_rebuilt_key(shares, seal)
        if found is None:
            audit(logging.ERROR, "encrypt_failed", reason="no_valid_key_combination",
                  record_id=req.record_id, claimed_user=user, shares=len(shares))
            raise HTTPException(500, {"reason": "integrity_failure"})
        envelope, used, suspects = found
        ms = round((time.perf_counter() - started) * 1000)
        audit(logging.WARNING if suspects else logging.INFO, "record_encrypted",
              record_id=req.record_id, user_id=user, shares_used=used,
              shares_received=len(shares), rejected=rejected, offline=offline,
              suspect_shares=suspects, ms=ms)
        return {"record_id": req.record_id, "envelope": envelope.to_dict(),
                "shares_used": used, "shares_received": len(shares),
                "rejected": rejected, "offline": offline, "suspect_shares": suspects, "ms": ms}

    async def _sync_epoch(client, services: list[dict]) -> int | None:
        """Bring key services that restarted with an older epoch up to date."""
        if not auth_url:
            return None
        try:
            r = await client.get(auth_url + "/epoch")
            current = r.json()
        except (httpx.HTTPError, ValueError):
            return None
        for svc in services:
            if svc["online"] and svc.get("epoch") is not None and svc["epoch"] < current["epoch"]:
                try:
                    await client.post(key_urls[svc["index"] - 1] + "/epoch",
                                      json={"notice": current["notice"]})
                    audit(logging.INFO, "epoch_resynced", service=svc["index"],
                          old=svc["epoch"], new=current["epoch"])
                    svc["epoch"] = current["epoch"]
                except httpx.HTTPError:
                    pass
        return current["epoch"]

    @app.get("/keys/status")
    async def keys_status() -> dict:
        async with make_client() as client:
            answers = await call_all(client, "GET", "/health")
            services = []
            for i, answer in enumerate(answers, start=1):
                if isinstance(answer, Exception) or answer.status_code != 200:
                    services.append({"index": i, "online": False})
                else:
                    h = answer.json()
                    services.append({"index": i, "online": True, "share_loaded": h.get("share_loaded"),
                                     "ticket_key_loaded": h.get("ticket_key_loaded"),
                                     "epoch": h.get("epoch")})
            auth_epoch = await _sync_epoch(client, services)
        ready = sum(1 for s in services if s["online"] and s.get("share_loaded"))
        return {"threshold": THRESHOLD, "total": TOTAL, "ready": ready,
                "margin": ready - THRESHOLD, "auth_epoch": auth_epoch, "services": services}

    @app.post("/epoch/broadcast")
    async def broadcast_epoch(req: BroadcastRequest) -> dict:
        async with make_client() as client:
            answers = await call_all(client, "POST", "/epoch", {"notice": req.notice})
        results = {}
        for i, a in enumerate(answers, start=1):
            results[i] = "offline" if isinstance(a, Exception) else (
                "ok" if a.status_code == 200 else f"refused_{a.status_code}")
        audit(logging.INFO, "epoch_broadcast", results=results)
        return {"results": results}

    @app.get("/audit")
    async def audit_events(limit: int = 100) -> list[dict]:
        events = [{**e, "source": SERVICE_NAME} for e in recent_events(limit)]
        async with make_client() as client:
            answers = await call_all(client, "GET", f"/audit?limit={limit}")
        for a in answers:
            if not isinstance(a, Exception) and a.status_code == 200:
                events.extend(a.json())
        return sorted(events, key=lambda e: e["time"])[-limit:]

    return app


def _load_key_check() -> EncryptedRecord | None:
    path = os.getenv("KEY_CHECK_FILE", "/run/secrets/key_check.json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return EncryptedRecord.from_dict(json.load(f))


def _key_urls() -> list[str]:
    raw = os.getenv("KEY_SERVICE_URLS", "")
    if raw:
        return [u.strip().rstrip("/") for u in raw.split(",") if u.strip()]
    return [f"http://key-service-{i}:8000" for i in range(1, TOTAL + 1)]


app = create_app(_key_urls(), auth_url=os.getenv("AUTH_URL", "http://auth_service:8000"),
                 key_check=_load_key_check())
