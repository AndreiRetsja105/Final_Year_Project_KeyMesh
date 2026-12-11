"""Authentication Service (step 3.2).

decides WHO may decrypt WHICH record, and if allowed signs a short-lived,
single-use decryption ticket with the private Ed25519 key. It is the only
service that holds the private ticket key.

It also owns the security epoch: the admin can rotate it, which makes every
ticket issued before that moment useless at all eight key services.

NOTE (prototype): the caller (api_gateway) passes user_id. Real sessions with
password + TOTP replace this in WP3. Users come from a SYNTHETIC demo file."""
import json
import logging
import os
import threading
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (Encoding, PublicFormat,
                                                          load_pem_private_key)
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from keymesh_common.audit import audit, recent_events
from keymesh_common.tickets import TicketIssuer, sign_epoch

SERVICE_NAME = "authentication_service"
CLINICAL_ROLES = {"gp"}   # roles that may open patient records


class TicketRequest(BaseModel):
    user_id: str     # who wants to open the record (from the session, WP3)
    record_id: str   # which record


class RotateRequest(BaseModel):
    user_id: str     # must be an admin


def create_app(signing_key: Ed25519PrivateKey | None, users: dict,
               epoch: int = 1, ttl_seconds: int = 30) -> FastAPI:
    app = FastAPI(title=SERVICE_NAME)
    issuer = TicketIssuer(signing_key, ttl_seconds) if signing_key else None
    state = {"epoch": epoch}
    lock = threading.Lock()   # two admins rotating at once must not lose an update

    def require_key() -> None:
        if signing_key is None:
            raise HTTPException(503, "auth service not provisioned")

    @app.get("/health")
    def health() -> dict:
        return {"service": SERVICE_NAME, "instance": os.getenv("INSTANCE_ID", "1"),
                "signing_key_loaded": signing_key is not None,
                "epoch": state["epoch"], "users": len(users), "status": "ok"}

    @app.get("/users")
    def list_users() -> list[dict]:
        # synthetic demo users for the login picker (no secrets, no patient lists)
        return [{"user_id": uid, "name": u["name"], "role": u["role"]} for uid, u in users.items()]

    @app.get("/audit")
    def audit_events(limit: int = 100) -> list[dict]:
        return [{**e, "source": "auth_service"} for e in recent_events(limit)]

    @app.post("/tickets")
    def issue_ticket(req: TicketRequest) -> dict:
        require_key()
        user = users.get(req.user_id)
        # 1. is this a known user?
        if user is None:
            audit(logging.WARNING, "ticket_refused", reason="unknown_user",
                  user_id=req.user_id, record_id=req.record_id)
            raise HTTPException(401, "unknown user")
        # 2. separation of duties: only clinical roles may decrypt
        if user["role"] not in CLINICAL_ROLES:
            audit(logging.WARNING, "ticket_refused", reason="role_cannot_decrypt",
                  user_id=req.user_id, role=user["role"], record_id=req.record_id)
            raise HTTPException(403, f"role '{user['role']}' cannot open patient records")
        # 3. access rule: does this GP treat this patient?
        if req.record_id not in user.get("patients", []):
            audit(logging.WARNING, "ticket_refused", reason="not_treating",
                  user_id=req.user_id, role=user["role"], record_id=req.record_id)
            raise HTTPException(403, "you do not have access to this record")
        # 4. everything is fine: sign a ticket for exactly this user, record and epoch
        signed = issuer.issue(req.user_id, req.record_id, state["epoch"], role=user["role"])
        audit(logging.INFO, "ticket_issued", purpose="open", user_id=req.user_id, role=user["role"],
              record_id=req.record_id, epoch=state["epoch"],
              ticket_id=signed.ticket.ticket_id[:8])
        return {"ticket": signed.encode(), "epoch": state["epoch"],
                "expires_at": signed.ticket.expires_at}

    @app.post("/tickets/register")
    def register_ticket(req: TicketRequest) -> dict:
        """ticket to SEAL a new patient record (step 3.5).
        only a GP may register; the GP who registers becomes the treating GP
        a record id that already belongs to anyone is refused, so this can
        never be used to get a ticket for somebody else's patient."""
        require_key()
        user = users.get(req.user_id)
        if user is None:
            audit(logging.WARNING, "ticket_refused", reason="unknown_user", purpose="register",
                  user_id=req.user_id, record_id=req.record_id)
            raise HTTPException(401, "unknown user")
        if user["role"] not in CLINICAL_ROLES:
            audit(logging.WARNING, "ticket_refused", reason="role_cannot_register", purpose="register",
                  user_id=req.user_id, role=user["role"], record_id=req.record_id)
            raise HTTPException(403, f"role '{user['role']}' cannot register patients")
        with lock:
            taken = any(req.record_id in u.get("patients", []) for u in users.values())
            if not taken:
                user.setdefault("patients", []).append(req.record_id)
        if taken:
            audit(logging.WARNING, "ticket_refused", reason="record_already_assigned", purpose="register",
                  user_id=req.user_id, role=user["role"], record_id=req.record_id)
            raise HTTPException(409, "record id already in use")
        signed = issuer.issue(req.user_id, req.record_id, state["epoch"], role=user["role"])
        audit(logging.INFO, "ticket_issued", purpose="register", user_id=req.user_id,
              role=user["role"], record_id=req.record_id, epoch=state["epoch"],
              ticket_id=signed.ticket.ticket_id[:8])
        return {"ticket": signed.encode(), "epoch": state["epoch"],
                "expires_at": signed.ticket.expires_at}

    @app.get("/tickets/public-key")
    def public_key() -> dict:
        require_key()
        pem = signing_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        return {"public_key_pem": pem.decode()}

    @app.get("/epoch")
    def current_epoch() -> dict:
        # the signed notice lets crypto_service tell the key services the
        # current epoch -after a key service restarts.
        require_key()
        return {"epoch": state["epoch"], "notice": sign_epoch(signing_key, state["epoch"]).encode()}

    @app.post("/epoch/rotate")
    def rotate_epoch(req: RotateRequest) -> dict:
        require_key()
        user = users.get(req.user_id)
        if user is None or user["role"] != "admin":
            audit(logging.WARNING, "epoch_rotate_refused", user_id=req.user_id,
                  role=user["role"] if user else None)
            raise HTTPException(403, "only an admin can rotate the epoch")
        with lock:
            old = state["epoch"]
            state["epoch"] = old + 1
            new = state["epoch"]
        audit(logging.WARNING, "epoch_rotated", user_id=req.user_id, old=old, new=new)
        return {"epoch": new, "notice": sign_epoch(signing_key, new).encode()}

    return app


def _load_signing_key() -> Ed25519PrivateKey | None:
    path = os.getenv("TICKET_SIGNING_KEY_FILE", "/run/secrets/ticket_signing_key.pem")
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        return load_pem_private_key(f.read(), password=None)


def _load_users() -> dict:
    default = Path(__file__).with_name("demo_users.json")
    path = Path(os.getenv("DEMO_USERS_FILE", str(default)))
    data = json.loads(path.read_text(encoding="utf-8"))
    return {k: v for k, v in data.items() if not k.startswith("_")}


app = create_app(_load_signing_key(), _load_users(),
                 epoch=int(os.getenv("CURRENT_EPOCH", "1")),
                 ttl_seconds=int(os.getenv("TICKET_TTL_SECONDS", "30")))
