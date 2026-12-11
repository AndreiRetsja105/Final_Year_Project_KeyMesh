"""Key Service: one image, eight instances (KEY_SERVICE_INDEX = 1..8).

Each instance holds exactly ONE Shamir share of the master key and releases it
only for a valid, unused decryption ticket. It never talks to the database.

Step 3.2: the ticket must carry a clinical role (separation of duties), and the
security epoch can be raised at runtime by a notice signed by the Auth Service."""
import base64
import logging
import os

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from keymesh_common.audit import audit, recent_events
from keymesh_common.crypto import KeyShare
from keymesh_common.tickets import (SignedEpochNotice, SignedTicket, TicketError,
                                    TicketVerifier, verify_epoch)


class ShareRequest(BaseModel):
    ticket: str      # signed ticket from the Authentication Service
    record_id: str   # record that the user wants to decrypt


class ShareResponse(BaseModel):
    index: int        # number of this key service (x-coordinate of the share)
    key_version: int  # master key version
    # base64 of the two parts of the share (left and right half of the key)
    left: str
    right: str


class EpochRequest(BaseModel):
    notice: str      # signed epoch notice from the Authentication Service


def create_app(share: KeyShare | None, verifier: TicketVerifier | None,
               current_epoch: int = 1, index: int = 0,
               allowed_roles: set[str] | None = None) -> FastAPI:
    """Build the service. Tests call this directly to start eight key services
    in memory, each with its own share."""
    app = FastAPI(title=f"key-service-{index}")
    # Mutable state: the epoch can only move UP, through a signed notice
    state = {"epoch": current_epoch}
    # Roles that may receive a share (admin is never in this set)
    roles = allowed_roles if allowed_roles is not None else {"gp"}

    @app.get("/health")
    def health() -> dict:
        # A simple endpoint to check whether this service is running
        return {"service": "key_service", "index": index,
                "share_loaded": share is not None,
                "ticket_key_loaded": verifier is not None,
                "epoch": state["epoch"], "status": "ok"}

    @app.post("/shares/release", response_model=ShareResponse)
    def release_share(req: ShareRequest) -> ShareResponse:
        # Do not release anything if the service is not configured
        if share is None or verifier is None:
            raise HTTPException(503, "key service not provisioned")
        signed = None
        try:
            # Check signature, expiry, record, epoch, role and replay
            signed = SignedTicket.decode(req.ticket)
            ticket = verifier.verify(signed, record_id=req.record_id,
                                     current_epoch=state["epoch"], allowed_roles=roles)
        except TicketError as err:
            # Tripwire: every rejection is logged as a WARNING for the admin.
            # user_id is only "claimed" - the signature may be forged.
            audit(logging.WARNING, "ticket_rejected", service=index,
                  reason=err.reason, record_id=req.record_id,
                  claimed_user=signed.ticket.user_id if signed else None)
            raise HTTPException(403, f"ticket rejected: {err.reason}")
        audit(logging.INFO, "share_released", service=index,
              record_id=ticket.record_id, user_id=ticket.user_id, role=ticket.role,
              ticket_id=ticket.ticket_id[:8], epoch=ticket.epoch)
        # Bytes cannot travel in JSON, so they are ENCODED as base64.
        return ShareResponse(index=share.index, key_version=share.key_version,
                             left=base64.b64encode(share.left).decode(),
                             right=base64.b64encode(share.right).decode())

    @app.post("/epoch")
    def update_epoch(req: EpochRequest) -> dict:
        """Accept a new epoch only if the Auth Service signed it and it is higher."""
        if verifier is None:
            raise HTTPException(503, "key service not provisioned")
        try:
            new_epoch = verify_epoch(verifier.public_key, SignedEpochNotice.decode(req.notice))
        except TicketError as err:
            audit(logging.WARNING, "epoch_rejected", service=index, reason=err.reason)
            raise HTTPException(403, f"epoch notice rejected: {err.reason}")
        if new_epoch < state["epoch"]:
            # An old (but genuine) notice must not bring back old tickets
            audit(logging.WARNING, "epoch_rejected", service=index, reason="rollback",
                  current=state["epoch"], offered=new_epoch)
            raise HTTPException(409, "epoch rollback refused")
        updated = new_epoch > state["epoch"]
        if updated:
            audit(logging.INFO, "epoch_updated", service=index,
                  old=state["epoch"], new=new_epoch)
            state["epoch"] = new_epoch
        return {"index": index, "epoch": state["epoch"], "updated": updated}

    @app.get("/audit")
    def audit_events(limit: int = 100) -> list[dict]:
        # Recent security events of THIS key service (for the admin dashboard)
        return [{**e, "source": f"key-service-{index}"} for e in recent_events(limit)]

    return app


def _load_share() -> KeyShare | None:
    # The path where this Key Service finds its share of the key
    path = os.getenv("SHARE_FILE", "/run/secrets/key_share")
    # If the share file does not exist, the service starts without a share
    if not os.path.exists(path):
        return None
    # Read the share from the file and convert it into a KeyShare object
    with open(path) as f:
        return KeyShare.from_hex(f.read().strip())


def _load_verifier() -> TicketVerifier | None:
    # The public key is used to verify whether an access ticket is valid.
    # First choice: a mounted file (docker compose). Fallback: environment variable.
    path = os.getenv("TICKET_PUBLIC_KEY_FILE", "/run/secrets/ticket_public_key.pem")
    if os.path.exists(path):
        with open(path, "rb") as f:
            pem = f.read()
    else:
        pem = os.getenv("TICKET_PUBLIC_KEY_PEM", "").encode()
    if not pem:
        return None
    return TicketVerifier(load_pem_public_key(pem))


app = create_app(_load_share(), _load_verifier(),
                 current_epoch=int(os.getenv("CURRENT_EPOCH", "1")),
                 index=int(os.getenv("KEY_SERVICE_INDEX", "0")),
                 allowed_roles=set(os.getenv("ALLOWED_ROLES", "gp").split(",")))
