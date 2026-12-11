"""Data Service (steps 3.3 + 3.5, demo version).

Holds ENCRYPTED records only - it never sees a key and cannot read them.
For the Mid-Point demo the records start from secrets/demo_records.json
(created by scripts/init_keys.py); records registered in the web app are kept
in memory. Step 4 replaces both with PostgreSQL and blind-index search."""
import json
import logging
import os
import re
import threading

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from keymesh_common.audit import audit, recent_events

SERVICE_NAME = "data_service"
ENVELOPE_FIELDS = {"record_id", "key_version", "data_nonce", "ciphertext", "dek_nonce", "wrapped_dek"}


class NewRecord(BaseModel):
    record_id: str
    hint: str            # masked, e.g. "M. R•••A, born 1986"
    envelope: dict       # ciphertext + wrapped DEK from crypto_service


def create_app(records: list[dict]) -> FastAPI:
    app = FastAPI(title=SERVICE_NAME)
    by_id = {r["record_id"]: r for r in records}
    reserved: set[str] = set()
    lock = threading.Lock()

    @app.get("/health")
    def health() -> dict:
        # A simple check of whether a service is running
        return {"service": SERVICE_NAME, "instance": os.getenv("INSTANCE_ID", "1"),
                "records": len(by_id), "status": "ok"}

    @app.get("/records")
    def list_records() -> list[dict]:
        # Only the id and a masked hint - never the encrypted content
        return [{"record_id": r["record_id"], "hint": r["hint"]} for r in by_id.values()]

    @app.get("/records/{record_id}")
    def get_record(record_id: str) -> dict:
        if record_id not in by_id:
            raise HTTPException(404, "record not found")
        return by_id[record_id]

    @app.post("/records/next-id")
    def next_id() -> dict:
        """Reserve a new, unused record id (rec-6, rec-7 ...)."""
        with lock:
            numbers = [int(m.group(1)) for rid in list(by_id) + list(reserved)
                       if (m := re.fullmatch(r"rec-(\d+)", rid))]
            rid = f"rec-{max(numbers, default=0) + 1}"
            reserved.add(rid)
        return {"record_id": rid}

    @app.post("/records", status_code=201)
    def store_record(req: NewRecord) -> dict:
        """Store a sealed record. Never overwrites: an existing id is refused."""
        if set(req.envelope) != ENVELOPE_FIELDS or req.envelope["record_id"] != req.record_id:
            raise HTTPException(400, "not an encrypted record for this id")
        with lock:
            if req.record_id in by_id:
                audit(logging.WARNING, "record_store_refused", reason="already_exists",
                      record_id=req.record_id)
                raise HTTPException(409, "record already exists")
            by_id[req.record_id] = {"record_id": req.record_id, "hint": req.hint,
                                    "envelope": req.envelope}
            reserved.discard(req.record_id)
        audit(logging.INFO, "record_stored", record_id=req.record_id, hint=req.hint)
        return {"record_id": req.record_id, "stored": True}

    @app.get("/audit")
    def audit_events(limit: int = 100) -> list[dict]:
        return [{**e, "source": SERVICE_NAME} for e in recent_events(limit)]

    return app


def _load_records() -> list[dict]:
    path = os.getenv("DEMO_RECORDS_FILE", "/run/secrets/demo_records.json")
    if not os.path.exists(path) or os.path.isdir(path):
        return []
    with open(path, encoding="utf-8") as f:
        return json.load(f)


app = create_app(_load_records())
