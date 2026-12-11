"""API Gateway (steps 3.4 + 3.5): the only service with a published port (8443).

It serves the KeyMesh demo web app (static/) and turns each click into calls
to the internal services:

  open record     = auth_service (ticket) -> data_service (ciphertext)
                    -> crypto_service (5 of 8 shares, decrypt)
  register patient = check form -> data_service (new id) -> auth_service
                    (ticket, GP becomes treating GP) -> crypto_service
                    (5 of 8 shares, encrypt with a new DEK) -> data_service (store)

The GP only ever gets the record or a plain message - never shares, key
services or tickets (need-to-know). The admin gets status and audit, never
patient data.

DEMO_MODE=1 adds two attack buttons and a "behind the scenes" trace of the
last action (GET /api/demo/trace), so examiners can follow every step.
The trace never contains patient data, keys, shares or tickets.

PROTOTYPE NOTE: the user is chosen in the web app (user_id in the request).
Real sessions with password + TOTP replace this in WP3. TLS comes in WP5."""
import json
import os
import time
from datetime import date
from pathlib import Path
from typing import Callable, Literal

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from keymesh_common.tickets import TicketIssuer

SERVICE_NAME = "api_gateway"
STATIC = Path(__file__).with_name("static")


class UserRequest(BaseModel):
    user_id: str


class DemoRequest(BaseModel):
    user_id: str = "gp-1"
    record_id: str = "rec-1"


class PatientForm(BaseModel):
    """New patient (synthetic). Fields follow the HSE IHI core identity fields
    and the HIQA patient summary sections. Checked here, before anything is sealed."""
    first_name: str = Field(min_length=1, max_length=50)
    last_name: str = Field(min_length=2, max_length=50)
    dob: date
    sex: Literal["F", "M", "X"]
    address: str = Field(default="", max_length=120)
    allergies: list[str] = Field(default_factory=list, max_length=20)
    conditions: list[str] = Field(default_factory=list, max_length=20)
    medications: list[str] = Field(default_factory=list, max_length=20)
    vaccinations: list[str] = Field(default_factory=list, max_length=20)
    procedures: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("first_name", "last_name", "address")
    @classmethod
    def strip(cls, v: str) -> str:
        return v.strip()

    @field_validator("dob")
    @classmethod
    def not_in_future(cls, v: date) -> date:
        if v > date.today() or v.year < 1900:
            raise ValueError("date of birth must be between 1900 and today")
        return v

    @field_validator("allergies", "conditions", "medications", "vaccinations", "procedures")
    @classmethod
    def clean_list(cls, items: list[str]) -> list[str]:
        cleaned = [i.strip() for i in items if i and i.strip()]
        if any(len(i) > 100 for i in cleaned):
            raise ValueError("each entry must be at most 100 characters")
        return cleaned


class RegisterRequest(BaseModel):
    user_id: str
    patient: PatientForm


def masked_hint(first: str, last: str, dob: date) -> str:
    """'Maria', 'Rosca', 1986-10-23 -> 'M. R•••A, born 1986'
    The only thing data_service ever knows about the patient in clear text."""
    return f"{first[0].upper()}. {last[0].upper()}•••{last[-1].upper()}, born {dob.year}"


class Trace:
    """Step-by-step record of one action, for the demo 'behind the scenes' panel.
    Only service names, outcomes, counts and timings - no patient data, no keys."""

    def __init__(self, action: str, user_id: str):
        self.action, self.user_id, self.steps = action, user_id, []
        self.started = time.perf_counter()
        self.last = self.started

    def step(self, service: str, title: str, detail: str = "", ok: bool = True) -> None:
        now = time.perf_counter()
        self.steps.append({"n": len(self.steps) + 1, "service": service, "title": title,
                           "detail": detail, "ok": ok, "ms": round((now - self.last) * 1000)})
        self.last = now

    def as_dict(self, outcome: str) -> dict:
        return {"action": self.action, "user_id": self.user_id, "outcome": outcome,
                "total_ms": round((time.perf_counter() - self.started) * 1000),
                "at": time.strftime("%H:%M:%S"), "steps": self.steps}


def _shares_text(body: dict) -> str:
    """'5 of 8 shares: 1,2,3,4,5 · 3 offline · 0 refused' (no share bytes)."""
    parts = [f"used shares from key services {', '.join(map(str, body.get('shares_used', [])))}"]
    if body.get("offline"):
        parts.append(f"offline: {', '.join(map(str, body['offline']))}")
    if body.get("rejected"):
        parts.append("refused: " + ", ".join(f"{k}={v}" for k, v in body["rejected"].items()))
    if body.get("suspect_shares"):
        parts.append(f"suspect share: {body['suspect_shares']}")
    return " · ".join(parts)


def _refusal_text(detail) -> str:
    if not isinstance(detail, dict):
        return str(detail or "no answer")
    text = f"only {detail.get('shares', 0)} of {detail.get('needed', 5)} shares"
    if detail.get("offline"):
        text += f" · offline: {', '.join(map(str, detail['offline']))}"
    if detail.get("rejected"):
        reasons = sorted(set(detail["rejected"].values()))
        text += f" · refused by {len(detail['rejected'])} ({', '.join(reasons)})"
    return text


def create_app(auth_url: str, data_url: str, crypto_url: str,
               client_factory: Callable[[], httpx.AsyncClient] | None = None,
               demo_mode: bool = False) -> FastAPI:
    app = FastAPI(title=SERVICE_NAME)
    make_client = client_factory or (lambda: httpx.AsyncClient(timeout=5.0))
    last_trace: dict = {}

    def keep(trace: Trace, outcome: str) -> None:
        if demo_mode:
            last_trace.clear()
            last_trace.update(trace.as_dict(outcome))

    async def get_json(client, url):
        try:
            r = await client.get(url)
        except httpx.HTTPError:
            raise HTTPException(502, "internal service unavailable")
        return r

    async def require_admin(client, user_id: str) -> None:
        users = (await get_json(client, auth_url + "/users")).json()
        if not any(u["user_id"] == user_id and u["role"] == "admin" for u in users):
            raise HTTPException(403, "admin only")

    def support_code(record_id: str) -> str:
        return f"KM-{int(time.time()) % 1_000_000:06d}-{record_id.split('-')[-1].zfill(4)}"

    async def open_record(client, user_id: str, record_id: str, token: str | None = None,
                          trace: Trace | None = None):
        """Returns (http_status, body for the web app)."""
        trace = trace or Trace("open record", user_id)
        trace.step("web app", "GP clicks “Open record”", f"record {record_id}")
        if token is None:
            t = await client.post(auth_url + "/tickets", json={"user_id": user_id, "record_id": record_id})
            if t.status_code != 200:
                trace.step("auth_service", "Ticket refused", t.json().get("detail", ""), ok=False)
                keep(trace, "denied")
                return t.status_code, {"outcome": "denied", "message": t.json().get("detail", "access denied")}
            token = t.json()["ticket"]
            trace.step("auth_service", "Access rule checked, ticket signed",
                       "role and “does this GP treat this patient?” · Ed25519 · single use · 30 s")
        else:
            trace.step("attacker", "Ticket supplied by the caller", "not issued for this request")
        d = await get_json(client, f"{data_url}/records/{record_id}")
        if d.status_code == 404:
            trace.step("data_service", "Record not found", ok=False)
            keep(trace, "not_found")
            return 404, {"outcome": "not_found", "message": "record not found"}
        trace.step("data_service", "Encrypted record fetched", "ciphertext + wrapped DEK only")
        try:
            c = await client.post(crypto_url + "/decrypt", json={
                "ticket": token, "record_id": record_id, "envelope": d.json()["envelope"]})
        except httpx.HTTPError:
            c = None
        if c is not None and c.status_code == 200:
            body = c.json()
            trace.step("key services", f"{body['shares_received']} of 8 checked the ticket and released a share",
                       _shares_text(body))
            trace.step("crypto_service", "Master key rebuilt, DEK unwrapped, record decrypted, key dropped",
                       f"AES-256-GCM · {body['ms']} ms inside crypto_service")
            trace.step("web app", "Record shown to the GP", "access written to the audit log")
            keep(trace, "opened")
            return 200, {"outcome": "opened", "record": json.loads(body["plaintext"])}
        # Fail closed. The GP gets a support code, the details go to the audit log.
        detail = c.json().get("detail") if c is not None else {"reason": "crypto_service_unavailable"}
        trace.step("key services", "Not enough shares - fail closed", _refusal_text(detail), ok=False)
        trace.step("web app", "GP sees “temporarily unavailable” + support code", "admin sees the reason", ok=False)
        keep(trace, "unavailable")
        return 503, {"outcome": "unavailable", "support_code": support_code(record_id),
                     "message": "This record is temporarily unavailable.", "_detail": detail}

    # The web app: index.html + /static/css/style.css + /static/js/app.js
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/health")
    def health() -> dict:
        return {"service": SERVICE_NAME, "instance": os.getenv("INSTANCE_ID", "1"),
                "demo_mode": demo_mode, "status": "ok"}

    @app.get("/api/users")
    async def users():
        async with make_client() as client:
            return (await get_json(client, auth_url + "/users")).json()

    @app.get("/api/records")
    async def records():
        async with make_client() as client:
            return (await get_json(client, data_url + "/records")).json()

    @app.post("/api/records/{record_id}/open")
    async def open_endpoint(record_id: str, req: UserRequest):
        async with make_client() as client:
            status, body = await open_record(client, req.user_id, record_id)
        body.pop("_detail", None)          # need-to-know: no internals for the GP
        return JSONResponse(body, status_code=status)

    @app.post("/api/patients")
    async def register_patient(req: RegisterRequest):
        """Register a new patient from start to end (step 3.5)."""
        p = req.patient
        trace = Trace("register patient", req.user_id)
        trace.step("web app", "GP fills in the form and presses “Register”",
                   "6 identity fields + 5 summary sections")
        trace.step("api_gateway", "Form checked", "required fields, date of birth, lengths")
        async with make_client() as client:
            # 1. A new, unused record id
            rid = (await client.post(data_url + "/records/next-id")).json()["record_id"]
            trace.step("data_service", "New record id reserved", rid)
            # 2. Ticket to seal it; the GP becomes the treating GP
            t = await client.post(auth_url + "/tickets/register",
                                  json={"user_id": req.user_id, "record_id": rid})
            if t.status_code != 200:
                trace.step("auth_service", "Registration refused", t.json().get("detail", ""), ok=False)
                keep(trace, "denied")
                return JSONResponse({"outcome": "denied", "message": t.json().get("detail")},
                                    status_code=t.status_code)
            trace.step("auth_service", "Role checked, GP linked to the patient, ticket signed",
                       "Ed25519 · single use · 30 s")
            # 3. The record in clear exists only here and in crypto_service's memory
            hint = masked_hint(p.first_name, p.last_name, p.dob)
            record = {"name": f"{p.first_name} {p.last_name}", "ihi": f"DEMO-IHI-{rid.split('-')[-1].zfill(6)}",
                      "dob": p.dob.isoformat(), "sex": p.sex, "address": p.address,
                      "gp": req.user_id, "allergies": p.allergies, "conditions": p.conditions,
                      "medications": p.medications, "vaccinations": p.vaccinations,
                      "procedures": p.procedures, "synthetic": True}
            trace.step("api_gateway", "Masked hint made", f"{hint} (the only clear text that is stored)")
            try:
                c = await client.post(crypto_url + "/encrypt", json={
                    "ticket": t.json()["ticket"], "record_id": rid, "plaintext": json.dumps(record)})
            except httpx.HTTPError:
                c = None
            if c is None or c.status_code != 200:
                detail = c.json().get("detail") if c is not None else {"reason": "crypto_service_unavailable"}
                trace.step("key services", "Not enough shares - nothing was stored", _refusal_text(detail), ok=False)
                keep(trace, "unavailable")
                return JSONResponse({"outcome": "unavailable", "support_code": support_code(rid),
                                     "message": "The patient could not be saved. Nothing was stored."},
                                    status_code=503)
            body = c.json()
            trace.step("key services", f"{body['shares_received']} of 8 checked the ticket and released a share",
                       _shares_text(body))
            trace.step("crypto_service", "Key rebuilt and verified, record sealed, key dropped",
                       f"new random DEK · AES-256-GCM · DEK wrapped by the master key · {body['ms']} ms")
            s = await client.post(data_url + "/records", json={"record_id": rid, "hint": hint,
                                                               "envelope": body["envelope"]})
            if s.status_code != 201:
                trace.step("data_service", "Store refused", s.json().get("detail", ""), ok=False)
                keep(trace, "failed")
                return JSONResponse({"outcome": "failed", "message": "The patient could not be saved."},
                                    status_code=500)
            trace.step("data_service", "Encrypted record stored", "ciphertext + wrapped DEK + masked hint")
            trace.step("web app", "Patient appears in the list", "only the treating GP can open it")
        keep(trace, "registered")
        return JSONResponse({"outcome": "registered", "record_id": rid, "hint": hint}, status_code=201)

    @app.get("/api/admin/status")
    async def admin_status(user_id: str):
        async with make_client() as client:
            await require_admin(client, user_id)
            return (await get_json(client, crypto_url + "/keys/status")).json()

    @app.get("/api/admin/audit")
    async def admin_audit(user_id: str, limit: int = 60):
        async with make_client() as client:
            await require_admin(client, user_id)
            events = []
            for url in (auth_url, data_url, crypto_url):
                try:
                    r = await client.get(f"{url}/audit?limit={limit}")
                    if r.status_code == 200:
                        events.extend(r.json())
                except httpx.HTTPError:
                    pass
        events.sort(key=lambda e: e["time"], reverse=True)
        return events[:limit]

    @app.post("/api/admin/rotate")
    async def admin_rotate(req: UserRequest):
        async with make_client() as client:
            r = await client.post(auth_url + "/epoch/rotate", json={"user_id": req.user_id})
            if r.status_code != 200:
                raise HTTPException(r.status_code, r.json().get("detail"))
            body = r.json()
            b = await client.post(crypto_url + "/epoch/broadcast", json={"notice": body["notice"]})
        return {"epoch": body["epoch"], "key_services": b.json()["results"]}

    # ---- Demo-only (DEMO_MODE=1): attack buttons and the behind-the-scenes trace ----
    if demo_mode:
        @app.get("/api/demo/trace")
        def demo_trace():
            # Empty until the first action (open, register, attack)
            return last_trace or {"steps": []}

        @app.post("/api/demo/replay")
        async def demo_replay(req: DemoRequest):
            """An attacker copies a ticket that was already used, and sends it again."""
            async with make_client() as client:
                t = await client.post(auth_url + "/tickets",
                                      json={"user_id": req.user_id, "record_id": req.record_id})
                if t.status_code != 200:
                    raise HTTPException(t.status_code, t.json().get("detail"))
                token = t.json()["ticket"]
                first, _ = await open_record(client, req.user_id, req.record_id, token)
                second, body = await open_record(client, req.user_id, req.record_id, token,
                                                 trace=Trace("replay attack", "attacker"))
            return {"attack": "replay", "first_use": first, "replay": second,
                    "blocked": second != 200, "detail": body.get("_detail")}

        @app.post("/api/demo/forged")
        async def demo_forged(req: DemoRequest):
            """An attacker signs a ticket with their own key (not auth_service's)."""
            token = TicketIssuer(Ed25519PrivateKey.generate()).issue(
                req.user_id, req.record_id, 1).encode()
            async with make_client() as client:
                status, body = await open_record(client, req.user_id, req.record_id, token,
                                                 trace=Trace("forged ticket attack", "attacker"))
            return {"attack": "forged_ticket", "status": status,
                    "blocked": status != 200, "detail": body.get("_detail")}

    return app


app = create_app(os.getenv("AUTH_URL", "http://auth_service:8000"),
                 os.getenv("DATA_URL", "http://data_service:8000"),
                 os.getenv("CRYPTO_URL", "http://crypto_service:8000"),
                 demo_mode=os.getenv("DEMO_MODE", "0") == "1")
