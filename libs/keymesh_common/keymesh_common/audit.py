"""Audit log shared by all KeyMesh services.

One JSON line per security decision (ticket issued, share released, ticket
rejected, epoch rotated ...). It records WHO did WHAT and WHY - never keys,
shares, tickets or patient data."""
import json
import logging

audit_logger = logging.getLogger("keymesh.audit")
if not audit_logger.handlers:
    _handler = logging.StreamHandler()  # `docker compose logs <service>` shows it
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    audit_logger.addHandler(_handler)
    audit_logger.setLevel(logging.INFO)


def audit(level: int, event: str, **fields) -> None:
    """Write one audit line, e.g. audit(logging.WARNING, "ticket_rejected", reason="replayed")."""
    audit_logger.log(level, json.dumps({"event": event, **fields}, sort_keys=True))
