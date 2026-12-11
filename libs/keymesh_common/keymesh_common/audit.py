"""Audit log shared by all KeyMesh services.

One JSON line per security decision (ticket issued, share released, ticket
rejected, epoch rotated ...). It records WHO did WHAT and WHY - never keys,
shares, tickets or patient data.

Each service also keeps its most recent events in memory (GET /audit), so the
admin dashboard can show them live. Prototype only: a restart clears them; a
central, append-only log store is Future Work."""
import collections
import json
import logging
from datetime import datetime, timezone

audit_logger = logging.getLogger("keymesh.audit")
if not audit_logger.handlers:
    _handler = logging.StreamHandler()  # `docker compose logs <service>` shows it
    _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    audit_logger.addHandler(_handler)
    audit_logger.setLevel(logging.INFO)

# The last 500 events of THIS process, newest last
_recent: collections.deque = collections.deque(maxlen=500)


def audit(level: int, event: str, **fields) -> None:
    """Write one audit line, e.g. audit(logging.WARNING, "ticket_rejected", reason="replayed")."""
    _recent.append({"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    "level": logging.getLevelName(level), "event": event, **fields})
    audit_logger.log(level, json.dumps({"event": event, **fields}, sort_keys=True))


def recent_events(limit: int = 100) -> list[dict]:
    """The newest audit events of this process, oldest first."""
    return list(_recent)[-limit:]
