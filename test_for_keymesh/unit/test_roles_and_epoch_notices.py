"""Step 3.2 library: role inside tickets and signed epoch notices."""
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keymesh_common.tickets import (SignedEpochNotice, SignedTicket, TicketError,
                                    TicketIssuer, TicketVerifier, sign_epoch, verify_epoch)

NOW = 1_800_000_000


@pytest.fixture
def sk():
    return Ed25519PrivateKey.generate()


def test_role_is_signed_into_the_ticket(sk):
    token = TicketIssuer(sk).issue("gp-1", "rec-1", 1, now=NOW, role="gp").encode()
    assert SignedTicket.decode(token).ticket.role == "gp"


def test_admin_ticket_refused_even_with_valid_signature(sk):
    admin_ticket = TicketIssuer(sk).issue("admin-1", "rec-1", 1, now=NOW, role="admin")
    with pytest.raises(TicketError, match="role_not_allowed"):
        TicketVerifier(sk.public_key()).verify(admin_ticket, record_id="rec-1", current_epoch=1,
                                               now=NOW, allowed_roles={"gp"})


def test_role_cannot_be_changed_after_signing(sk):
    import dataclasses
    t = TicketIssuer(sk).issue("admin-1", "rec-1", 1, now=NOW, role="admin")
    forged = SignedTicket(dataclasses.replace(t.ticket, role="gp"), t.signature)
    with pytest.raises(TicketError, match="bad_signature"):
        TicketVerifier(sk.public_key()).verify(forged, record_id="rec-1", current_epoch=1,
                                               now=NOW, allowed_roles={"gp"})


def test_epoch_notice_round_trip(sk):
    token = sign_epoch(sk, 4, now=NOW).encode()
    assert verify_epoch(sk.public_key(), SignedEpochNotice.decode(token)) == 4


def test_epoch_notice_from_other_key_rejected(sk):
    rogue = sign_epoch(Ed25519PrivateKey.generate(), 99, now=NOW)
    with pytest.raises(TicketError, match="bad_signature"):
        verify_epoch(sk.public_key(), rogue)


def test_ticket_and_notice_cannot_be_swapped(sk):
    ticket_token = TicketIssuer(sk).issue("gp-1", "rec-1", 1, now=NOW).encode()
    notice_token = sign_epoch(sk, 2, now=NOW).encode()
    with pytest.raises(TicketError, match="malformed"):
        SignedEpochNotice.decode(ticket_token)
    with pytest.raises(TicketError, match="malformed"):
        SignedTicket.decode(notice_token)
