## KTD-8 Signed epoch notices (step 3.2)

**Background.** Once the administrator rotates the security epoch all eight key services need to learn the new value. They can't access `auth_service` because they are on the isolated `keys` network. They are only available to the `crypto_service`


**Decision.** `auth_service` signs a short notice `{"type": "epoch_notice", "epoch": N}` with the same Ed25519 key used to sign tickets. `crypto_service` only contains the notice (step 3.3). The each key service only accepts the epoch if it is **higher** than the current one. And the signature is verified against the public key it already has control of.

**Consequences.**
+ The epoch cannot be forged or lowered by `crypto_service` (forged notice will return 403, old notice will return 409)
+ No new network path or key is required.
+ The `type` field means a ticket cannot be accepted as a notice, or vice versa.
− The epoch is stored in memory, so if `auth_service` restarts it will begin at `CURRENT_EPOCH`, and key services will not accept its tickets (`wrong_epoch`). This fails closed (safe), but needs persistent storage (e.g. PostgreSQL at step 4).

## KTD-9 Role in the ticket, checked twice (step 3.2)

**Decision.** The ticket is associated with the user’s `role`. `auth_service` only issues tickets to clinical roles (`gp`), and only to the GP’s own patients. Each key service re-validates the role (ALLOWED_ROLES=gp).

**Consequences.**
+ Separation of duties: even if `auth_service` is tricked into signing an admin ticket, no key service would release a share (`role_not_allowed`).
- The only identifier that `auth_service` trusts is the `user_id` passed by `api_gateway` until WP3 (internal network only).