## KTD-8 Signed epoch notices (step 3.2)

**Context.** After the admin rotates the security epoch, all eight key services
must learn the new value, but they sit on the isolated `keys` network and cannot
reach `auth_service`. Only `crypto_service` can reach them.

**Decision.** `auth_service` signs a short notice `{"type": "epoch_notice", "epoch": N}`
with the same Ed25519 key it uses for tickets. `crypto_service` only *carries* the
notice (step 3.3). Each key service verifies the signature with the public key it
already has, and accepts the epoch only if it is **higher** than its current one.

**Consequences.**
+ `crypto_service` cannot fake or lower the epoch (forged notice → 403, old notice → 409).
+ No new network path and no new key are needed.
+ The `type` field means a ticket can never be accepted as a notice, or the other way round.
− The epoch is kept in memory: if `auth_service` restarts it starts again at
  `CURRENT_EPOCH`, key services then refuse its tickets (`wrong_epoch`). This fails
  closed (safe), but needs persistent storage (PostgreSQL, step 4).

## KTD-9 Role in the ticket, checked twice (step 3.2)

**Decision.** The ticket carries the user's `role`. `auth_service` issues tickets only
to clinical roles (`gp`) and only for the GP's own patients. Each key service checks
the role **again** (`ALLOWED_ROLES=gp`).

**Consequences.**
+ Separation of duties: even if `auth_service` were tricked into signing an admin
  ticket, no key service would release a share (`role_not_allowed`).
− Until WP3, `auth_service` trusts the `user_id` sent by `api_gateway` (internal
  network only). Real sessions with password + TOTP replace this.
