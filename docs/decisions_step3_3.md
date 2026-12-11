## KTD-10 Ask all eight key services at once, then try combinations (step 3.3)

**Context.** `combine()` returns a *wrong* key with no error if one share is wrong (KTD-2). 
Consequently, a compromised key service could prevent decryption by returning a corrupted share.

**Decision.** `crypto_service` sends the same ticket to all eight key services in parallel (2 s timeout), 
keeps each valid share, and tries 5-share combinations until the AES-GCM tag of the wrapped DEK verifies. 
A share that is in all the failed combinations but not in the successful one is reported as `suspect_shares` in the audit log (WARNING).

**Consequences.**
+ Malicious key service identified. Cannot stop decryption. 
+ Valid shares < 5 whows HTTP 503, “temporarily unavailable” (fail closed).
- At most C(8,5)=56 tries; in practice the first or second one works.
− Python cannot guarantee that the rebuilt key is wiped from memory, the reference is dropped immediately 
(`del`). (Future Work) This would be solved with an HSM.

## KTD-11 Synthetic demo records are encrypted at provisioning time (step 3.3)

**Decision.** `scripts/init_keys.py` encrypts five invented patient records using the master key while the key is still in memory, 
writes only the ciphertext and a masked hint (`secrets/demo_records.json`), 
then drops the key. `data_service` serves these until PostgreSQL arrives in step 4.

**Consequences.**
+ The envelope encryption used in the demo is the same as that of the real system. 
+ All data is synthetic, and no plaintext patient data is stored at any time.
- `init_keys.py` should be run again to generate new records and new keys to be used together.

## KTD-12 Prototype login and demo-only attack buttons (step 3.4)

**Decision.** In the Mid-Point demo, the web application chooses the user 
(synthetic `gp-1`, `gp-2`, `admin-1`) and sends the `user_id` to the `api_gateway` service. 
Also the gateway contains two attack buttons (replay and forged ticket) 
which do the real attack on the real services when `DEMO_MODE=1' is set.

**Consequences.**
+ The entire security path (ticket → 5 of 8 shares → decrypt) can be viewed in real time.
− No real authentication yet: password + TOTP sessions will replace user_id in WP3, as there is no real authentication yet.
  Outside the demo, `DEMO_MODE` should be set to `0`.

## KTD-13 Registering a patient uses the same 5-of-8 rule, plus a key check (step 3.5)

**Context.** Just like opening a new record, to seal a new record ` crypto_service` 
needs the master key which requires five shares and a valid ticket. 
However, during the sealing process there is no existing ciphertext to check 
the correctness of the rebuilt key. A malicious share would silently produce a record that can never be accessed anymore.

**Decision.**
1. `data_service` allocates a new record id; `auth_service` issues a "register" ticket only to a GP, indicating that GP as the treating GP, and rejecting any id that is already belongs to anyone (thus, "register" cannot be used to access the patient of another GP).
2. A small known record (`key_check.json`) is sealed in `init_keys.py`. The rebuilt key must open the key-check record before any new record is sealed, otherwise another combination of five shares is tried (like KTD-10).
3. Generate a new random DEK, use it to encrypt the record, and wrap the DEK with the master key. Throw away the key.
4. `data_service` is designed to store only ciphertext, wrapped DEK and a masked hint (`C. B•••E, born 1995`) and never overwrites existing record.

**Consequences.**
+ Data is never encrypted with the wrong key. + If there are less than five shares, no data is stored. 
+ The clear-text record exists only in memory, for a moment (gateway and crypto_service).
− New records and GP–patient links are kept in memory until PostgreSQL (step 4)

## KTD-14 "Behind the scenes" trace for the demo only

**Decision.** If `DEMO_MODE=1` is set, the gateway logs the last action (service, event and timestamp) in detail. This log is shown in the web application in a separate panel called "demo only". The GP's own screen still shows only the record or a plain message (need-to-know).
 No patient data, keys, shares or tickets are shown on this screen.
