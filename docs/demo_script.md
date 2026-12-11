# KeyMesh Mid-Point demo (about 3 minutes of the 5)

Tip: the **Behind the scenes** panel at the bottom shows every step of the last
action - scroll to it after each click

**Before:** Docker Desktop running → `docker compose up -d` → open http://localhost:8443
(test it 10 minutes before; record a backup video of the same steps).

| # | Do | Say |
|---|----|-----|
| 1 | Show the page: GP view left, Admin view right , 8 green key services | "The master key does not exist anywhere. It is split into 8 shares, one per key service; any 5 rebuild it." |
| 2 | GP view → Dr Demo One → "Open record" on `M. R•••A` | "The GP gets a signed, single-use ticket; all 8 key services check it; 5 shares rebuild the key for one moment." Point at the audit log: `ticket_issued`, 8 × `share_released`, `record_decrypted` |
| 3 | Terminal: `docker compose stop key-service-1 key-service-2 key-service-3` → open a record again | "Three services are down -it still works: 5 of 8." Tiles turn red, margin 0. |
| 4 | `docker compose stop key-service-4` → open a record | "Now only 4: the system fails closed. The GP sees a support code, never technical details; the admin sees why." |
| 5 | `docker compose start key-service-1 key-service-2 key-service-3 key-service-4` | Tiles turn green again. |
| 6 | **Simulate replay attack** | "A copied ticket is refused by all 8: `replayed`" |
| 7 | **Simulate forged ticket** | "A ticket signed with another key: `bad_signature`" |
| 8 | Switch GP to Dr Demo Two → open `M. R•••A` | "Not this GP's patient → no ticket" |
| 9 | **Admin tries to open a record** | "The admin can watch everything but can never read patient data -separation of duties, checked twice" |
| 9b | GP view → **+ Register new patient** → **Fill example** → **Register patient** | "The record is sealed with a new key (DEK) using 5 of 8 shares, and only ciphertext is stored." Point at **Behind the scenes**: 9 steps from the form to the list. Then **Open record** on the new patient |
| 10 | **Rotate epoch** | "If an account may be stolen, one click makes every older ticket useless at all 8 key services." |

**Be honest about what is next:** real login with MFA (WP3), PostgreSQL and blind-index
search (step 4), TLS (WP5). All data shown is synthetic.
