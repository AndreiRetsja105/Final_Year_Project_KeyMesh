"""Script for development (DEV) purposes only.

1. Generates a new master key, splits it using Shamir's scheme (5-of-8)
   and writes each share to its own file. The master key is never written to disk.
2. Generates the Ed25519 key pair for decryption tickets:
   the private key for the Authentication Service,
   the public key for the Key Services.
3. (step 3.3) Encrypts a few SYNTHETIC patient records with that master key
   while it is still in memory, so the demo has something to open.
   Only the ciphertext is written (secrets/demo_records.json).
4. (step 3.5) Writes a small key-check record (secrets/key_check.json), so
   crypto_service can prove a rebuilt key is right before sealing new records."""

import json
from pathlib import Path

from keymesh_common.crypto import AesGcmCipher, EnvelopeEncryptor, ShamirKeySplitter
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


# place folders where the generated secrets will be saved
secrets_dir = Path("secrets")
shares_dir = secrets_dir / "shares"

# create both folders if they do not already exist
shares_dir.mkdir(parents=True, exist_ok=True)

# --- the part 1: master key shares ------------------------------
# create a new master key and split it into 8 parts
# it should at least 5 parts will be required to reconstruct the key
# save each share into its own file
master_key = AesGcmCipher.generate_key()
for share in ShamirKeySplitter(5, 8).split(master_key):
    (shares_dir / f"share_{share.index}.txt").write_text(share.to_hex())
print(f"wrote 8 shares to {shares_dir}/")

# --- the part 2: ticket key pair --------------------------------------
# create a new Ed25519 key pair for signing decryption tickets
signing_key = Ed25519PrivateKey.generate()

# private key: only the Authentication Service gets this file (it signs tickets)
private_pem = signing_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
(secrets_dir / "ticket_signing_key.pem").write_bytes(private_pem)

# public key: every Key Service gets this file (it can verify, but never sign)
public_pem = signing_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
(secrets_dir / "ticket_public_key.pem").write_bytes(public_pem)

print(f"wrote ticket key pair to {secrets_dir}/")

# --- the part 3: synthetic demo records, encrypted with the master key ---
# Every person, number and address below is invented. Here is a no real patient data/ all syntetic.
PATIENTS = [
    {"record_id": "rec-1", "hint": "M. R•••A, born 1986",
     "record": {"name": "Maria Rosca", "ihi": "DEMO-IHI-000001", "dob": "1986-10-23", "sex": "F",
                "address": "12 Example Lane, Dublin 8", "gp": "Dr Demo One",
                "allergies": ["Penicillin (rash)"], "conditions": ["Asthma (mild)"],
                "medications": ["Salbutamol inhaler 100 mcg, as needed"],
                "vaccinations": ["Influenza 2026-10"], "procedures": ["Appendectomy 2009"]}},
    {"record_id": "rec-2", "hint": "S. O•••Y, born 1952",
     "record": {"name": "Sean O'Leary", "ihi": "DEMO-IHI-000002", "dob": "1952-03-04", "sex": "M",
                "address": "3 Sample Road, Cork", "gp": "Dr ",
                "allergies": [], "conditions": ["Type 2 diabetes", "Hypertension"],
                "medications": ["Metformin 500 mg twice daily", "Ramipril 5 mg daily"],
                "vaccinations": ["Influenza 2026-10", "Pneumococcal 2020"],
                "procedures": ["Cataract surgery (right eye) 2021"]}},
    {"record_id": "rec-3", "hint": "A. N•••I, born 2001",
     "record": {"name": "Aoife Ní Bhriain", "ihi": "DEMO-IHI-000003", "dob": "2001-07-15", "sex": "F",
                "address": "Apt 4, Test Street, Galway", "gp": "Dr ",
                "allergies": ["Peanuts (anaphylaxis)"], "conditions": [],
                "medications": ["Adrenaline auto-injector 0.3 mg"],
                "vaccinations": ["HPV 2013", "COVID-19 2022"], "procedures": []}},
    {"record_id": "rec-4", "hint": "J. M•••Y, born 1978",
     "record": {"name": "John Murphy", "ihi": "DEMO-IHI-000004", "dob": "1978-01-30", "sex": "M",
                "address": "7 Placeholder Park, Limerick", "gp": "Dr Demo Two",
                "allergies": [], "conditions": ["Lower back pain"],
                "medications": ["Paracetamol 1 g as needed"],
                "vaccinations": ["Tetanus 2019"], "procedures": []}},
    {"record_id": "rec-5", "hint": "E. W•••H, born 1990",
     "record": {"name": "Emma Walsh", "ihi": "DEMO-IHI-000005", "dob": "1990-12-02", "sex": "F",
                "address": "21 Mock Avenue, Waterford", "gp": "Dr Demo Two",
                "allergies": ["Latex"], "conditions": ["Hypothyroidism"],
                "medications": ["Levothyroxine 75 mcg daily"],
                "vaccinations": ["Influenza 2026-10"], "procedures": ["Caesarean section 2019"]}},
]

encryptor = EnvelopeEncryptor()
demo = []
for p in PATIENTS:
    plaintext = json.dumps({**p["record"], "synthetic": True}).encode()
    envelope = encryptor.encrypt(p["record_id"], plaintext, master_key)
    demo.append({"record_id": p["record_id"], "hint": p["hint"], "envelope": envelope.to_dict()})
(secrets_dir / "demo_records.json").write_text(json.dumps(demo, indent=2))

# key check: a tiny known record. crypto_service must be able to open it with a
# rebuilt key before it seals any new record - so a wrong key is never used.
check = encryptor.encrypt("key-check", b"keymesh-key-check", master_key)
(secrets_dir / "key_check.json").write_text(json.dumps(check.to_dict(), indent=2))

# The master key exists only in memory and is dropped here
del master_key
print(f"wrote {len(demo)} encrypted synthetic records to {secrets_dir}/demo_records.json")
print(f"wrote key check to {secrets_dir}/key_check.json")
