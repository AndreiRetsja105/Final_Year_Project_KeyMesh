"""Script for development (DEV) purposes only.

1. Generates a new master key, splits it using Shamir's scheme (5-of-8)
   and writes each share to its own file. The master key is never written to disk.
2. Generates the Ed25519 key pair for decryption tickets:
   the private key for the Authentication Service,
   the public key for the Key Services."""

from pathlib import Path

from keymesh_common.crypto import AesGcmCipher, ShamirKeySplitter
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


# Folders where the generated secrets will be saved
secrets_dir = Path("secrets")
shares_dir = secrets_dir / "shares"

# Create both folders if they do not already exist
shares_dir.mkdir(parents=True, exist_ok=True)

# --- Part 1: master key shares ---
# Create a new master key and split it into 8 parts
# At least 5 parts will be required to reconstruct the key
# Save each share into its own file
for share in ShamirKeySplitter(5, 8).split(AesGcmCipher.generate_key()):
    (shares_dir / f"share_{share.index}.txt").write_text(share.to_hex())
print(f"wrote 8 shares to {shares_dir}/")

# --- Part 2: ticket key pair ---
# Create a new Ed25519 key pair for signing decryption tickets
signing_key = Ed25519PrivateKey.generate()

# PRIVATE key: only the Authentication Service gets this file (it signs tickets)
private_pem = signing_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
(secrets_dir / "ticket_signing_key.pem").write_bytes(private_pem)

# PUBLIC key: every Key Service gets this file (it can verify, but never sign)
public_pem = signing_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
(secrets_dir / "ticket_public_key.pem").write_bytes(public_pem)

print(f"wrote ticket key pair to {secrets_dir}/")