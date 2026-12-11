"""init_keys.py: the synthetic demo records can be opened with any 5 shares,
and the file holds no readable patient data."""
import json
import subprocess
import sys
from pathlib import Path

from keymesh_common.crypto import EncryptedRecord, EnvelopeEncryptor, KeyShare, ShamirKeySplitter

ROOT = Path(__file__).resolve().parents[2]


def test_demo_records_decrypt_with_five_shares_and_hold_no_plaintext(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts" / "init_keys.py")], cwd=tmp_path,
                   check=True, capture_output=True)
    secrets = tmp_path / "secrets"
    raw = (secrets / "demo_records.json").read_text(encoding="utf-8")
    assert "Maria" not in raw and "Penicillin" not in raw          # only ciphertext + masked hints
    shares = [KeyShare.from_hex((secrets / "shares" / f"share_{i}.txt").read_text()) for i in (2, 4, 5, 7, 8)]
    key = ShamirKeySplitter(5, 8).combine(shares)
    for item in json.loads(raw):
        record = json.loads(EnvelopeEncryptor().decrypt(EncryptedRecord.from_dict(item["envelope"]), key))
        assert record["synthetic"] is True
