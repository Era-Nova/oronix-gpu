#!/usr/bin/env python3
"""End-to-end OpenSSL ECDSA P-256 sign/verify/tamper-reject tests (scripts/sign_catalog.py)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.sign_catalog import export_spki_base64, sign_file, verify_file


class SignCatalogTests(unittest.TestCase):
    def test_ecdsa_p256_sign_verify_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-sign-test-") as tmp:
            tmp_dir = Path(tmp)
            priv = tmp_dir / "test.key"
            pub = tmp_dir / "test.pub.pem"
            subprocess.run(
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["openssl", "ec", "-in", str(priv), "-pubout", "-out", str(pub)],
                check=True,
                capture_output=True,
            )

            payload = tmp_dir / "index.json"
            payload.write_text('{"schemaVersion":2,"catalogSeq":1}\n', encoding="utf-8")
            sig = tmp_dir / "index.json.sig"

            b64 = sign_file(payload, sig, priv)
            self.assertGreater(len(b64), 64)
            self.assertTrue(verify_file(payload, sig, pub))

            # Tampering a single byte must fail verification
            payload.write_text('{"schemaVersion":2,"catalogSeq":2}\n', encoding="utf-8")
            self.assertFalse(verify_file(payload, sig, pub))

            # SPKI export should yield a valid Base64 public key string
            spki = export_spki_base64(pub)
            self.assertGreater(len(spki), 80)


if __name__ == "__main__":
    unittest.main()
