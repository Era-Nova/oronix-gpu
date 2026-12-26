# Catalog Signing Keys (`ECDSA P-256`)

`catalog/v2/index.json` is signed with **ECDSA P-256 (`SHA256withECDSA`)** over its exact UTF-8 bytes, producing a detached signature at `catalog/v2/index.json.sig` (standard Base64-encoded ASN.1 DER signature).

## Why Sign the Catalog?

Host GPU drivers are native ARM64 shared libraries (`dlopen()`'d inside Oronix's Android process) with no Android APK signature. Because Oronix supports third-party GitHub mirror proxies (such as `gh-proxy.com` and `ghfast.top`), an unsigned catalog could be rewritten in transit together with binary URLs and SHA-256 digests. Verifying `index.json.sig` against pinned Era-Nova public keys prevents mirror MitM attacks while adding only ~25 lines of zero-dependency JDK 11 / Android API 29+ code.

## Initial Key Provisioning (One-Time Maintainer Setup)

Generate a primary keypair (and an offline cold backup keypair for rotation):

```bash
# 1. Generate primary ECDSA P-256 keypair (keep private key offline & in GitHub Secret!)
openssl ecparam -name prime256v1 -genkey -noout -out catalog-primary.key
openssl ec -in catalog-primary.key -pubout -out keys/catalog-k1.pub.pem

# 2. Generate offline backup keypair for future key rotation
openssl ecparam -name prime256v1 -genkey -noout -out catalog-backup.key
openssl ec -in catalog-backup.key -pubout -out keys/catalog-k2.pub.pem
```

1. Store the PEM contents of `catalog-primary.key` in GitHub Repository Environment **`catalog-signing`** (restricted to the `main` branch) as secret **`ORONIX_GPU_SIGNING_KEY_PEM`**.
2. Delete `catalog-primary.key` from local disk (keep encrypted offline backup of both private keys).
3. Commit `keys/catalog-k1.pub.pem` (and `keys/catalog-k2.pub.pem`) to this repository, and pin their SPKI Base64 values in Oronix (`TurnipLogic`).

## Local Sign / Verify Commands

```bash
# Sign catalog/v2/index.json -> catalog/v2/index.json.sig
python3 scripts/sign_catalog.py sign \
  --input catalog/v2/index.json \
  --output catalog/v2/index.json.sig \
  --private-key /path/to/catalog-primary.key

# Verify against pinned public key
python3 scripts/sign_catalog.py verify \
  --input catalog/v2/index.json \
  --signature catalog/v2/index.json.sig \
  --public-key keys/catalog-k1.pub.pem
```
