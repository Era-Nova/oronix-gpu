# Oronix GPU Catalog v2 Specification

`catalog/v2/index.json` is the single data-driven manifest consumed by Oronix (`Era-Nova/oronix`) to discover GPU families, logical channels, device matching rules, safe driver quirks, and verified release artifacts hosted under `Era-Nova/oronix-gpu`.

---

## 1. Security & Trust Invariants

1. **Canonical Official URLs Only**: Every `host.url`, `guest.url`, and `unified.url` inside `catalog/v2/index.json` MUST start with:
   ```text
   https://github.com/Era-Nova/oronix-gpu/releases/download/
   ```
   Upstream community repositories are **ingest inputs only** and never appear as downloadable URLs in `index.json`.
2. **Detached ECDSA P-256 Signature (`catalog/v2/index.json.sig`)**:
   - Generated over the exact UTF-8 bytes of `catalog/v2/index.json` using `SHA256withECDSA` (NIST P-256 / `prime256v1`).
   - Encoded as standard Base64 of the ASN.1 DER signature (single line + trailing newline).
   - Clients MUST verify `index.json.sig` against pinned Era-Nova public keys (`keys/catalog-k1.pub.pem`, `keys/catalog-k2.pub.pem`) before trusting rules, URLs, or SHA-256 digests — making third-party China GitHub mirror proxies (`gh-proxy.com`, `ghfast.top`) zero-trust.
3. **Closed Safe GPU Environment Variable Allowlist**:
   - Both `families.*.defaultGuestEnv`, `channels.*.guestEnv`, and `quirks.*.guestEnv` MUST only contain keys matching the closed allowlist:
     - Prefixes: `TU_`, `FD_`, `IR3_`, `PAN_`, `PANVK_`, `PANFROST_`, `RADV_`, `MESA_VK_`, `MESA_SHADER_`, `ZINK_`, `DRI_`
     - Exact keys: `VK_LOADER_DEBUG`
   - Forbidden unconditionally: `LD_*`, `PATH`, `VK_DRIVER_FILES`, `VK_ICD_FILENAMES`, `ORONIX_*`, `HOME`, `XDG_*`, and any value containing newlines, NUL, or shell metacharacters.

---

## 2. Logical Channels & Upstream Succession

Oronix tracks installed drivers by **logical `channel` ID** (e.g. `turnip/standard`, `panvk/universal`, `panvk/kirin990`) rather than upstream repository name:
- **Channel status**: `recommended`, `available` (with optional `experimental: true`), or `yanked` (with `yankReason`).
- When an upstream source stops maintaining or breaks, maintainers update `rules/channels.json` (`activeRecipe`) and regenerate `index.json`. Existing mirrored releases stay downloadable in `Era-Nova/oronix-gpu/releases`, and clients seamlessly receive subsequent updates from the successor recipe with **zero APK changes**.

---

## 3. Device Rule Evaluation (`rules/devices.json`)

Rules in `deviceRules[]` are evaluated strictly **in order** (first match wins); unsupported rules MUST appear before recommend rules.

### Input Probe Vector
- `renderer`: EGL `GL_RENDERER` string (case-insensitive)
- `soc`: SoC model (`Build.SOC_MODEL` on API 31+, falling back to `ro.hardware` / `ro.board.platform` on API 29–30)
- `manufacturer`: `Build.MANUFACTURER` (case-insensitive)
- `isOneUi`: boolean Samsung One UI indicator
- `kernelDevices`: optional list of readable device nodes (e.g. `["/dev/mali0"]`, `["/dev/kgsl-3d0"]`)

### Matching Semantics for `when`
- **Hard constraints** (when present, MUST all be satisfied):
  - `manufacturers`: `manufacturer.lower()` in list
  - `requireOneUi`: `isOneUi` equals boolean value
  - `kernelDevicesPresent`: every listed node is present in `kernelDevices` (skipped only if probe omitted kernel device data)
- **Hardware predicates** (`rendererRegex`, `adrenoExact`, `adrenoRange`, `socPrefixes`):
  - Default (`allOf: false` / omitted): **OR** across specified hardware predicates (so either `GL_RENDERER` OR `SoC` can identify a chip).
  - When `allOf: true`: **AND** across all specified hardware predicates (e.g. matching Huawei `Mali-G76` specifically without misclassifying MediaTek/Exynos `Mali-G76`).

---

## 4. Known Driver Fault Rules (`rules/faults.json`)

Optional top-level `faultRules[]` embeds data-driven, **zero-regex** diagnostic rules into online `catalog/v2/index.json` (and auto-generated compatibility docs) so server-side triage (`oronix-doctor`) and online tooling reuse the same definitions without bloating the Oronix APK:

- Each rule declares `id`, `family`, `channels`, `status` (`open` | `fixed` | `mitigated`), optional `fixedInTag` / `upstreamRef`, localized `title` / `cause` / `fix` / optional `workaround`, and a restricted `match` object:
  - `lineContainsAll` (1–8 non-empty strings): at least one ANSI-stripped log line must match all tokens (case-insensitive, alphanumeric word-boundary guarded so e.g. `exception 0x88` never matches `exception 0x880`).
  - `lineContainsAny` (0–8 strings): when non-empty, that same matching line must also contain at least one token.
  - `contextContainsAny` (0–8 strings): when non-empty, at least one token must appear in the combined log lines or GPU/host metadata context.
  - `signalHints` (0–8 strings): optional corroborating tokens reported under `Signals:` when observed (never gate matching).

---

## 5. Offline Rules Seed & Auto-Generated Compatibility Docs

- `build_catalog.py` emits a compact `catalog/v2/rules-seed.json` containing only the minimal fields required for offline device classification (`families`, `channels` without `hostNote`, `quirks`, `adrenoRegex`, `deviceRules` without `chips`, and zero `releases` / `faultRules`).
- `scripts/gen_compat_docs.py` deterministically renders [docs/COMPATIBILITY.md](../docs/COMPATIBILITY.md) and [docs/COMPATIBILITY_zh.md](../docs/COMPATIBILITY_zh.md) directly from `rules/*.json`.
- `catalog/v2/index.json` + `catalog/v2/index.json.sig` are updated atomically by CI (`publish-catalog.yml`, `ingest-daily.yml`, `build-mesa-driver.yml`) so contributors editing `rules/*.json` run `make seed docs` locally without invalidating the signed `index.json.sig`.
