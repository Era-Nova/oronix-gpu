# Oronix GPU (`Era-Nova/oronix-gpu`)

English | [简体中文](README_zh.md) | [Oronix](https://github.com/Era-Nova/oronix)

The standalone, **100% non-Nix** GPU driver registry, verification pipeline, and binary distribution hub for [Oronix](https://github.com/Era-Nova/oronix).

`oronix-gpu` decouples GPU driver sourcing, Mesa patchset builds, ELF64/ABI gating, device matching rules, and immutable Release mirroring from both the Oronix Android app and `Era-Nova/oronix-packages` — so users install and switch Host & Guest Vulkan drivers in **seconds with zero on-device Nix or compilation**.

---

## Design Principles

1. **Zero On-Device Nix**: Stock Mesa (Zink / EGL / DRI / Lavapipe) stays permanently in `/run/opengl-driver`. Guest Vulkan ICDs are distributed as pre-patched **Oronix Driver Spec v1** ZIP bundles (`DT_RUNPATH=/run/current-system/sw/share/nix-ld/lib:$ORIGIN/lib`) mounted at `/run/oronix/gpu`.
2. **Upstream Repos Are Ingest Inputs Only**: Community repositories (`The412Banner/Banners-Turnip`, `zenithblue-oss/panvk-kbase-android`, `soulexit/panvk-kirin990`, `MrPurple666/purple-turnip`, etc.) are never hardwired into Oronix. Every verified release is normalized and mirrored into immutable `Era-Nova/oronix-gpu` GitHub Releases, and Oronix tracks installs by logical `channel` ID (e.g., `turnip/standard`, `panvk/universal`, `panvk/kirin990`).
3. **Self-Contained Escape Hatch**: Includes parameterized GitHub Actions Mesa build recipes for both **PanVK kbase** (`panvk-kbase-hotfix`, `panvk-kirin990`) and **Turnip KGSL** (`turnip-mesa-fallback`, ~4 min native ARM64 build, zero LLVM) so Oronix never depends on a single external volunteer repository.
4. **Hard Automated ELF64/ABI Gates**: Every bundle passes pure-stdlib ELF64 verification (`scripts/verify_driver.py`): 16 KiB `PT_LOAD` alignment & congruence, `!PF_X` `PT_GNU_STACK`, zero `DT_TEXTREL`/`DT_RPATH`, closed `DT_NEEDED` allowlists, `.gnu.version_r` (`DT_VERNEED`) true Android `minApi` & `GLIBC <= 2.38` ceilings, exported ICD entry points, `.rodata` markers, and ARM64 `RTLD_NOW` smoke testing.
5. **Zero-Trust China Mirror Security**: `catalog/v2/index.json` is signed over its exact UTF-8 bytes with **ECDSA P-256 (`index.json.sig`)**, and every download URL is locked to `https://github.com/Era-Nova/oronix-gpu/releases/download/`.

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| [spec/driver-spec-v1.md](spec/driver-spec-v1.md) | Frozen **Oronix Driver Spec v1** (archive layouts, ELF64/ABI gates, `DT_RUNPATH` contract, local import rules) |
| [spec/catalog-v2.md](spec/catalog-v2.md) | **Catalog v2** specification (ECDSA P-256 signing, logical channels, device matching, closed GPU env allowlist) |
| [schema/](schema/) | JSON Schemas for `oronix-driver.json`, `recipes/*.json`, `rules/*.json`, and `catalog/v2/index.json` |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Auto-generated **GPU Compatibility Matrix, Channel Guide & Known Faults** ([简体中文](docs/COMPATIBILITY_zh.md)) |
| [rules/](rules/) | Data-driven `families.json`, `channels.json`, `devices.json`, `quirks.json`, and `faults.json` |
| [recipes/](recipes/) | Declarative `ingest` and `build` driver recipes (Turnip Banner, Turnip Mesa Fallback, MrPurple Host-only, PanVK Zenithblue, PanVK kbase Hotfix, PanVK Kirin 990) |
| [patches/](patches/) | Scoped Mesa patchsets for `build` recipes (`panvk-kbase-hotfix`, `turnip-mesa-fallback`) |
| [state/](state/) | Append-only mirrored `releases.json` ledger and failed-tag `quarantine.json` |
| [catalog/v2/](catalog/v2/) | Generated `index.json` (+ detached `index.json.sig` in CI) and compact offline `rules-seed.json` |
| [scripts/](scripts/) | Pure Python 3 stdlib tooling (`verify_driver.py`, `repack_driver.py`, `ingest.py`, `build_catalog.py`, `match_device.py`, `register_release.py`, `sign_catalog.py`) |
| [tests/](tests/) | Unit tests, synthetic ELF64 test builder, and 22+ golden device matching fixtures (`tests/device_fixtures.json`) |
| [keys/README.md](keys/README.md) | ECDSA P-256 signing key provisioning and rotation guide |

---

## Included Recipes & Channels

| Channel | Family | Targets | Active Recipe | Kind | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `turnip/standard` | `turnip` | Host + Guest | `turnip-banner` (fallback: `turnip-mesa-fallback`) | `ingest` / `build` | Adreno 6xx / 7xx |
| `turnip/a8xx` | `turnip` | Host + Guest | `turnip-banner` | `ingest` | Adreno 8xx (experimental) |
| `turnip/banners-aio` | `turnip` | Host + Guest | `turnip-banner` | `ingest` | All-in-One Adreno bundle |
| `turnip/8g2-oneui` | `turnip` | Host + Guest | `turnip-banner` | `ingest` | Snapdragon 8 Gen 2 Samsung One UI fix |
| `turnip/710-720-test` | `turnip` | Host + Guest | `turnip-banner` | `ingest` | Adreno 710 / 720 / 722 (experimental) |
| `turnip/mrpurple` | `turnip` | Host only | `turnip-mrpurple` | `ingest` | Community Adreno Host-only (experimental) |
| `panvk/universal` | `panvk` | Host + Guest | `panvk-kbase-hotfix` (fallback: `panvk-zenithblue`) | `build` / `ingest` | Mali / Immortalis v6–v14 (with PR #66 `sync_file` & `0x88` `COHERENT_LOCAL` fixes) |
| `panvk/kirin990` | `panvk` | Host + Guest | `panvk-kirin990` | `build` | Huawei Kirin 990 / Mali-G76 Bifrost v7 (`soulexit/panvk-kirin990` MIT patches) |

---

## Local Verification & Contribution Workflow

Zero third-party Python packages required (Python 3.10+ and `openssl` only):

```bash
# Run all unit tests + synthetic ELF64 & OpenSSL ECDSA tests
make test

# Validate rules/, recipes/, patches/, closed GPU env allowlist & golden device fixtures
make validate

# Regenerate offline rules-seed.json and auto-generated compatibility docs (for rules/ PRs)
make seed docs

# Regenerate full catalog/v2/index.json and catalog/v2/rules-seed.json
make catalog

# Check for rules-seed / docs / catalog drift
make check-seed check-docs
```

### Adding a New Driver, Device Rule, or Fault Rule

1. Add a declarative recipe under `recipes/<id>.json` (and optional patches under `patches/<id>/`).
2. Wire the channel/device rule/quirk/fault under `rules/{channels,devices,quirks,faults}.json`.
3. Add golden test cases in `tests/device_fixtures.json`.
4. Run `make seed docs && make validate && make test` and open a Pull Request (CI automatically bumps `catalogSeq` and re-signs `catalog/v2/index.json` on merge to `main`).

---

## License

MIT — see [LICENSE](LICENSE). Third-party Mesa patches and mirrored upstream drivers retain their respective upstream licenses (embedded in every Spec v1 bundle's `LICENSE`).
