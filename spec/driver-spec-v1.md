# Oronix Driver Spec v1

**Status:** Frozen v1 contract for `Era-Nova/oronix-gpu` binary bundles and Oronix local driver imports.

This specification defines the exact archive structure, ELF64/ABI invariants, dynamic linker contract, and automated verification gates required for GPU Vulkan ICD drivers consumed by Oronix — **with zero on-device Nix or compilation**.

---

## 1. Archive Formats & Containment

All bundles are standard ZIP archives (`DEFLATE` or `STORE`):
- **Max uncompressed size:** `128 MiB` (`134,217,728` bytes)
- **Max entries:** `32`
- **Containment:** Zero symlinks (`S_IFLNK`), zero absolute paths, zero `..` path components, zero duplicate normalized paths.

### 1.1 Supported Targets

#### Unified Pack (`target: "unified"`) — Preferred for paired releases
```text
oronix-driver.json                          # Required Spec v1 manifest
LICENSE                                     # Required SPDX license text
NOTICE                                      # Optional provenance / upstream notes
host/
  meta.json                                 # Optional AdrenoTools compatibility metadata
  libvulkan_{freedreno,panfrost,...}.so     # Android Bionic arm64-v8a ICD
guest/
  icd.json                                  # Khronos ICD JSON (library_path: "./lib/<name>.so")
  lib/
    libvulkan_{freedreno,panfrost,...}.so   # Linux glibc aarch64 ICD (pre-patched DT_RUNPATH)
```

#### Host-Only Pack (`target: "host"`)
Contains `oronix-driver.json`, `LICENSE`, and `host/...`. Legacy flat AdrenoTools ZIPs (`meta.json` + `libvulkan_*.so` at root) remain accepted for local user Host imports and CI ingestion, where CI normalizes them into Spec v1 before publishing.

#### Guest-Only Pack (`target: "guest"`)
Contains `oronix-driver.json`, `LICENSE`, and `guest/{icd.json, lib/libvulkan_*.so}`.

---

## 2. Mandatory ELF64 / ABI Contract

Every `.so` payload inside a Spec v1 bundle MUST satisfy all rules below (enforced by [`scripts/verify_driver.py`](../scripts/verify_driver.py)):

| Gate | Host (`Android Bionic aarch64`) | Guest (`Linux glibc aarch64`) |
| :--- | :--- | :--- |
| **ELF Identity** | `ELFCLASS64`, `ELFDATA2LSB`, `ET_DYN`, `EM_AARCH64` (183), zero `PT_INTERP` | `ELFCLASS64`, `ELFDATA2LSB`, `ET_DYN`, `EM_AARCH64` (183), zero `PT_INTERP` |
| **Page Alignment** | Every `PT_LOAD` has `p_align >= 16384` (16 KiB) and `(p_offset % p_align) == (p_vaddr % p_align)` | Every `PT_LOAD` has `p_align >= 16384` (16 KiB; Mesa defaults to 64 KiB) and `(p_offset % p_align) == (p_vaddr % p_align)` |
| **Memory Security** | Zero `PF_W \| PF_X` segments; `PT_GNU_STACK` must NOT have `PF_X`; zero `DT_TEXTREL` | Zero `PF_W \| PF_X` segments; `PT_GNU_STACK` must NOT have `PF_X` (glibc 2.42+ hard requirement); zero `DT_TEXTREL` |
| **`DT_RPATH` / `DT_RUNPATH`** | `DT_RPATH` forbidden; `DT_RUNPATH` must be empty | `DT_RPATH` forbidden; `DT_RUNPATH` must equal `/run/current-system/sw/share/nix-ld/lib:$ORIGIN/lib`; zero `/nix/store`, `/var/tmp`, `/home`, `/usr/local` strings |
| **Closed `DT_NEEDED` Allowlist** | `libc.so`, `libm.so`, `libdl.so`, `liblog.so`, `libz.so`, `libnativewindow.so`, `libsync.so`, `libhardware.so` (optional, provided by Oronix `hwstub.c`). Rejects `libc.so.6`, `libc++_shared.so`, `libstdc++.so.6`, `libvulkan.so`, `libX11*`. | `libc.so.6`, `libm.so.6`, `ld-linux-aarch64.so.1`, `libdrm.so.2`, `libwayland-client.so.0`, `libxcb.so.1`, `libX11-xcb.so.1`, `libxcb-dri3.so.0`, `libxcb-present.so.0`, `libxcb-xfixes.so.0`, `libxcb-sync.so.1`, `libxcb-randr.so.0`, `libxcb-shm.so.0`, `libxshmfence.so.1`, `libz.so.1`, `libzstd.so.1`, `libexpat.so.1`, `libstdc++.so.6` *(prefer static)*, `libgcc_s.so.1` *(prefer static)*, `libSPIRV-Tools-shared.so` *(discouraged)*. Rejects `libc.so`, `liblog.so`, `libnativewindow.so`, `libLLVM*`, `libvulkan.so*`, `libSPIRV-Tools.so`. |
| **Symbol Version Ceiling (`DT_VERNEED`)** | Derived strictly from `libc.so` `.gnu.version_r` — **never** trusted from `meta.json`: `LIBC`/`N`/`O`/`P`→28, `Q`→29, `R`→30, `S`→31, `T`→33, `U`→34, `V`→35. Manifest `host.minApi` must be `>= derivedMinApi`. | `libc.so.6` max `GLIBC_2.38` (compatible with Oronix nixpkgs glibc 2.44 and Ubuntu 24.04 / Debian 13). Dynamic `libstdc++.so.6` max `GLIBCXX_3.4.29` / `CXXABI_1.3.13`. |
| **Exported Symbols** | Global/weak default-visibility `HMI` and/or `vk_icdGetInstanceProcAddr` | Global/weak default-visibility `vk_icdGetInstanceProcAddr` **and** `vk_icdNegotiateLoaderICDInterfaceVersion` |
| **ICD JSON** | `meta.json` `libraryName` (if present) matches `basename(host.libraryPath)` | `file_format_version >= "1.0.0"`, `ICD.library_path == "./lib/<filename>.so"`, `ICD.api_version` matches `vulkanApiVersion` |

---

## 3. Runtime Mounting & Dynamic Linking Contract (Guest)

Oronix stores verified Guest packs on Android host storage under `<filesDir>/gpu-guest/packs/<packId>/` (`0555` dirs, `0444` files) with an atomic `current` symlink, bind-mounted into guest sessions at `/run/oronix/gpu`:

1. **Zero `SIGBUS` & Zero TOCTOU**: Updating extracts into a fresh immutable pack directory and flips `current` atomically via `symlink` + `rename`. At extract time, Oronix materializes `packs/<packId>/icd.json` with `"library_path": "/run/oronix/gpu/packs/<packId>/lib/<name>.so"`.
2. **Stock Mesa stays permanent at `/run/opengl-driver`**: `/run/opengl-driver` provides `libEGL_mesa`, `50_mesa.json`, `lib/dri/zink_dri.so`, and `lvp_icd.aarch64.json`. Guest Vulkan ICDs never replace or wrap `pkgs.mesa`.
3. **Why `DT_RUNPATH` works on both Nix and FHS distros**:
   - On Oronix Nix `bases.desktop` instances, `/run/current-system/sw/share/nix-ld/lib` supplies all allowed C WSI/DRM/compression libraries with their own `/nix/store/...` transitive `RUNPATH`s.
   - On future non-Nix FHS distros, `/run/current-system/sw/share/nix-ld/lib` is absent and skipped in `O(1)`, falling straight through to `/etc/ld.so.cache`.
   - **`$ORIGIN/lib` MUST NEVER bundle `libc.so.6`, `libm.so.6`, `libstdc++.so.6`, `libgcc_s.so.1`, `libwayland-client.so.0`, or `libxcb*.so`**, which would shadow host/app link-map libraries.
4. **`patchelf` Alignment Rule**: Any CI or local `patchelf` invocation MUST use **`patchelf >= 0.18.0`** with **`--page-size 65536`** and re-run ELF `PT_LOAD` alignment verification afterwards.
