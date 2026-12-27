# PanVK kbase Hotfix Patches

Local hotfix patches applied by [`.github/workflows/build-mesa-driver.yml`](../../.github/workflows/build-mesa-driver.yml) when building recipe [`recipes/panvk-kbase-hotfix.json`](../../recipes/panvk-kbase-hotfix.json).

## Provenance & Base SHAs

| Component | Repository / Ref | Commit SHA |
| :--- | :--- | :--- |
| Mesa base | `https://gitlab.freedesktop.org/mesa/mesa.git` (`27.0.0-devel`) | `3d8cf514edb55209111fbda3dbc6d6cb48717af0` |
| Upstream PanVK repo | `zenithblue-oss/panvk-kbase-android` (`panvk-kbase-v27.0.0`, `patches/mesa-27/0001..0071`, `git-521d5e60aa`) | `d0de63ca18d462d42944ab7d0cccc6fb4c5551ac` |
| Upstream PR #66 source | `zenithblue-oss/panvk-kbase-android#66` | `85fdbf10302afc24866c743a1bff5a6f66b10e2d` |

## `0176-kbase-close-imported-sync-files-mesa27.patch`

Fixes the `kbase_cpu_sync_wait_one` imported `sync_file` FD leak (~2 FDs/frame on Linux >= 6.0) by retiring imported sync-file waiters and replacing `dup(sync_file)` with `fcntl(sync_file, F_DUPFD_CLOEXEC, 0)`.

- **Required `.rodata` markers**: `sync_file duplication failed: %m`, `PANVK_KBASE_DRI3`
- **Forbidden `.rodata` markers**: `dup() failed: %m`

## `0177-kbase-import-coherent-local-non-coherent-mesa27.patch`

Fixes Mali `GPU_SHAREABILITY_FAULT` (CSF `exception 0x88` → `zink: DEVICE LOST!`, refs `Era-Nova/oronix#12`) on non-IO-coherent Mali GPUs (`coherency_mode == 31 / DRM_PANTHOR_GPU_COHERENCY_NONE`, e.g. Xring O1 Mali-G925, Tensor G3/G4 Mali-G715, and non-IO-coherent JM GPUs).

- **Root cause**: `kbase_kmod_import_dmabuf()` unconditionally passes `BASE_MEM_COHERENT_SYSTEM` (`0x400`) without `BASE_MEM_COHERENT_LOCAL` (`0x800`). On non-IO-coherent GPUs, `mali_kbase` silently strips `0x400`, programming GPU PTEs as Non-Shareable (`SH = 0b00`), which collides in the shared Mali L2 cache with Android `SysVk` / `SurfaceFlinger`'s Inner-Shareable (`SH = 0b11`) mapping of the same `dma-buf`.
- **Fix**: Requests `BASE_MEM_COHERENT_LOCAL` (`0x800`) directly when `coherency_mode == DRM_PANTHOR_GPU_COHERENCY_NONE` (both CSF and JM), adds a one-shot `KBASE_IOCTL_MEM_FLAGS_CHANGE` upgrade + device latch if a kernel with unreported coherency silently drops `BASE_MEM_COHERENT_SYSTEM`, preserves `PANVK_KBASE_IMPORT_CLEAR`/`SET` overrides, and leaves IO-coherent (`ACE`/`ACE-Lite`) GPUs untouched.
- **Required `.rodata` marker**: `kbase: non-IO-coherent GPU: dma-buf imports use BASE_MEM_COHERENT_LOCAL`

## Retirement Criteria

Switch `rules/channels.json` `panvk/universal.activeRecipe` back to `panvk-zenithblue` only after upstream merges **both** PR #66 (`sync_file` FD leak) **and** the non-IO-coherent `kbase_kmod_import_dmabuf()` `BASE_MEM_COHERENT_LOCAL` fix into `patches/mesa-27/` and publishes verified dual Host (16 KiB) + Guest glibc artifacts.
