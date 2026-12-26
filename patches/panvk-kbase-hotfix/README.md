# PanVK kbase Hotfix Patches

Local hotfix patches applied by [`.github/workflows/build-mesa-driver.yml`](../../.github/workflows/build-mesa-driver.yml) when building recipe [`recipes/panvk-kbase-hotfix.json`](../../recipes/panvk-kbase-hotfix.json).

## Provenance & Base SHAs

| Component | Repository / Ref | Commit SHA |
| :--- | :--- | :--- |
| Mesa base | `https://gitlab.freedesktop.org/mesa/mesa.git` (`27.0.0-devel`) | `3d8cf514edb55209111fbda3dbc6d6cb48717af0` |
| Upstream PanVK repo | `zenithblue-oss/panvk-kbase-android` (`patches/mesa-27/0001..0039`) | `aaf77dcc926f10330066ac81295b629aa2f79e02` |
| Upstream PR #66 source | `zenithblue-oss/panvk-kbase-android#66` | `85fdbf10302afc24866c743a1bff5a6f66b10e2d` |

## `0176-kbase-close-imported-sync-files-mesa27.patch`

Fixes the `kbase_cpu_sync_wait_one` imported `sync_file` FD leak (~2 FDs/frame on Linux >= 6.0) by retiring imported sync-file waiters and replacing `dup(sync_file)` with `fcntl(sync_file, F_DUPFD_CLOEXEC, 0)`.

- **Required `.rodata` markers**: `sync_file duplication failed: %m`, `PANVK_KBASE_DRI3`
- **Forbidden `.rodata` markers**: `dup() failed: %m`
- **Retirement criteria**: Switch `rules/channels.json` `panvk/universal.activeRecipe` back to `panvk-zenithblue` once upstream merges PR #66 into `patches/mesa-27/` and publishes verified dual Host (16 KiB) + Guest glibc artifacts.
