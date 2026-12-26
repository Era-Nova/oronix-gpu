# Turnip Mesa KGSL Fallback Patches

Minimal patchset applied by [`.github/workflows/build-mesa-driver.yml`](../../.github/workflows/build-mesa-driver.yml) when building the escape-hatch recipe [`recipes/turnip-mesa-fallback.json`](../../recipes/turnip-mesa-fallback.json) directly from mainline Mesa.

## `0001-kgsl-drm-node.patch`

- **Source & License**: Derived from `The412Banner/Banners-Turnip` (`patches/linux/kgsl-drm-node.patch`, MIT).
- **Purpose**: Exposes `/dev/kgsl-3d0`'s char device major/minor via `VK_EXT_physical_device_drm` so Wayland dmabuf feedback and WSI agree on a main device when running Linux glibc Turnip on unrooted Android kernels.
- **Note**: Applied only to the Guest Linux glibc build (not required for Android Bionic Host builds).
