## Summary

- **Change type:** [ ] New driver recipe (`recipes/*.json`) · [ ] Device rule / quirk (`rules/*.json`) · [ ] Patch update (`patches/`) · [ ] Tooling / CI
- **Target GPU / SoC:** (e.g., Kirin 990 Mali-G76, Adreno 830, Dimensity 9400)
- **Upstream repo & license (SPDX):**

## Checklist

- [ ] `make test` passes locally
- [ ] `make validate` passes locally (rules, recipes, closed GPU env allowlist, golden device fixtures)
- [ ] `make check-catalog` passes (regenerated `catalog/v2/index.json` & `catalog/v2/rules-seed.json` if rules changed)
- [ ] Added at least one golden device fixture in `tests/device_fixtures.json` if modifying `rules/devices.json`
- [ ] Confirmed Host vs Guest ABI target (Host = Android Bionic `libc.so`; Guest = Linux glibc `libc.so.6`)
- [ ] Confirmed SPDX license compatibility and zero binary `.so`/`.zip` files committed to Git
