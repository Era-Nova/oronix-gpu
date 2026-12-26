# Oronix GPU（`Era-Nova/oronix-gpu`）

[English](README.md) | 简体中文 | [Oronix](https://github.com/Era-Nova/oronix)

[Oronix](https://github.com/Era-Nova/oronix) 专属的 **100% 非 Nix** GPU 驱动注册中心、自动化 ABI 门禁与镜像分发仓库。

本仓库将驱动源聚合、Mesa 源码/补丁编译、ELF64/ABI 校验、机型匹配规则与 Release 镜像从 Oronix Android 客户端和 `Era-Nova/oronix-packages` 中彻底解耦，让用户在手机端 **零 Nix、零编译、秒级安装和切换宿主/客体 Vulkan 驱动**。

---

## 核心设计原则

1. **手机端彻底去 Nix**：`/run/opengl-driver` 永久保留纯净的 stock Mesa（负责 Zink / EGL / DRI / Lavapipe）。客体 Vulkan ICD 以预修补好的 **Oronix Driver Spec v1** 压缩包分发（`DT_RUNPATH=/run/current-system/sw/share/nix-ld/lib:$ORIGIN/lib`），由宿主直接挂载到 `/run/oronix/gpu`。
2. **上游仅作原料，绝不直连客户端**：外部社区仓库（`The412Banner/Banners-Turnip`、`lfdevs/mesa-for-android-container`、`Alliance-Sky/turnip-peanuts-native`、`StevenMXZ/Adreno-Tools-Drivers`、`MrPurple666/purple-turnip`、`zenithblue-oss/panvk-kbase-android`、`FristOneRR/FristOneRR-Panvk-Driver`、`soulexit/panvk-kirin990` 等）只作为 CI 输入源；所有通过门禁的构建都会规范化镜像到不可变的 `Era-Nova/oronix-gpu` GitHub Releases。客户端按逻辑频道（`turnip/standard`、`panvk/universal`、`panvk/kirin990`）更新，上游断更时只需改 1 行频道配置，**无需发新版 APK**。
3. **自带 Mesa 源码构建逃生舱**：统一参数化工作流（`.github/workflows/build-mesa-driver.yml`）同时支持 **PanVK kbase**（`panvk-kbase-hotfix`、`panvk-kirin990`）与 **Turnip KGSL**（`turnip-mesa-fallback`，零 LLVM，原生 ARM64 仅 ~4 分钟），避免任何单点依赖。
4. **严格的自动化 ELF64 / ABI 门禁**：`scripts/verify_driver.py`（纯 Python 标准库）强制校验 16 KiB `PT_LOAD` 对齐与余数同余、禁可执行栈（`!PF_X` `PT_GNU_STACK`，兼容 glibc 2.42+）、禁 `DT_TEXTREL`/`DT_RPATH`、闭合 `DT_NEEDED` 白名单、基于 `.gnu.version_r`（`DT_VERNEED`）反推真实 Android `minApi`（绝不轻信上游 `meta.json`）与 `GLIBC <= 2.38` 上限、导出入口符号、`.rodata` 补丁标记，以及 ARM64 `RTLD_NOW` 动态加载冒烟。
5. **零信任国内镜像安全**：`catalog/v2/index.json` 原始字节使用 **ECDSA P-256（`index.json.sig`）** 签名，所有下载地址严格锁定在 `https://github.com/Era-Nova/oronix-gpu/releases/download/`，防止第三方公共代理 MitM 篡改原生 `.so`。

---

## 目录结构

| 路径 | 说明 |
| :--- | :--- |
| [spec/driver-spec-v1.md](spec/driver-spec-v1.md) | 冻结的 **Oronix Driver Spec v1**（包结构、ELF64/ABI 门禁、`DT_RUNPATH` 契约、本地导入规则） |
| [spec/catalog-v2.md](spec/catalog-v2.md) | **Catalog v2** 规范（ECDSA P-256 签名、逻辑频道、设备匹配规则、闭合 GPU 环境变量白名单） |
| [schema/](schema/) | `oronix-driver.json`、`recipes/*.json`、`rules/*.json`、`catalog/v2/index.json` 的 JSON Schema |
| [docs/COMPATIBILITY_zh.md](docs/COMPATIBILITY_zh.md) | 自动生成的 **GPU 驱动选型、兼容性矩阵与已知故障**（[English](docs/COMPATIBILITY.md)） |
| [rules/](rules/) | 数据驱动的 `families.json`、`channels.json`、`devices.json`、`quirks.json` 与 `faults.json` |
| [recipes/](recipes/) | 声明式 `ingest` / `build` 驱动配方（含 Turnip 主力/LFDevs 客体/Peanuts/StevenMXZ/逃生舱，PanVK 通用热修/FristOneRR/华为麒麟 990） |
| [patches/](patches/) | 各自建配方对应的精简补丁集（`panvk-kbase-hotfix`、`turnip-mesa-fallback`） |
| [state/](state/) | 仅追加的 `releases.json` 镜像账本与失败 tag `quarantine.json` 隔离表 |
| [catalog/v2/](catalog/v2/) | 生成的 `index.json`（CI 签名产出 `index.json.sig`）与供 APK 离线打包的 `rules-seed.json` |
| [scripts/](scripts/) | 零第三方依赖 Python 3 工具链（校验、重打包、拉取镜像、生成目录、设备匹配、ECDSA 签名） |
| [tests/](tests/) | 单测、合成 ELF64 构造器及 22+ 真实机型黄金匹配用例（`tests/device_fixtures.json`） |
| [keys/README.md](keys/README.md) | ECDSA P-256 签名密钥初始化与轮换指南 |

---

## 本地校验与贡献

仅需 Python 3.10+ 与 `openssl`（零第三方 Python 依赖）：

```bash
make test           # 运行全部单元测试（含合成 ELF64 校验与真实 OpenSSL ECDSA 验签）
make validate       # 校验 rules/、recipes/、安全环境变量白名单、兼容文档与黄金机型用例
make seed docs      # 仅更新 rules-seed.json 与自动生成的 docs/COMPATIBILITY*.md（不破坏签名）
make catalog        # 重新生成 catalog/v2/index.json 与 catalog/v2/rules-seed.json
make check-seed     # 检查 rules-seed.json 是否存在漂移
make check-docs     # 检查 docs/COMPATIBILITY*.md 是否存在漂移
```

完整的芯片推荐、频道说明、不支持列表与已知故障请参阅自动生成的 [GPU 兼容性与选型文档](docs/COMPATIBILITY_zh.md)。

### 后续接入上线步骤（维护者一次性配置）

1. 按 [keys/README.md](keys/README.md) 生成 ECDSA P-256 主/备密钥，把私钥写入 GitHub Secret `ORONIX_GPU_SIGNING_KEY_PEM`，把公钥提交到 `keys/catalog-k1.pub.pem`。
2. 在 GitHub Actions 手动触发一次 **`Daily Upstream Driver Ingest`**（镜像当前 Turnip）和 **`Build Mesa Driver Recipe`**（分别构建 `panvk-kbase-hotfix` 与 `panvk-kirin990`）。
3. 随后即可在 `Era-Nova/oronix` 客户端切换到 `catalog/v2/index.json` + `/run/oronix/gpu` 零 Nix 架构。

---

## 许可证

MIT — 详见 [LICENSE](LICENSE)。第三方 Mesa 补丁与镜像驱动保留各自上游许可证（每个 Spec v1 包内均附带对应 `LICENSE`）。
