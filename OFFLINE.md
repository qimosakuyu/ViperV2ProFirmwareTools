# ViperV2Pro · 2026-12-30 离线批次 / Offline inventory

未做真机验证。以下仅核对本批本地文件，不代表所有历史版本或其他构建环境。非官方项目，不提供厂商固件下载。

| 文件 / File | Bytes | SHA-256 | 证据 / Evidence |
|---|---:|---|---|
| `ViperV2Pro_00A600A5_FrameSync_MaxRF8dBm_v2.99.00.exe` | 4402966 | `64b0a37d70239e90a9286720f3ae13ecd85c4d3ff75b0c4f9971b358796307c1` | double-build |
| `ViperV2Pro_00A600A5_FrameSync_v2.99.00.exe` | 4402961 | `9a5cfa85c89cc0862faa4371730a68e2accbf50bd52194db3214fc010075309c` | double-build |
| `ViperV2Pro_00A600A5_Rollback_v2.01.01.exe` | 4401332 | `cc38e2d2ffc28a0da63f233f2e9535e157d2562d59b2ea50c71e928c48585883` | reference-match |

仅校验同名、同批次文件。PowerShell：`Get-FileHash -Algorithm SHA256 -LiteralPath 文件路径`。校验失败请停止使用。

**double-build**：核对原厂输入后，同一台 Windows 主机、两份干净源码、分离的输出与缓存，逐字节一致。不是跨平台或两种编译器复现。 / Two isolated builds on one host, byte-identical.

构建入口：`build_v2pro_framesync.py`。原厂输入：`ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe`，SHA-256 `7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626`。

本批双构建项与 12 月 27 日对应文件逐字节一致。旧参考记录保留在 Git 历史中。

**reference-match**：对应仓库既有 SHA-256，未在本轮重新构建。 / Matched the existing reference, not rebuilt in this round.

[本批清单](SHA256SUMS_OFFLINE.txt) · [机器可读记录](offline-bundle.json) · [仓库说明](README.md)
