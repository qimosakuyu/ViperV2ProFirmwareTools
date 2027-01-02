# Viper V2 Pro Firmware Tools

> [!WARNING]
> **使用前必读 · 非官方 · 本批仅离线验证**　实验性固件研究工具，不是官方更新器。错刷可能造成鼠标或接收器永久失效，回滚不保证成功。普通调参无需刷固件。
> [完整风险和责任边界 / Read before use](DISCLAIMER.md) · [许可 / License](LICENSE) · [反馈 / Issues](https://github.com/qimosakuyu/ViperV2ProFirmwareTools/issues)
> Experimental firmware tools. The mouse or receiver can become permanently unusable. Recovery is not guaranteed. Offline checks only; no hardware validation.

> **2026-12-30 · 离线校验 / Offline only** · [本批文件与验证范围](OFFLINE.md) · [SHA-256](SHA256SUMS_OFFLINE.txt) · [JSON](offline-bundle.json)
> 未做真机刷写、掉电或恢复验收。仓库不分发厂商二进制。 / No device or recovery test; no vendor binaries.


> [!CAUTION]
> **刷写安全红线 / Flashing Safety Redline**：刷写前务必关闭 Synapse 与所有鼠标驱动，并用有线直连主板 USB 接口——**严禁点击左侧「接收器 / Dongle」页签更新，仅允许点击右侧「鼠标 / Mouse」页签更新**（本仓库仅修改鼠标本体固件，误刷接收器极易导致无线接收器变砖）。进度到达 100% 后直接关闭更新器即可。

> **下载前必看 / Before Downloading**：本仓库遵守零厂商专有分发原则，**Releases 中只放 SHA-256 校验文件，不提供现成 EXE**。请先从[雷蛇官方支持页](https://mysupport.razer.com)下载对应型号的原版升级器，再按下方命令在自己电脑上离线合成解锁包与回滚包。

> **高风险实验性固件工具 · 独立非官方项目 / High-Risk Experimental Firmware Tool · Unofficial Independent Project**
>
> 本项目为独立社区开源研究工具，**与 Razer Inc.（雷蛇）及任何硬件厂商无任何隶属、授权或背书关系**。本仓库**不分发**任何厂商专有固件、官方更新器可执行文件或已合成的升级/回滚包，仅提供原创开源源码、离线分析/仿真脚本、构建工具与校验清单；当前升级与回滚记录均**尚未完成真机刷写与降级恢复验收**。刷写非官方修改固件存在**设备永久变砖、失去官方保修/RMA 资格、电池或无线异常及无法降级恢复**等不可逆风险，且可能违反游戏反作弊或电竞赛事规则。**本软件按“现状”（AS IS）提供，不附带任何明示或默示担保；使用前请务必完整阅读文末[《法律与免责声明》](#法律与免责声明--legal--liability-disclaimer)，一切后果由使用者自行承担。**
>
> This is an independent, unofficial open-source research project **not affiliated with, authorized, sponsored, or endorsed by Razer Inc. or any hardware vendor**. This repository **does not distribute** proprietary vendor firmware or patched updaters/rollback executables—only original open-source code, offline analysis/simulation scripts, patch tooling, and checksum manifests. Current unlock and rollback package records **have not completed physical hardware flashing or downgrade validation**. Flashing modified firmware carries irreversible risks of **permanent bricking, voided warranty/RMA, hardware/battery/RF malfunction, and failed rollback**, and may violate game anti-cheat or tournament rules. **PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND; READ THE FULL [LEGAL & LIABILITY DISCLAIMER](#法律与免责声明--legal--liability-disclaimer) BEFORE USE. YOU ASSUME ALL RISK.**

**仅适用于毒蝰 V2 Pro（00A5 有线 / 00A6 无线）。** 不适用于 Viper V3 Pro、DeathAdder V4 Pro 或其他型号。

相关仓库：[毒蝰 V3 Pro（ViperV3ProFirmwareTools）](https://github.com/qimosakuyu/ViperV3ProFirmwareTools) · [炼狱蝰蛇 V4 Pro（DeathAdderV4ProFirmwareTools）](https://github.com/qimosakuyu/DeathAdderV4ProFirmwareTools) · [炼狱蝰蛇 V3 有线（DeathAdderV3WiredFirmwareTools）](https://github.com/qimosakuyu/DeathAdderV3WiredFirmwareTools) · [RazerConfig](https://github.com/qimosakuyu/RazerConfig)

## 鼠标端闭环帧同步与新增解放功能

> **重要原理说明（不误导）**：本工具**只修改鼠标端固件，完全不改动无线接收器固件**。它不是接收器发硬触发信号的双端硬件帧同步，而是鼠标端单端闭环锁相——由鼠标自己捕获传感器出帧节奏，以接收器已建立的无线时隙为基准微调出帧时间，尽量把采样对齐到无线读取之前。冷启动默认关闭，可在配套驱动里随时开关，不开时与原厂完全一致。

- **真实版本号同步更新**：刷完 100% 重启后，系统与升级器直接识别为新版本并完成升级流程，不再卡在“继续更新”，也不会和原版混淆；需要还原时直接刷生成的回滚包即可退回官方原厂。
- **可选满血无线发射功率**：原厂接收器已是满功率，鼠标端为了省电被压低了一档。构建时加上 `--txpower8` 参数可将鼠标端也拉满到最高发射功率，在路由器或 Wi-Fi 干扰密集环境下跑高回报率更稳、更少丢包（不加参数默认维持原厂省电功率）。
- **验证状态**：离线仿真与固件回读全部通过；实机刷写与长期稳态**未验证**。

### 离线构建与测试命令

- **帧同步版前置工具**：Python 3.10+、`arm-none-eabi-gcc`（已加入 `PATH`，或通过环境变量 `ARM_GCC_DIR` / `ARM_NONE_EABI_GCC` 指定）及 `unicorn`（`pip install unicorn`）。

```powershell
# 1. 运行离线闭环测试
python test_v2pro_framesync.py

# 2. 离线合成解锁包与回滚包（严格只读官方原版更新器；加 --txpower8 开启满血无线功率）
python build_v2pro_framesync.py --official "path\to\ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe" --out-dir out --txpower8
```

## 核心解锁功能速览

配合轻量驱动 [RazerConfig](https://github.com/qimosakuyu/RazerConfig)，完整解锁毒蝰 V2 Pro 传感器全部 8 项底层控制（切换 DPI 或回报率不掉配置，彻底断电后恢复原厂默认，重开驱动一键写回）：

- **传感器扫描帧率 8 档**：覆盖原厂自适应、13,000 FPS 低压稳态、20,000 FPS 竞技高频及无滤波高频档。
- **硬件移动同步（Motion Sync）**：随时开关；开启跟枪更平滑均匀，关闭延迟最低。
- **禁用静态自动降频**：禁止慢速微调时传感器悄悄换挡降频，快慢甩枪手感完全一致。
- **落地响应 4 档**：调节抬鼠落回垫子瞬间的跟手速度，低敏频繁抬鼠更干脆。
- **静止死区 3 档**：打 FPS 推荐全关，极细微架枪拉枪不发涩。
- **高 DPI 平滑 4 档**：中低 DPI 推荐全关追求原生手感，高 DPI 可按需开轻度或中度。
- **直线修正与禁用传感器休眠**：支持实时开关；禁用休眠架枪零唤醒延迟，代价是无线续航缩短。

完整中英功能说明、每项开/关对比与 3 步离线构建步骤，请查看 [USAGE_AND_FEATURES_ZH_EN.md](./USAGE_AND_FEATURES_ZH_EN.md)。

## 2026-12-20 升级包与回滚包校验清单（不分发 exe）

为与毒蝰 V3 Pro（`ViperV3ProFirmwareTools`）的零专有分发原则保持一致，本仓库与 Releases **不上传**任何 `.exe` 固件更新器或回滚包，仅记录本机对应产物的大小与 SHA-256 指纹，供校验与版本追踪。

| 类型 | 文件名 | 版本 | 大小 (Bytes) | SHA-256 | 真机刷写/降级验证 |
|---|---|---|---|---|---|
| 升级候选（Unlock） | `ViperV2Pro_00A600A5_Unlock_v2.99.00.exe` | `v2.99.00` | `4400776` | `d4316559a62de0ff29003c260e4b491e6657b0ae2f9ac57518952e54b38e4f30` | 未验证 |
| 回滚包（Rollback） | `ViperV2Pro_00A600A5_Rollback_v2.01.01.exe` | `v2.01.01` | `4401332` | `cc38e2d2ffc28a0da63f233f2e9535e157d2562d59b2ea50c71e928c48585883` | 未验证 |
| 官方原版输入（Stock） | `ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe` | `v2.01.01_r1` | `4411328` | `7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626` | 官方原版只读输入 |

说明：
- 机器可读清单见 [`packages-manifest.json`](packages-manifest.json)，纯文本校验文件见 [`SHA256SUMS_PACKAGES.txt`](SHA256SUMS_PACKAGES.txt)。
- `ViperV2Pro_00A600A5_Rollback_v2.01.01.exe` 的 SHA-256（`cc38e2d2...`）与上一版离线回滚候选 `ViperV2Pro_Official_Stock_v2.01.01_Rollback_OfflineCandidate.exe` 字节完全一致。
- `ViperV2Pro_00A600A5_Unlock_v2.99.00.exe` 为 2026-12-20 新构建的解锁候选包（SHA-256 `d4316559...`），区别于 2026-12-19 的 `Livehook_OfflineCandidate`（`6ce90ae2...`）。
- 仓库原有的 `SHA256SUMS.txt` 保留不变，用于对应此前离线实验与补丁记录。
- **回滚包能够离线生成，不代表实体设备一定可以成功降级恢复。**

### 仓库迁移与结构说明

本仓库由原联合研究仓库 `ViperV2-DAV4-FirmwareLab` 重命名而来，现专注 **Viper V2 Pro（00A6 / 00A5）**；炼狱蝰蛇 V4 Pro（`00BF / 00BE`）已拆分为独立仓库 [`DeathAdderV4ProFirmwareTools`](https://github.com/qimosakuyu/DeathAdderV4ProFirmwareTools)。

- `v2/`、`make_v2_patch.py`、`apply_firmware_patch.py`、`overlay.c`、`v2-lab.json`：毒蝰 V2 Pro 离线分析、仿真与补丁工具。
- `stage2/`–`stage10/`：历史离线研究与测试脚本（含此前联合研究阶段的归档文件，其中 `dav4` 相关内容已同步拆出至独立仓库）。
- `packages-manifest.json` / `SHA256SUMS_PACKAGES.txt`：2026-12-20 升级包与回滚包校验清单。

**English:** This repository was renamed from `ViperV2-DAV4-FirmwareLab` to focus on **Razer Viper V2 Pro (USB 0x00A5 / Wireless 0x00A6)**, while DeathAdder V4 Pro (00BF/00BE) now lives in [`DeathAdderV4ProFirmwareTools`](https://github.com/qimosakuyu/DeathAdderV4ProFirmwareTools). No vendor binaries, patched updaters, or rollback `.exe` files are distributed here. See `SHA256SUMS_PACKAGES.txt` and `packages-manifest.json` for checksums. Physical flashing, wireless stability, battery behavior, and rollback on real hardware remain **unverified**.

---

## 离线复现与校验（3 步本地合成） / 3-Step Offline Build

- **前置环境**：Windows + Python 3.10+ + `zig`（用于从 C 源码编译 `0B:86`/回放 Thumb 载荷及运行 `stage10` 仿真，已加入 `PATH` 或通过环境变量 `ZIG_EXE` 指定）+ `unicorn`（`pip install unicorn`，离线仿真/测试必需）；如需构建上方鼠标端帧同步版，还需安装 `arm-none-eabi-gcc`（加入 `PATH` 或设 `ARM_GCC_DIR` / `ARM_NONE_EABI_GCC`）。
- **步骤 1（自备官方原版）**：前往[雷蛇官方支持页](https://mysupport.razer.com)搜索并下载 `ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe`。
- **步骤 2（本地合成解锁包与回滚包）**：
```powershell
# 合成 Livehook 解锁包
python stage10/v2_dispatch/patch_v2_updater.py livehook --official ".\ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe" --out ".\out\ViperV2Pro_00A600A5_Unlock_v2.99.00.exe"
# 合成官方回滚包
python stage10/v2_dispatch/patch_v2_updater.py rollback --official ".\ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe" --out ".\out\ViperV2Pro_00A600A5_Rollback_v2.01.01.exe"
```
- **步骤 3（核对 SHA-256）**：对照本页表格及 `SHA256SUMS_PACKAGES.txt` 执行 `Get-FileHash ".\out\*.exe" -Algorithm SHA256`。

## 法律与免责声明 / Legal & Liability Disclaimer

### 1. 非官方声明与商标归属 / Non-Affiliation & Trademarks
本项目（`ViperV2ProFirmwareTools`）为独立个人/社区开源技术研究项目，**与 Razer Inc.（雷蛇）、PixArt Imaging、Nordic Semiconductor、NXP Semiconductors 或任何其他硬件/软件厂商均无任何隶属、合作、授权、赞助或背书关系**。文中提及的 `Razer`、`Viper`、`Focus Pro`、`HyperPolling`、`Motion Sync`、`DeathAdder`、`nRF52840` 及其他产品名称、型号与标识均为其各自权利人的注册商标或商标，仅用于客观说明硬件兼容性与研究对象。

`ViperV2ProFirmwareTools` is an independent open-source research project and is **not affiliated with, associated with, authorized, endorsed, or sponsored by Razer Inc., PixArt Imaging, Nordic Semiconductor, NXP Semiconductors, or any other vendor**. All product names, model numbers, and trademarks mentioned herein are the property of their respective owners and are used strictly for descriptive hardware-identification purposes.

### 2. 零厂商专有文件分发与研究范围 / Zero Proprietary Redistribution & Clean-Room Scope
本仓库**不托管、不包含、亦不分发**任何厂商专有固件、官方更新器可执行文件或已合成的修改固件/回滚镜像。使用者须自行从厂商官方支持渠道合法获取原始更新器并遵守厂商自身许可条款；本项目仅供个人合法拥有设备的底层互操作性、硬件行为研究与学习之用。**使用者不得对外分发、出售或商业化利用本地合成的含厂商专有载荷的二进制文件**，否则由此引发的一切知识产权或合规责任由使用者自行承担。

This repository **does not host, include, or redistribute** any proprietary vendor firmware, official updater executables, or pre-patched updater/rollback binaries. Users must independently obtain the official updater from Razer's official support channels subject to Razer's terms. This project is provided solely for personal hardware interoperability, educational research, and analysis on devices lawfully owned by the user. **Users must not redistribute, publish, or commercially exploit locally synthesized binaries containing proprietary vendor payloads**, and bear sole responsibility for complying with applicable laws and vendor EULAs.

### 3. 风险自担（变砖、保修、硬件与数据） / Full Assumption of Risk
修改或刷写外设固件属于高风险底层操作。使用者在下载、构建、运行或刷写任何由本项目生成或校验的文件前，即视为充分知晓并**自行承担全部风险**，包括但不限于：
- 鼠标或无线接收器永久损坏（“变砖”）、无法开机、无法配对或无法被系统识别；
- 厂商官方质保失效、RMA 售后被拒或产生维修/更换费用；
- 高帧率或自定义固件模式导致的异常功耗、电池寿命衰减、发热、丢帧、断连或无线射频不稳定；
- 设备板载配置丢失、系统异常，或回滚包无法降级/无法恢复原厂状态。

Modifying or flashing peripheral firmware is an inherently high-risk operation. By building, running, or flashing anything produced with this repository, **you expressly assume all risks**, including without limitation: permanent bricking of the mouse or receiver; voided manufacturer warranty or denied RMA; abnormal power consumption, battery degradation, thermal/RF/wireless instability, or hardware damage; profile/data loss; and the inability of rollback packages to downgrade or recover a malfunctioning device.

### 4. 电竞赛事与反作弊合规责任 / Esports, Anti-Cheat & Tournament Compliance
本项目不保证任何修改固件或传感器寄存器调整符合任何游戏服务条款、反作弊系统规则（包括内核级反作弊）或线上/线下电竞赛事硬件规范。使用者在参与任何多人联机或竞技比赛前，须自行核实并承担全部合规及账号/参赛资格风险。

No representation is made that modified firmware or sensor register adjustments comply with any game Terms of Service, anti-cheat system, or tournament/LAN hardware rules. Users are solely responsible for verifying compliance and assume all risks of account penalties or disqualification.

### 5. 无担保与责任限制（非商用与实质二次开发许可） / No Warranty & Limitation of Liability (Non-Commercial License)
本项目依据仓库根目录下的 [非商用与实质二次开发许可协议](LICENSE) 发布（可自用、可改 UI 与底层逻辑，严禁商用及原样搬运换皮）。在适用法律允许的最大范围内：
- **按“现状”提供**：本软件、源码、补丁脚本及文档均按“现状”（AS IS）提供，作者与贡献者不作任何明示或默示担保，包括但不限于适销性、特定用途适用性、稳定性、安全性或不侵权担保。
- **无赔偿责任**：在任何情况下，作者或贡献者均不对因使用或无法使用本项目（或由其生成的任何文件）所引起的任何直接、间接、附带、特殊、惩罚性或后果性损害承担责任（包括但不限于硬件损毁、数据丢失、利润或比赛资格损失），无论该等索赔基于合同、侵权（含过失）、严格责任或其他法理，即便事先已被告知可能发生此类损害。
- **无维护与支持义务**：作者与贡献者不承担任何技术支持、救砖协助、硬件维修/赔偿、错误修复或适配未来官方固件/系统的义务。

This project is licensed under the [Non-Commercial Personal Use & Substantive Derivative License](LICENSE) (free for personal use, UI customization, and core logic improvements; strictly non-commercial and no verbatim reposting/reskinning). TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW:

> **THE SOFTWARE, SOURCE CODE, PATCH SCRIPTS, AND DOCUMENTATION ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, SAFETY, RELIABILITY, AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS, MAINTAINERS, OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY—WHETHER IN AN ACTION OF CONTRACT, TORT (INCLUDING NEGLIGENCE), STRICT LIABILITY, OR OTHERWISE—ARISING FROM, OUT OF, OR IN CONNECTION WITH THE SOFTWARE, ANY LOCALLY SYNTHESIZED FIRMWARE, OR THE USE OR OTHER DEALINGS IN THE SOFTWARE, INCLUDING HARDWARE BRICKING, WARRANTY LOSS, BATTERY OR COMPONENT DAMAGE, DATA LOSS, OR ACCOUNT/TOURNAMENT PENALTIES. THE AUTHORS ASSUME NO OBLIGATION TO PROVIDE SUPPORT, RECOVERY, UPDATES, OR MAINTENANCE.**

### 6. 权利人联系与中立处理 / Rights-Holder Notice & Neutral Takedown
本项目尊重所有第三方的合法知识产权。如任何权利人认为本仓库中的任何公开内容涉嫌侵犯其合法权益，请通过 GitHub Issue 或仓库维护者公开联系方式提交具体说明与权属依据，维护者将在核实后及时、中立地审查并处理（包括修改或移除相关内容）。

This project respects third-party intellectual property rights. If any rights holder believes that material in this repository infringes their rights, please contact the maintainer via GitHub Issues or public profile contact details with specific identification and supporting basis for prompt, good-faith review and removal where appropriate.

## 中英使用说明与功能详解 / Bilingual Usage & Feature Guide

- 完整功能开/关对比、专业术语说明、大白话解读及中英使用步骤，请查看：[USAGE_AND_FEATURES_ZH_EN.md](./USAGE_AND_FEATURES_ZH_EN.md)
- Full Chinese/English feature breakdown (ON vs OFF, technical + plain language) and step-by-step usage guide: [USAGE_AND_FEATURES_ZH_EN.md](./USAGE_AND_FEATURES_ZH_EN.md)

## 刷完怎么用 & 新手避坑 / Quick FAQ After Flashing

1. **怎么确认刷成功了？** 打开配套驱动（[RazerConfig](https://github.com/qimosakuyu/RazerConfig)；毒蝰 V4 Pro 用 [ViperV4ProConfig](https://github.com/qimosakuyu/ViperV4ProConfig)）点击**刷新**，原本灰色的「高级传感器」底层选项亮起并可正常读回，即表示固件钩子已生效。
2. **刷完还能开雷云（Razer Synapse）吗？** 刷机过程与用开源驱动调参时**必须完全退出雷云**，避免雷云后台抢占 HID 接口或把刚写好的寄存器覆盖回原厂值。
3. **风险底线**：离线仿真与字节校验通过**不等于真机实测通过**，请务必同时生成并保留官方回滚包，切勿拿唯一主力鼠标盲刷未经真机验证的实验固件。

<!-- LEGAL-NOTICE:START -->
## 安全红线与免责声明 / Safety Redline & Disclaimer
- **刷前四项自检**：① 核对精确型号与 USB PID（严禁跨型号混刷）；② 校验文件 SHA-256；③ 备好原厂回滚包；④ 知晓刷写可能导致保修失效或设备变砖，风险自担。
- **非官方与零原厂二进制 / Non-Affiliation & No Binaries**：独立社区研究项目，与 Razer Inc. 及 PixArt Imaging 无隶属关系，不含亦不分发任何受版权保护的原厂固件镜像；依据本仓 [LICENSE](LICENSE)（非商用许可）按原样（AS-IS）提供，反作弊与赛事合规由用户自负。
- **免费防骗 / Free & Anti-Scam**：完整源码与脚本均在 GitHub 免费获取，严禁商用与二手平台付费倒卖；作者不提供付费售后，请警惕二次打包篡改。
- **权利人通道与完整条款 / Contact & Full Terms**：权利人如有异议请通过 [GitHub Issues](https://github.com/qimosakuyu/ViperV2ProFirmwareTools/issues) 联系核实处理；完整条款见 [DISCLAIMER.md](https://github.com/qimosakuyu/qimosakuyu/blob/main/DISCLAIMER.md)。
<!-- LEGAL-NOTICE:END -->

## 有线帧同步晚读预览 / Wired SOF Late-Read (Experimental Preview)

- **功能说明**：新增有线 USB 帧同步晚读实验补丁（源码：`wired_lateread_v2pro.c / .ld`），在有线模式下对齐 USB 主机轮询/取数节拍进行晚读以降低传输抖动；不修改无线接收器（Dev1）及配对区，不影响原有 `0B:86` 通道。
- **离线构包与自检**：将环境变量 `RAZER_OFFICIAL_DIR` 指向你本地存放雷蛇官方升级包的目录后运行：
  ```powershell
  $env:RAZER_OFFICIAL_DIR = "<你的官方升级包目录>"
  python test_v2pro_tail_wired.py
  python build_v2pro_tail_wired.py
  ```
- **验证边界（未真机实刷）**：离线回归测试已全部通过（`6/6 PASS`），但当前状态为 **`physical_flash_verified = false`**（仅完成离线模拟与构包校验，**尚未经过真机刷写验证**）。请勿用于唯一主力鼠标，刷写风险自担。
