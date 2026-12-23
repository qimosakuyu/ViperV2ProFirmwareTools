# Viper V2 Pro Firmware Tools

> **下载前必看 / Before Downloading**：本仓库遵守零厂商专有分发原则，**Releases 中只放 SHA-256 校验文件，不提供现成 EXE**。请先从[雷蛇官方支持页](https://mysupport.razer.com)下载对应型号的原版升级器，再按下方命令在自己电脑上离线合成解锁包与回滚包。

> **高风险实验性固件工具 · 独立非官方项目 / High-Risk Experimental Firmware Tool · Unofficial Independent Project**
>
> 本项目为独立社区开源研究工具，**与 Razer Inc.（雷蛇）及任何硬件厂商无任何隶属、授权或背书关系**。本仓库**不分发**任何厂商专有固件、官方更新器可执行文件或已合成的升级/回滚包，仅提供原创开源源码、离线分析/仿真脚本、构建工具与校验清单；当前升级与回滚记录均**尚未完成真机刷写与降级恢复验收**。刷写非官方修改固件存在**设备永久变砖、失去官方保修/RMA 资格、电池或无线异常及无法降级恢复**等不可逆风险，且可能违反游戏反作弊或电竞赛事规则。**本软件按“现状”（AS IS）提供，不附带任何明示或默示担保；使用前请务必完整阅读文末[《法律与免责声明》](#法律与免责声明--legal--liability-disclaimer)，一切后果由使用者自行承担。**
>
> This is an independent, unofficial open-source research project **not affiliated with, authorized, sponsored, or endorsed by Razer Inc. or any hardware vendor**. This repository **does not distribute** proprietary vendor firmware or patched updaters/rollback executables—only original open-source code, offline analysis/simulation scripts, patch tooling, and checksum manifests. Current unlock and rollback package records **have not completed physical hardware flashing or downgrade validation**. Flashing modified firmware carries irreversible risks of **permanent bricking, voided warranty/RMA, hardware/battery/RF malfunction, and failed rollback**, and may violate game anti-cheat or tournament rules. **PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND; READ THE FULL [LEGAL & LIABILITY DISCLAIMER](#法律与免责声明--legal--liability-disclaimer) BEFORE USE. YOU ASSUME ALL RISK.**

**仅适用于毒蝰 V2 Pro（00A5 有线 / 00A6 无线）。** 不适用于 Viper V3 Pro、DeathAdder V4 Pro 或其他型号。

相关仓库：[毒蝰 V3 Pro（ViperV3ProFirmwareTools）](https://github.com/qimosakuyu/ViperV3ProFirmwareTools) · [炼狱蝰蛇 V4 Pro（DeathAdderV4ProFirmwareTools）](https://github.com/qimosakuyu/DeathAdderV4ProFirmwareTools) · [炼狱蝰蛇 V3 有线（DeathAdderV3WiredFirmwareTools）](https://github.com/qimosakuyu/DeathAdderV3WiredFirmwareTools) · [RazerConfig](https://github.com/qimosakuyu/RazerConfig)

## 鼠标端硬件闭环帧同步（Mouse-Side Frame Sync · v2.99.00）

> **重要原理说明（不误导）**：本工具**只修改鼠标端固件（Dev2），完全不改动接收器（Dongle / Dev1）固件**。它不是“接收器发硬触发信号”的双端硬件同步，而是**鼠标端单端硬件闭环锁相**：利用鼠标主控 nRF52840 的 `GPIOTE + PPI + TIMER4` 硬件捕获 PAW3950 `MOTION` 帧沿，以接收器已建立的 2.4G 无线固定时隙（`TIMER4` 1 MHz 时基）为基准，微调传感器 `07:42` 帧周期，把传感器出帧相位锁在无线读取前固定提前量（`target_margin`）。接收器全程保持官方原版。

与 [ViperV3ProFirmwareTools](https://github.com/qimosakuyu/ViperV3ProFirmwareTools)、[ViperMiniSEFirmwareTools](https://github.com/qimosakuyu/ViperMiniSEFirmwareTools)、[DeathAdderV3ProFirmwareTools](https://github.com/qimosakuyu/DeathAdderV3ProFirmwareTools) 对齐，冷启动默认关闭，通过 `0B:86 op=0x10/0x11/0x12` 动态开关与遥测：

- **100% 无损原位压缩（镜像总长 `85,980 B` 不变）**：压缩 PAW3950 上电大表（190 ops）、`M0..M3` 模式表及 7 处可验证重复/循环块（`D1..D7`），原位腾出 10 个代码槽位（`4,249 B` ARM Cortex-M4 Thumb-2 代码，ARM GCC 14.2.1 `-Wall -Wextra -Werror` 零警告）。
- **Ghidra 反编译实锤硬件地址**：
  - `MOTION` 物理引脚：`P1.00`（`0x20`，`GPIOTE_CONFIG0 = 0x00022001`）→ `PPI CH8` → `TIMER4 CAPTURE1/CC1`（1 MHz 无线时基）。
  - 无线时基与状态 SRAM：`STK_TRANSPORT_MODE=0x20003050`、`STK_SENSOR_MODE=0x20003305`、`STK_SPI_BUSY=0x20003316`、`STK_POLL_INTERVAL=0x20004496`、`STK_TBASE_US=0x200044CC`、`STK_HALF_SLOT=0x200044DE`、`STK_RF_STATE=0x20004F38`。
  - 持久化与帧同步 RAM（全部严格位于 `0x20020000` RAM ISR 边界之下）：`PERSIST_RAM=0x2001F000`、`FS_STATE_VA=0x2001FF40`（64 B）、`FS_SNAP_VA=0x2001FF80`（4 B）。
- **新增底层解放项**：
  - **真实内部版本号同步升级**：内部 `00:81` / `00:87`（`0x0003A7E6`）从 `v2.01.01` 同步改为 **`v2.99.00`**，刷到 100% 重启后升级器直接识别完成，不再停在“继续更新”，也不会与原厂 `v2.01.01` 混淆；需要还原时用生成的 `Rollback` 回滚包（`9.99.99` 门槛）即可刷回原厂。
  - **可选 `--txpower8` 满血 `+8 dBm` 2.4G 射频发射功率解锁**：原厂固件将 `RADIO->TXPOWER`（`0x4000150C`）锁死在 `+4 dBm`（`0x000314C4` / `0x00039DD8`）。构建时加 `--txpower8` 可解锁至 nRF52840 硬件上限 `+8 dBm`（发射功率 2.5 倍，4K/8K 无线密集干扰下更稳，不加参数默认维持 `+4 dBm` 省电）。
- **完整安全与闭环特性**：硬件 `GPIOTE+PPI+TIMER4` 零 CPU 延迟捕沿、D=1/D=2 1/4 阻尼自适应锁相（支持 1K/2K/4K 及 Opt-In 8K 禁写子时隙保护）、`07:42` 接管前读快照与关闭/断联精准恢复、P0-01 Bank-0 防砖隔离、P1-05 休眠唤醒热重武装、P1-06 `IDLE_HOLD` 4-edge 迟滞、3 次故障 `FAULT_LATCH` + `RESET` 恢复，以及完整向后兼容 `0B:86` 16 槽持久化钩子。
- **离线验证状态**：Unicorn ARM Cortex-M4 闭环仿真测试 `test_v2pro_framesync.py` **27/27 PASS**；实机刷写与真机长期稳态 **未验证**。

### 离线构建与仿真验收命令

```powershell
# 1. 运行 27 项完整无损等价性 + 0B:86 + 鼠标端帧同步 + 版本号 + +8 dBm 闭环仿真测试
python test_v2pro_framesync.py

# 2. 离线合成升级包与原厂回滚包（严格只读官方原版 EXE；加 --txpower8 开启 +8 dBm 射频）
python build_v2pro_framesync.py --official "path\to\ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe" --out-dir out --txpower8
```

## 核心解锁功能速览 / Key Features at a Glance

通过 `0B:86` 实时 SPI 读写钩子与 16 槽 RAM 模式切换自动重放，配合轻量驱动 [RazerConfig](https://github.com/qimosakuyu/RazerConfig)（`DEV_SPI_ALLOW`），完整解锁 **PAW3950 全部 8 项底层传感器控制**（参数保存在 RAM 内存，切 DPI/回报率不掉；无线彻底关电源开关或断电后恢复原厂默认，重开 RazerConfig 一键写回）：

- **传感器扫描帧率 8 档（`07:42` + `06:53` + `06:62`）**：覆盖原厂自适应、13K 低压稳态、13K–20K 竞技高频及极致无滤波高频档。
- **硬件移动同步 / Motion Sync（`0D:48` bit0）**：随时开关；1000Hz 下开启平均多约 0.5ms（最坏 1.0ms），选配 HyperPolling 8K 接收器跑 8000Hz 时平均仅约 0.06ms（最坏 0.125ms）。
- **静态自动降频 / CPI Downshift（`05:44` bit6）**：禁止慢速微调时传感器悄悄换挡降频，保证快慢甩枪手感完全一致。
- **落地响应 4 档（`0C:4D` + `18:54`）**：6.25ms（`0x02/0x02`）、12.5ms（`0x04/0x04`）、450ms 稳态（`0x90/0x90`）、FW 高 CPI 档（`0x10/0x10`）。
- **静止死区 3 档（`06:6B` mask `0x3F`）**：关闭 `0x00` / 中档 `0x20` / 高档 `0x3F`，打 FPS 推荐关闭。
- **高 DPI 平滑 4 档（`0D:4F` mask `0x83`）**：关闭 `0x00` / 轻度 `0x80` / 中度 `0x81` / 重度 `0x82`。
- **直线修正（`00:56`）与禁用传感器休眠（`00:40` bit7）**：支持实时开关；架枪零唤醒延迟，代价是无线续航下降。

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

- **前置环境**：Windows + Python 3.10+。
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
