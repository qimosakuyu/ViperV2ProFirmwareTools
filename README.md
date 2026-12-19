# Viper V2 Pro & DeathAdder V4 Pro Offline Firmware Lab

> **高风险离线固件逆向与仿真研究仓库 · 独立非官方项目 / High-Risk Offline Firmware Research Lab · Unofficial Independent Project**
>
> 本项目为独立社区开源研究工具，**与 Razer Inc.（雷蛇）及任何硬件厂商无任何隶属、授权或背书关系**。本仓库**不分发**任何厂商专有固件、官方更新器可执行文件或已合成的刷机包，仅包含原创开源分析脚本、ARM 离线仿真测试台、驱动编解码适配与校验清单。**本项目所有验证均为电脑端 Unicorn 离线模拟（`physical_confirmation: false`），尚未完成任何真机 USB/HID 通信、休眠唤醒、刷写或降级回滚验收，不提供可直接刷入真鼠标的更新器。** 任何擅自修改或刷写外设固件的行为均存在**设备永久变砖、失去官方保修/RMA 资格、电池或无线异常及无法降级恢复**等不可逆风险。**本软件按“现状”（AS IS）提供，不附带任何明示或默示担保；使用前请务必完整阅读文末[《法律与免责声明》](#法律与免责声明--legal--liability-disclaimer)，一切后果由使用者自行承担。**
>
> This is an independent, unofficial open-source research project **not affiliated with, authorized, sponsored, or endorsed by Razer Inc. or any hardware vendor**. This repository **does not distribute** proprietary vendor firmware, official updater executables, or patched flashers—only original open-source analysis code, offline ARM simulation harnesses, codec adapters, and checksum manifests. **All checks in this repository are offline Unicorn simulations only (`physical_confirmation: false`) with zero physical USB/HID, sleep/wake, flashing, or rollback validation; no flashable updater is generated.** Modifying or flashing peripheral firmware carries irreversible risks of **permanent bricking, voided warranty/RMA, hardware/battery/RF malfunction, and failed rollback**. **PROVIDED "AS IS" WITHOUT WARRANTY OF ANY KIND; READ THE FULL [LEGAL & LIABILITY DISCLAIMER](#法律与免责声明--legal--liability-disclaimer) BEFORE USE. YOU ASSUME ALL RISK.**

**研究对象**：毒蝰 V2 Pro（`00A5` 有线载荷，基线 `v2.01.01_r1`）与炼狱蝰蛇 V4 Pro（`00BE` 鼠标载荷，基线 `v1.21.00_r1`）。不含 `00BF` 接收器，不涉及毒蝰 V4 Pro（`00E5`/`00E6`）。

关联项目：[ViperFirmwareTools](https://github.com/qimosakuyu/ViperFirmwareTools) · [RazerConfig](https://github.com/qimosakuyu/RazerConfig) · [毒蝰 V2 Pro 官方固件页](https://mysupport.razer.com/app/answers/detail/a_id/6048) · [蝰蛇 V4 Pro 官方固件页](https://mysupport.razer.com/app/answers/detail/a_id/20155)

---

## 研究进度与诚实边界（Stage 1 ~ Stage 9 离线闭环）

| 能力维度 | 毒蝰 V2 Pro（00A5） | 蝰蛇 V4 Pro（00BE） | 实机状态 |
|---|---|---|---|
| 原厂模式表解析与无损压缩仿真 | 4 / 4 张表 | 14 / 14 张表 | 仅离线模拟 |
| 自定义模式切换阈值仿真 | 单阈值（原厂 7000） | 双阈值（原厂 4000 / 10000） | 仅离线模拟 |
| 离线实验字段数 / 与 V3 九字段地址重合 | 7 字段（重合 **4/9**：`07:42`、`06:53`、`06:62`、`0C:4D`） | 9 字段（重合 **6/9**：`07:42`、`06:53`、`06:62`、`05:44`、`0C:4D`、`18:54`） | 仅字节地址对照，**未证实跨代传感器物理语义一致** |
| 默认初始化下具备独立页对照的字段 | **2 / 7**（`07:42`、`0C:4D`；其余 5 项依赖默认关闭的条件模板） | **9 / 9**（离线模拟页对照） | 未做真机读回安全实测 |
| RazerConfig RC5（`7eb5f30`）离线编解码与门禁 | 91 已知 PID + 4 未知 PID 全扫（`DEV_SPI_ALLOW` / `DEV_POLL_ONLY` / 帧同步互斥） | 同左，含 8,192 组 GET/SET 与 432 条通道路径 | 仅内存回调模拟 |
| 四态防跳过审计（Stage 9） | 显式隔离电源态 / 硬件态 / 模式缓存态 / 主机覆盖态，40 组场景 + 290 配置全扫通过 | 同左（含 `M13 -> M8` 未知电源态强制重载与 `00:40` 历史追踪） | 仅离线模拟 |
| 真机 USB/HID `0B:86` 入口、断电保存与刷写包 | **未实现 / 未放行** | **未实现 / 未放行** | **禁止用于实机刷写** |

---

## 目录结构

- 根目录核心引擎：`tables.py`、`compact.py`、`overlay.c`、`build_core.py`、`runtime.py`、`emulate.py`、`integration.py`、`lab.py`、`sweep.py`、`verify.py`、`v2/`、`dav4/`
- `stage2/` ~ `stage6/`：原厂模式表重排、ARM 总线完成与 proof 边界探针、冷启动清零静态证据、防错页守卫与 PC 端内容寻址快照存储
- `stage7/` ~ `stage8/`：V2 原厂初始化与页对照探针、450 B ARM 守卫例程、6,796 来源去重至 290 配置的全量离线回归与假页别名反例测试
- `stage9/`：
  - `stage9/codec/`：`RazerConfig` RC5（`7eb5f30`）独立离线编解码适配器、确定性双编译检查与 91+4 PID 传输层门禁测试
  - `stage9/lifecycle/`：四类状态显式拆分状态机（`state_audit.py`）与未知电源态/锚点漂移隔离回归
  - `stage9/semantics/`：对标毒蝰 V3 Pro 九字段的逐项差距矩阵（`v3_gap_matrix.py` / `v3_gap_matrix.json`）
  - `stage9/l3_audit.py` & `stage9/run_all.py`：独立对抗审计与一键离线复跑入口
- `stage10/v2_dispatch/`：毒蝰 V2 Pro（`00A5`）顶层 `0x36CC4` 分发器 `0B:86` 挂载仿真（`hook_0b86.c` 230/490 B 于 `0x2D7D8`）、6/6 离线用例日志（`verified.log`）与纯原厂回滚 SFX 离线构建校验脚本（`build_v2_rollback_offline.py`，不运行更新器、不触碰真机）

## Stage 10：毒蝰 V2 Pro 顶层 0B:86 分发仿真与离线回滚包校验

- **离线仿真结论**：在隔离模拟中将 `hook_0b86.c`（`-Os`，230/490 B，SHA-256 `5e9388f8248aa4537b51cda9b6c3646ce50da49030ef00ec63d1be39914b3eae`）挂载至 `0x2D7D8` 并经 `0x36D30` 分流，6/6 组用例全部通过（含写/读库 7 与库 0、BUSY `0xBB`、8 组非法参数、坏 XOR 拒收与 5 条原厂 `0x0B` 逐字节回归）。
- **回滚包校验边界**：`build_v2_rollback_offline.py` 仅在本地离线校验原包与 `Dev2` 摘要、改写 `DevFWVer2` 为 `2.99.00`、清除 Authenticode 证书表并重算 PE 校验和；**尚未做任何真机刷写、唤醒或降级实测**。

---

## VFP1 离线补丁拆解与合成（对标 ViperFirmwareTools / DeathAdderV3WiredFirmwareTools）

> **仅适用于毒蝰 V2 Pro（`00A5` 有线载荷，基线 `v2.01.01_r1`）。** 不含 `00A6` 接收器或雷蛇原装升级器。本仓库与 Release **不分发**任何厂商 `.exe` 或已合成刷写包，仅分发自有 VFP1 差分补丁与校验/合成脚本。

从[毒蝰 V2 Pro 官方固件页](https://mysupport.razer.com/app/answers/detail/a_id/6048)自备 `ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe`，并从 [v0.10-v2-offline-patches Release](https://github.com/qimosakuyu/ViperV2-DAV4-FirmwareLab/releases/tag/v0.10-v2-offline-patches) 下载 `ViperV2Pro-00A5-v2.99.00-offline-r1-patches.zip` 与 `apply_firmware_patch.py`，放同一目录执行：

```powershell
py -3 -B .\apply_firmware_patch.py ".\ViperV2Pro-00A5-v2.99.00-offline-r1-patches.zip" ".\ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe" livehook .
```

如需离线合成回退候选，把 `livehook` 替换为 `rollback`。脚本只校验输入、生成并核对一个新文件，**不会启动升级器、刷机或覆盖已有文件**。如需从本地官方原包与候选包重新生成 `.vfp`，可用标准库脚本 `make_v2_patch.py`。

| 内容 | 字节 | SHA-256 |
|---|---:|---|
| 官方输入 `ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe` | 4,411,328 | `7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626` |
| 补丁包 `ViperV2Pro-00A5-v2.99.00-offline-r1-patches.zip` | 78,272 | `9ff73879821b0445ee3336ab6e1c7bf06a97a9fc0e846f0d7dbd4aba06a23aab` |
| `livehook.vfp`（ZIP 内） | 77,194 | `90b8b5a06892581caca8b4a80a5a5520a88af60948eb730474b9b8b223c571ea` |
| `rollback.vfp`（ZIP 内） | 902 | `e546aabd7d67038f33da8adfbb6fb419bd991b5ced9d7e75f0488cbe77824365` |
| 离线合成 `ViperV2Pro_00A5_v2.99.00_Livehook_OfflineCandidate.exe` | 4,401,430 | `6ce90ae2aebd6da75d3159eb6ef16c83d51325b11b5e000f6f2868e22d415af9` |
| 离线合成 `ViperV2Pro_Official_Stock_v2.01.01_Rollback_OfflineCandidate.exe` | 4,401,332 | `cc38e2d2ffc28a0da63f233f2e9535e157d2562d59b2ea50c71e928c48585883` |

完整机器可读校验见 `release-checksums.json`。**实测状态**：已完成离线往返合成与 SHA-256 逐字节比对（`match=True`）；`physical_confirmation: false`（尚未做真机刷写、唤醒或降级实测）。


---

## 本地离线复现（严禁运行官方更新器）

本仓库不含任何厂商二进制或第三方工具链。需自行准备：

1. Python 3.12+、`capstone`、`unicorn==2.1.4`、`pefile`、MinGW-w64 `gcc` 与 `zig 0.13.0`（用于交叉编译 `overlay.c` / `guarded.c`）。
2. 从雷蛇官方支持页自行合法获取对应原厂更新器（仅作只读数据输入，切勿运行）：
   - `VIPER_V2_STOCK` 指向 `ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe`
   - `DAV4_STOCK` 指向 `DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe`
3. 通过环境变量指向本地克隆的 [RazerConfig](https://github.com/qimosakuyu/RazerConfig) 对应提交源码目录（`S3_DRIVER`、`S7_DRIVER`、`S9_RC5_DRIVER`、`S3_GCC`），再执行：

```powershell
python -E -B -X utf8 verify.py --full
python -E -B -X utf8 stage9/run_all.py
python -E -B -X utf8 stage9/run_all.py --full
```

---

## 法律与免责声明 / Legal & Liability Disclaimer

### 1. 非官方声明与商标归属 / Non-Affiliation & Trademarks
本项目（`ViperV2-DAV4-FirmwareLab`）为独立个人/社区开源技术研究项目，**与 Razer Inc.（雷蛇）、PixArt Imaging、Nordic Semiconductor、NXP Semiconductors 或任何其他硬件/软件厂商均无任何隶属、合作、授权、赞助或背书关系**。文中提及的 `Razer`、`Viper`、`DeathAdder`、`Focus Pro`、`HyperPolling`、`Motion Sync` 及其他产品名称、型号与标识均为其各自权利人的注册商标或商标，仅用于客观说明研究对象。

`ViperV2-DAV4-FirmwareLab` is an independent open-source research project and is **not affiliated with, associated with, authorized, endorsed, or sponsored by Razer Inc., PixArt Imaging, Nordic Semiconductor, NXP Semiconductors, or any other vendor**. All product names, model numbers, and trademarks mentioned herein are the property of their respective owners and are used strictly for descriptive hardware-identification purposes.

### 2. 零厂商专有文件分发与洁净室范围 / Zero Proprietary Redistribution & Clean-Room Scope
本仓库**不托管、不包含、亦不分发**任何厂商专有固件、官方更新器可执行文件、提取出的二进制镜像或已合成的刷写包。使用者须自行从厂商官方支持渠道合法获取原始更新器并遵守厂商许可条款；本项目仅供个人合法拥有设备的底层互操作性、离线仿真与硬件行为研究之用。**使用者不得对外分发、出售或商业化利用本地提取或合成的含厂商专有载荷的二进制文件**，否则由此引发的一切知识产权或合规责任由使用者自行承担。

This repository **does not host, include, or redistribute** any proprietary vendor firmware, official updater executables, extracted binary images, or pre-patched flashers. Users must independently obtain official updaters from Razer's official support channels subject to Razer's terms. This project is provided solely for personal hardware interoperability, educational research, and offline analysis on devices lawfully owned by the user. **Users must not redistribute, publish, or commercially exploit locally extracted or synthesized binaries containing proprietary vendor payloads**, and bear sole responsibility for complying with applicable laws and vendor EULAs.

### 3. 风险自担（变砖、保修、硬件与数据） / Full Assumption of Risk
本仓库产物仅为离线仿真研究代码，**不构成可刷入实体设备的稳定固件**。任何基于本研究代码自行修改、打包或刷写外设固件的操作均属极高风险行为，使用者即视为充分知晓并**自行承担全部风险**，包括但不限于：鼠标或接收器永久变砖、官方质保/RMA 失效、异常功耗/发热/无线射频故障、配置丢失以及无法降级恢复。

All artifacts in this repository are offline simulation research code only and **do not constitute flashable firmware for physical hardware**. Any attempt to modify, package, or flash peripheral firmware based on this research is an extremely high-risk operation for which **you expressly assume all risks**, including permanent bricking, voided warranty/RMA, abnormal power/thermal/RF malfunction, data loss, and inability to recover.

### 4. 电竞赛事与反作弊合规责任 / Esports, Anti-Cheat & Tournament Compliance
本项目不保证任何相关研究结论、寄存器调整或配套工具符合任何游戏服务条款、反作弊系统规则或电竞赛事硬件规范。使用者须自行核实合规性并承担全部风险。

No representation is made that any research findings, register adjustments, or companion tools comply with any game Terms of Service, anti-cheat system, or tournament/LAN hardware rules. Users are solely responsible for verifying compliance and assume all risks.

### 5. 无担保与责任限制（MIT 许可） / No Warranty & Limitation of Liability (MIT License)
本项目依据根目录 [MIT License](LICENSE) 开源发布。在适用法律允许的最大范围内，软件、源码及文档均按“现状”（AS IS）提供，无任何明示或默示担保，作者与贡献者不对任何直接、间接、附带、特殊或后果性损害承担任何责任，亦不承担维护、技术支持或救砖义务。

> **THE SOFTWARE, SOURCE CODE, AND DOCUMENTATION ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, SAFETY, RELIABILITY, AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY ARISING FROM OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.**

### 6. 权利人联系与中立处理 / Rights-Holder Notice & Neutral Takedown
本项目尊重所有第三方的合法知识产权。如任何权利人认为本仓库中的公开内容涉嫌侵犯其合法权益，请通过 GitHub Issue 或仓库维护者公开联系方式提交具体说明与权属依据，维护者将在核实后及时、中立地审查并处理。

This project respects third-party intellectual property rights. If any rights holder believes that material in this repository infringes their rights, please contact the maintainer via GitHub Issues or public profile contact details with specific identification and supporting basis for prompt, good-faith review and removal where appropriate.
