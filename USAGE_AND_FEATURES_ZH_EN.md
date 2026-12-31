# ViperV2ProFirmwareTools 毒蝰 V2 Pro 固件解放工具箱

> **2026-12-30 · 离线校验 / Offline only** · [本批文件与验证范围](OFFLINE.md) · [SHA-256](SHA256SUMS_OFFLINE.txt) · [JSON](offline-bundle.json)
> 未做真机刷写、掉电或恢复验收。仓库不分发厂商二进制。 / No device or recovery test; no vendor binaries.

> ViperV2ProFirmwareTools — Razer Viper V2 Pro Firmware Unlock Toolkit

## 1. 仓库定位与硬件范围 / Overview & Hardware Scope

- **适用型号 / Supported Models**: Razer Viper V2 Pro（毒蝰 V2 Pro，USB 0x00A5 / 无线 0x00A6） / Razer Viper V2 Pro (USB 0x00A5 / Wireless 0x00A6)
- **光学传感器 / Optical Sensor**: Focus Pro 30K (PAW3950)
- **官方基线固件 / Stock Base Firmware**: v2.01.01_r1
- **配套仓库 / Companion Repo**: https://github.com/qimosakuyu/RazerConfig
- **开源协议 / License**: 自定义非商用与实质二次开发协议（可自用/改 UI/优化底层，严禁商用与原样搬运换皮，详见 LICENSE） / Non-Commercial & Substantive Derivative License (see LICENSE)

## 2. 功能详解（离线寄存器映射与候选参数 / Offline Register Mapping & Candidate Settings）

### 2.1 离线分析候选与 RAM 重放设计（毒蝰 V2 Pro · 00A5/00A6 · PAW3950）
- **静态分析结果**：源码与离线差分包含 `0B:86` SPI 命令处理、最多 16 槽 RAM 重放表及若干传感器配置候选。该证据只说明候选代码结构，不证明实体设备接受命令、完成重放或支持全部 8 项控制。
- **配套驱动**：RazerConfig PR 中包含对应协议调用；驱动模拟测试不等于实体鼠标/接收器传输验收。
- **专业术语说明**：离线源码包含对 `0B:86` 私有子命令（op=1/2/3/4）的处理与模式重放逻辑。设备端分派、调用时序、RAM 保存范围及实际执行效果均未完成真机验证。
- **断电边界**：源码设计使用 RAM 槽位而非持久化 Flash；实体设备是否写入、何时清空、切换 DPI/回报率后的状态均未实测。不得承诺配置保持、一键恢复或无副作用。
- **English**: Offline source analysis contains a proposed `0B:86` SPI command path and a 16-slot RAM replay design. Device acceptance, runtime replay, persistence, and all claimed sensor controls remain unverified on physical hardware.

### 2.2 传感器扫描帧率预设 / PAW3950 Sensor FPS Presets（`07:42` + `06:53` + `06:62`，共 8 档）
- **候选寄存器档位**：源码包含 8 组 `07:42`、`06:53`、`06:62` 参数组合；名称（如 20,000 FPS / 13,000 FPS）仅为候选档位标签，实际帧率、模式切换和功耗均未测量。
  1. **20,000 FPS 标签候选**（`0x11, 0x01, 0x01`）：寄存器值映射已记录；实体设备实际扫描帧率 NOT VERIFIED。
  2. **13,000 FPS 标签候选**（`0x1A, 0x01, 0x01`）：实际扫描帧率及功耗 NOT VERIFIED。
  3. **Dynamic 标签候选**（`0x28, 0x03, 0x02`）：设备是否按手速变频 NOT VERIFIED。
  4. **Factory-high 标签候选**（`0x14, 0x01, 0x01`）：实体设备对应模式 NOT VERIFIED。
  5. **原厂运行时模式表候选**：离线记录了四组参数；与原厂运行时行为是否一致尚未在设备上验证。
- **使用边界**：在完成真机测试前，不根据档位名称推荐竞技、低功耗或特定手感设置。
- **English**: The repository records eight candidate register triplets. FPS labels and runtime behavior are not measurements and remain unverified on hardware.

### 2.3 硬件移动同步 / Motion Sync（`0D:48` bit0，开 / 关）
- **候选位说明（ON）**：源码包含 `0D:48` bit0 的置位路径；是否实现采样同步、轨迹平滑或降低微抖尚未实测。
- **候选位说明（OFF）**：源码包含清除此位的路径；实际采样时序与延迟变化未测量。
- **延迟边界**：本仓库没有该设备组合的采样时序或端到端延迟实测数据，不提供毫秒级收益承诺。
- **English**: `0D:48` bit0 is a candidate configuration bit; synchronization and latency effects have not been measured.

### 2.4 动态降频抑制 / CPI Downshift Disable（`05:44` bit6，默认 / 关闭）
- **默认（`0x00`）**: 允许传感器在低速微动时按原厂策略动态下调内部采样/跟踪倍率以省电。
- **候选位（`0x40`）**：源码包含 `05:44` bit6 的修改逻辑；低速采样是否停止降频、手感是否改变均未验证。
- **English**: The `05:44` bit6 candidate is present in source; actual downshift behavior and tracking effects are unverified.

### 2.5 落地响应 / Landing Response（`0C:4D` + `18:54`，共 4 档）
- **全部可选档位**:
  1. **6.25 ms 标签候选**（`0x02 / 0x02`）：参数标签不代表实测恢复时间。
  2. **12.5 ms 标签候选**（`0x04 / 0x04`）：实际响应时间未测量。
  3. **450 ms 标签候选**（`0x90 / 0x90`）：实际行为与原厂模式是否一致未测量。
  4. **FW High-CPI 标签候选**（`0x10 / 0x10`）：实体设备响应未验证。
- **使用边界**：上述毫秒值是档位命名/设计参考，不是本项目测得的延迟或落地恢复数据。
- **English**: The timing labels are not measured latency values; actual lift-off recovery behavior is unverified.

### 2.6 静止微动死区 / Static Deadzone（`06:6B` bit0..5，共 3 档）
- **全部可选档位**:
  1. **Raw 候选**（`0x00`）：实际死区阈值与微动响应未测量。
  2. **Stock 标签候选**（`0x20`）：与原厂行为是否一致未验证。
  3. **Steady 候选**（`0x3F`）：实际过滤强度与漂移抑制效果未测量。
- **使用边界**：不对微动精度、漂移或环境抗干扰效果作保证。
- **English**: These are candidate deadzone register values; threshold and tracking effects have not been measured.

### 2.7 高 DPI 平滑（波纹控制） / High-DPI Smoothing & Ripple Control（`0D:4F` mask `0x83`，共 4 档）
- **全部可选档位**:
  1. **Raw 候选**（`0x00`）：滤波行为与延迟未测量。
  2. **Light / Stock 标签候选**（`0x80`）：与原厂效果是否一致未验证。
  3. **Medium 候选**（`0x81`）：实际滤波强度未测量。
  4. **Heavy 候选**（`0x82`）：实际滤波、延迟和高 DPI 表现未测量。
- **使用边界**：不提供特定 DPI 下的推荐档位；请勿将档位名理解为已测得的画面或手感效果。
- **English**: Four candidate smoothing values are recorded; filtering, latency, and DPI-dependent effects are unverified.

### 2.8 直线修正 / Angle Snapping（`00:56`，开 `0x0D` / 关 `0x00`）
- **候选位（ON）**：源码包含 `00:56` 的候选值 `0x0D`；实际直线修正效果未验证。
- **候选位（OFF）**：源码包含 `0x00` 候选值；实际输出轨迹是否为未处理原始轨迹未测量。
- **English**: The `00:56` values are candidate settings; angle-snapping behavior has not been verified on hardware.

### 2.9 禁用传感器休眠 / Disable Sensor Rest Mode（`00:40` bit7，开 / 关）
- **候选位（ON）**：源码包含 `00:40` bit7 修改逻辑；是否阻止 Rest 状态、是否改变首帧唤醒延迟未实测。
- **候选位（OFF）**：实际休眠行为、无线续航与唤醒响应均未测量。
- **使用边界**：不承诺零唤醒延迟或任何续航变化；相关性能数据目前为 NOT VERIFIED。
- **English**: The `00:40` bit7 candidate has not been tested for Rest-state behavior, wake latency, or battery impact.

## 3. 离线构建与验证边界 / Offline Build & Verification Boundary

> **禁止误用 / Do not flash**：本仓库尚无独立真机刷写、读回、断电、无线稳定性或官方恢复证据。生成的 Unlock/Rollback EXE 均为离线研究候选，不是经验证的设备更新器。不要运行候选 EXE，不要据此执行刷写、降级或恢复。

### 中文：仅限离线候选生成
1. 仅使用自备的官方原版更新器作为只读输入；先核对输入文件名与 SHA-256。
2. 在隔离目录运行离线分析/构建脚本（例如 `build_v2pro_framesync.py`），将输出写入全新的候选目录。
3. 对候选文件执行结构检查、清单复算与 SHA-256 回读；记录构建脚本版本、输入摘要、输出摘要和日志。
4. **停止在离线验证阶段**：不要启动生成的 Unlock、Rollback 或 StockRollback EXE；不要连接设备进行刷写或 USB/HID 操作。
5. 官方恢复能力、升级器识别、刷写结果、设备功能、持久化、无线性能及 Synapse 共存均标记为 `NOT VERIFIED`。

### English: Offline candidate generation only
1. Use a user-supplied official updater as a read-only input and verify its filename and SHA-256 first.
2. Run the offline analysis/build script (for example, `build_v2pro_framesync.py`) in an isolated workspace and write outputs to a new candidate directory.
3. Validate candidate structure and recompute every listed SHA-256; retain the script version, input/output digests, and logs.
4. **Stop after offline validation.** Do not launch generated Unlock/Rollback/StockRollback executables, connect a device for flashing, or perform USB/HID operations.
5. Updater recognition, physical flashing, device behavior, persistence, wireless performance, Synapse coexistence, and official recovery remain `NOT VERIFIED`.

> **验证说明 / Verification Notice**：现有构建、反汇编、模拟和校验均为离线证据，不构成真机验收。/ Existing build, disassembly, emulation, and checksum results are offline evidence only and do not constitute physical-device acceptance.
