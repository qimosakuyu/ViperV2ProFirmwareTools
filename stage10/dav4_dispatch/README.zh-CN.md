# Stage 10：炼狱蝰蛇 V4 Pro（`00BE`）离线 SUIT 封包与阈值候选构建器

> **仅限离线研究 · 未做真机 · 不分发原厂二进制**
> 本目录不包含任何雷蛇官方更新器、原厂固件二进制或已合成刷机 EXE。使用者须自行从雷蛇官方支持渠道获取 `DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe`（SHA-256 `9a29659c35510d86186570f3ccfff8e6320a714cec37c99dcd6dbeba1a8717`）作为只读输入。

## 1. 与毒蝰 V2/V3 的本质架构差异（已实证）

炼狱蝰蛇 V4 Pro（`00BE` 鼠标载荷，基线 `v1.21.00_r1`）使用 Nordic SUIT CBOR 容器（`DeviceUpdater.resources` 内 525 段拼接的 `Suit2FWData`，537,132 B，SHA-256 `06b9efc9acaedda275a968938b809d20cf9f09fdcd70940d5301dc35c6f8ea42`），内部 trust chain 实测如下：

| 子信封 | 载荷大小 | `auth[0]` 摘要 | `COSE_Sign1` 签名 | 外层引用 |
|---|---|---|---|---|
| `Suit2FWData`（外层） | 537,132 B | SHA-256(`bstr(manifest)`) | **无** | 根容器 |
| `#radio` | 201,412 B | SHA-256(`bstr(manifest)`) | **无** | 被外层 `manifest` 引用（载荷摘要在 `#radio` manifest 中出现 3 次） |
| `#application` | 27,604 B | SHA-256(`bstr(manifest)`) | **无** | 被外层 `manifest` 引用 |
| `#top`（`#secdom` + `#sysctrl`） | 305,905 B | SHA-256(`bstr(manifest)`) | **有：EdDSA / Ed25519（`alg=-8`，`kid=1a4000bb00`，64 B 签名）** | 被外层 `manifest` 引用；`#top` 本身**不引用** `#radio` 与 `#application` |

## 2. 本阶段交付工具

- `suit_audit.py`：只读解析 `Suit2FWData` 并独立校验全部 `bstr` 摘要链、父子引用与 `#top` `COSE_Sign1` 元数据。
- `build_dav4_offline.py`：
  - `rollback` 模式：提取并校验原厂 `Suit2FWData` 逐字节一致（`06b9efc9...`）。
  - `threshold` 模式：调用 `dav4.engine.patch` 修改 `#radio` 双阈值并经 `dav4.engine.verify` 验证，同步重算 `#radio` manifest、外层 `Suit2FWData` manifest 与 `auth[0]` 摘要链；**`#application` 与 `#top`（含 Ed25519 签名）保持 100% 逐字节未改动**。
- `patch_dav4_updater.py`：统一 CLI（`audit` / `threshold` / `rollback`）。
- `test_dav4_dispatch.py`：6 项离线正向与负向回归测试。

## 3. 复现命令（严禁运行官方更新器）

```powershell
python -E -B -X utf8 .\stage10\dav4_dispatch\test_dav4_dispatch.py
python -E -B -X utf8 .\stage10\dav4_dispatch\patch_dav4_updater.py audit --official <STOCK_DAV4_EXE>
python -E -B -X utf8 .\stage10\dav4_dispatch\patch_dav4_updater.py rollback --official <STOCK_DAV4_EXE> --out .\tmp\dav4_rollback.suit2.bin
python -E -B -X utf8 .\stage10\dav4_dispatch\patch_dav4_updater.py threshold --official <STOCK_DAV4_EXE> --low 3200 --high 12000 --out .\tmp\dav4_3200_12000.suit2.bin
```

## 4. 诚实边界（真机暂缓原因）

1. **未做真机实测**：未验证实体鼠标对无外层签名的 `Suit2FWData` / `#radio` 候选包的接收策略（芯片/IronSide 端是否另有校验未知）。
2. **暂无 `0B:86` 真机命令分发入口**：不同于已做仿真挂钩的毒蝰 V2 Pro，蝰蛇 V4 Pro 目前仅完成双阈值与 SUIT 摘要链离线闭环。
3. **无救砖与官方更新器回灌实测**：切勿将离线 `.suit2.bin` 强行刷入真鼠标。
