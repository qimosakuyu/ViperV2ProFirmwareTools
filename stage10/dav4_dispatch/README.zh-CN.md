# Stage 10：炼狱蝰蛇 V4 Pro（`00BE`）离线 SUIT 封包、DFP1 差分补丁与平台侦察（不含帧同步）

> **仅限离线研究 · 未做真机 · 不分发原厂二进制 · 不含帧同步（Frame Sync）**
> 本目录不包含任何雷蛇官方更新器、原厂固件二进制、`.dfp` 补丁资产或已合成刷机 EXE。使用者须自行从雷蛇官方支持渠道获取 `DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe`（SHA-256 `9a29659c35510d86186570f3ccfff8e6320a714cec37c99dcd6dbeba1a8717`）作为只读输入。

## 1. 平台架构实证（Nordic nRF54H20 SUIT 分层信封）

| 子信封 | 载荷大小 | 内容指纹 / 文件 | `auth[0]` 摘要 | `COSE_Sign1` 签名 |
|---|---|---|---|---|
| `Suit2FWData`（外层） | 537,132 B | 525 段拼接根容器 | SHA-256(`bstr(manifest)`) | **无** |
| `#radio` | 201,412 B（槽位 483,328 B，尾部余量 281,916 B） | 基址 `0x0E06C000`，`Razer DeathAdder V4` 位于 `0x0E09BDD4` | SHA-256(`bstr(manifest)`) | **无**（manifest 引用载荷摘要 3 次） |
| `#application` | 27,604 B | 应用层载荷 | SHA-256(`bstr(manifest)`) | **无** |
| `#top`（`#secdom` + `#sysctrl`） | 305,905 B | `nrf54h20_sec_v10.3.3.bin`、`nrf54h20_sec_rec_v10.3.3.bin`、`nrf54h20_sysctl_v4.2.3.bin` | SHA-256(`bstr(manifest)`) | **EdDSA / Ed25519（`alg=-8`，`kid=1a4000bb00`，64 B 签名）**；不引用 `#radio` / `#application` |

## 2. 对标毒蝰 V2/V3（无帧同步）的工具套件

- `suit_audit.py`：只读递归校验 `Suit2FWData` 全部子信封摘要链、父子引用与 `#top` Ed25519 签名头。
- `build_dav4_offline.py`：离线构建原厂回滚 `Suit2FWData`（`06b9efc9...`）与双阈值候选（保持 `#application` 与 `#top` Ed25519 签名 100% 零改动）。
- `patch_dav4_updater.py`：统一 CLI（`audit` / `rollback` / `threshold`）。
- `make_dav4_patch.py` / `apply_dav4_patch.py`：对标 `VFP1` 的 `DFP1` 洁净室二进制差分生成器与校验应用器（标准库零依赖，原子落盘 + 源/补丁/输出三重 SHA-256 硬校验）。
- `dav4_radio_recon.py`：`#radio` 槽位余量、`0x0B` 指令候选与 nRF54H20 平台侦察脚本。
- `release-checksums.json`：本机离线验证过的 `DFP1` 补丁指纹与输出摘要记录。
- `test_dav4_dispatch.py`：9/9 全链路离线正向与负向回归测试。

## 3. 复现命令（严禁运行官方更新器）

```powershell
python -E -B -X utf8 .\stage10\dav4_dispatch\test_dav4_dispatch.py
python -E -B -X utf8 .\stage10\dav4_dispatch\patch_dav4_updater.py audit --official <STOCK_DAV4_EXE>
python -E -B -X utf8 .\stage10\dav4_dispatch\patch_dav4_updater.py rollback --official <STOCK_DAV4_EXE> --out .\tmp\dav4_rollback.suit2.bin
python -E -B -X utf8 .\stage10\dav4_dispatch\patch_dav4_updater.py threshold --official <STOCK_DAV4_EXE> --low 3200 --high 12000 --out .\tmp\dav4_3200_12000.suit2.bin
python -E -B -X utf8 .\stage10\dav4_dispatch\dav4_radio_recon.py --official <STOCK_DAV4_EXE>
```

## 4. 诚实边界（真机暂缓原因）

1. **未做真机实测**：未验证实体 nRF54H20 设备对无外层签名的 `#radio` / `Suit2FWData` 候选包的接收策略。
2. **暂无经验证的 `0B:86` 真机 HID 分发挂钩**：`#radio` 内部无 >=256 B 空白洞，但 SUIT manifest 槽位尾部有 281,916 B 未占用空间；后续若继续研究需先核实真实运行态映射与 USB/HID 入口。
3. **无官方更新器回灌与救砖验证**：禁止把离线 `.suit2.bin` 强行刷入实体鼠标。
