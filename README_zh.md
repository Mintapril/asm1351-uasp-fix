# ASMedia ASM1351 UASP 稳定性修复固件与开源脚手架（`170726_B1_2B_81`）

**针对祥硕 ASMedia ASM1351（USB-to-SATA 桥接主控）的 114 字节手术刀级 8051 固件修复补丁，以及完整的反汇编、确定性构建、51 项对抗反变砖审查与 Linux `SG_IO` 安全刷写工具链。**

[English README](README.md) · [Windows 使用与刷机说明](docs/WINDOWS.md) · [深入技术分析 (Technical Analysis)](docs/TECHNICAL_ANALYSIS.md) · [免责声明与救砖指南 (Disclaimer)](docs/DISCLAIMER.md) · [开源协议 (LICENSE)](LICENSE)

---

> **重要警告（刷机前必读）**：向 USB 桥接芯片的 SPI Flash 刷写固件属于底层硬件操作，存在**变砖、数据丢失、保修失效**风险。本固件与工具链**仅适用于 ASMedia ASM1351**（`B1` 分支，芯片签名 `0x2D`），按“现状（AS-IS）”提供且不附带任何担保。操作前请务必完整阅读 [docs/DISCLAIMER.md](docs/DISCLAIMER.md)，并备份磁盘数据与原机 64 KiB SPI Flash ROM。

---

## 背景与“大白话”根因解析

市面上大量采用 **ASMedia ASM1351**（`174c:55aa`，原厂固件 `170726_B1_2B_80`）的移动硬盘盒/高速固态 U 盘，在 Linux 与 Windows 下开启 **UASP**（`uas` 驱动）时普遍存在高负载卡死、SCSI 命令超时、甚至莫名回退到 USB 2.0（480 Mbps）的问题。用户通常被迫禁用 UASP（`usb-storage quirks=174c:55aa:u`，损失 NCQ 多队列与 4K 随机性能），或者冒险盲刷 **ASM1352R**（`B5` 双盘 RAID 主控）的异构固件。

我们通过自研 8051 反汇编器（`tools/dis8051.py`）对 ASM1351 原生固件 `170726_B1_2B_80` 与 ASM1352R 较新固件（`180328_B5_20_60`、`220908_B5_48_81`）进行了跨代指令级差分分析，精准定位了祥硕在后续版本中修复的**两大核心 Bug**，并在保留 ASM1351 原生代码主体的前提下，仅手术刀式修改 **114 字节（占全固件 60,902 字节的 0.187%）**：

1. **Bug #1：日常路径滥用 `XDATA 0x9280` 第 7 位（UASP 硬件引擎重度复位）—— 补丁 P1–P5**
   - `0x9280.0` 是轻度队列脉冲，而 `0x9280.7` 是**直接掀桌子式的 UASP 流引擎硬复位**。
   - 原版 `170726_B1_2B_80` 在 `SET_INTERFACE`（切换 Alt0/Alt1）、`CLEAR_FEATURE(HALT)`、SATA NCQ SDB 错误、SATA D2H 错误和 USB Reset 辅助路径里，一上来就无脑拉高 `0x9280.7`，直接把正在协商或排队中的 xHCI Stream 硬件状态炸飞，引发主机侧超时与死循环。
   - **修复方案（完全对齐 `220908_B5_48_81`）**：
     - P1 / P3 / P4 / P5：移除上述常规/可恢复路径中的 `0x9280.7` 置位与清除，保留原有 `0x9280.0` 脉冲与时序。
     - P2：在原厂零区代码洞 `0xB660..0xB675` 放入 22 字节零额外栈开销（纯 `LJMP` 尾跳）的 `R7` 门控桩代码，使 `UASP_ABORT (0x9B2D)` **仅在致命重叠标签/错误 `0x0686.5`（`R7=1`）时才触发 `0x9280.7`**，而 `CLEAR_FEATURE(HALT)` 与 `SET_INTERFACE(Alt1)` 传 `R7=0` 跳过硬复位。
2. **Bug #2：USB 3.0 PHY 寄存器 `XDATA 0xC257..0xC259` 写入顺序颠倒且漏清 `0xC258` —— 补丁 P6–P7**
   - `0xC259.5` 相当于 PHY 参数的“生效开关”，原版在 `main()` 和 `USB Reset` 里先拍开关再写参数 `0xC257`，且从未清零 `0xC258`，容易在链路训练或 USB 复位时锁入脏状态导致掉速回退 USB 2.0。
   - **修复方案（完全对齐 `180328_B5_20_60` 与 `220908_B5_48_81`）**：先写 `0xC257`、再清 `0xC258=0x00`、最后再置位/清除 `0xC259.5`。
3. **版本标识微调 —— 补丁 P8**
   - 将只写 XDATA 版本尾号 `0x07F5` 由 `0x80` 改为 `0x81`（即 `170726_B1_2B_81`），方便刷机后通过 `0xE4` 在线遥测一眼确认新固件已生效。

### 为什么安全？为什么不易变砖？

- **零额外堆栈开销**：静态调用图证明 `main` / `INT0` / `INT1` 最大调用深度与原版完全一致。
- **保留 100% 在线救砖通道**：所有 8 个祥硕厂商 SCSI 命令（`0xE0`–`0xE6`、`0xE8`）以及整个 BOT（`usb-storage`）协议栈 **0 字节改动**。
- **51 项独立对抗审查 + 8051 微仿真全通过**（`tools/asm1351_audit.py`），包含全固件控制流图校验、`IE.7` 中断关断数据流验证，以及在 P6 每一条指令边界模拟 `INT0` 抢占执行 P7 的压力测试。
- **刷机脚本复位前全片 64 KiB 校验**：`0xE2` 逐字节校验通过后才发 `0xE8` 复位；若有任何异常，旧固件仍在芯片 RAM 中运行，不断电即可直接写回原厂备份。
- **隐私安全**：仓库中的 `firmware/170726_B1_2B_81_uaspfix.bin` 仅含 60,902 字节纯固件代码，**不含任何个人序列号或 128 字节配置区**；刷写脚手架会自动读取并保留你**自己设备原本的 128 字节配置区**（VID/PID/序列号/厂商字符串）。

---

## 实机压测与稳定性验证结果

在 Linux 7.0（aarch64 xHCI 主机，原生 `uas` 驱动，SuperSpeed 5 Gbps，`queue_depth=30`）下实机烧录并验证：

| 测试项目 | 实测表现 | 错误数 |
|---|---|---:|
| 顺序读取（1 MiB, QD=8） | **336.8 MiB/s** | 0 |
| 随机 4 KiB NCQ 读取（QD=30） | **202.3 MiB/s（51,795 IOPS）** | 0 |
| 随机 128 KiB（QD=24）+ 并发 SAT SMART | **358.6 MiB/s** | 0 |
| 连续 5 次 `uas` 热解绑/重绑（测 P1/P2 `SET_INTERFACE`） | **5/5 正常恢复（`~370 MiB/s`）** | 0 |
| 在线 `USBDEVFS_RESET`（测 P5/P7 USB Reset） | **直接恢复 `uas` @ 5 Gbps（`370.6 MiB/s`）** | 0 |
| 45 秒全块尺寸混合（4K–1M, QD=30）+ 97 次 SMART + 97 次 `0xE4` | **68,468 IO / 16.23 GiB（`366.0 MiB/s`）** | 0（`UDMA_CRC` +0） |

---

## 仓库目录结构

```text
.
├── firmware/
│   ├── 170726_B1_2B_81_uaspfix.bin   # 60,902 B 纯补丁固件（不含 128 B 个人配置区）
│   ├── patch_manifest.json           # 19 处补丁的确定性字节清单（可从原厂 dump 100% 复现）
│   └── SHA256SUMS                    # SHA-256 校验文件
├── tools/
│   ├── asm1351_tool.py               # Linux SG_IO 一体化脚手架（扫描/遥测/备份/校验/安全刷写/只读压测）
│   ├── asm1351_patch.py              # 确定性本地打补丁、合成 64 KiB ROM、解包与镜像检查工具
│   ├── asm1351_audit.py              # 独立 51 项对抗反变砖审查器 + 8051 指令微仿真器
│   ├── dis8051.py                    # 完整 Intel 8051 反汇编库与命令行工具
│   ├── verify_all.sh                 # 一键离线全量校验（SHA-256 + 单元测试 + 42 项对抗审查）
│   └── tests/test_toolchain.py       # 离线单元测试（补丁往返、ROM 校验、反汇编测试）
├── docs/
│   ├── TECHNICAL_ANALYSIS.md         # 完整逆向分析、8051 汇编对照、ROM 结构与 SG_IO 协议文档
│   ├── WINDOWS.md                    # Windows 10/11（x64/ARM64）UASP 验证、调优与刷机说明
│   └── DISCLAIMER.md                 # 安全须知、免责声明与软/硬件救砖指南
├── examples/
│   └── 99-asm1351-uasp.rules         # 可选 Linux udev 规则（关闭 USB 自动休眠、120s 超时、512 KiB max_sectors_kb）
├── LICENSE                           # MIT 开源协议 + 固件二进制第三方版权声明
├── README.md                         # 英文文档
└── README_zh.md                      # 本文档
```

---

## 快速上手指南（Linux，Python 3.8+，零第三方依赖）

所有脚手架仅依赖 Python 3 标准库，无需 `pip install`。

### 第 1 步：扫描设备并检查当前固件与芯片签名

```bash
sudo python3 tools/asm1351_tool.py scan
sudo python3 tools/asm1351_tool.py info --dev /dev/sgX --read-spi
```

请确认输出满足以下条件：
- `FW Version` 为 `170726_B1_2B_80`（或其他确认是 ASM1351 `B1` 分支的固件，详见 [docs/DISCLAIMER.md](docs/DISCLAIMER.md)）
- `SPI Flash chip_sig=0x2D`（确认为 ASM1351 主控）且 `SPI_WP=0`（未开启硬件写保护）

### 第 2 步：强制备份原机 64 KiB SPI Flash

```bash
sudo python3 tools/asm1351_tool.py backup --dev /dev/sgX --out-dir ./backups
```

会在 `./backups/` 下生成权限为 `600` 的三份备份文件：
- `backup_*_64K.rom`：完整 64 KiB 原厂 ROM（请妥善离线保存并**切勿公开上传**，内含你设备的序列号）
- `backup_*.bin`：提取出的 60,902 字节原厂固件
- `backup_*_cfg128.bin`：你的设备专属 128 字节配置区

### 第 3 步（推荐）：本地确定性复现并运行 51 项对抗反变砖审计

如果你的设备原厂版本正好是 `170726_B1_2B_80`，无需轻信任何预编译二进制，可直接基于你自己的备份本地重新生成，并用独立审查器跑满 51 项检查（42 项 BIN + 9 项 ROM）：

```bash
python3 tools/asm1351_patch.py patch \
  --orig-rom backups/backup_170726_B1_2B_80_*_64K.rom \
  --out-bin /tmp/rebuilt_170726_B1_2B_81.bin \
  --out-rom /tmp/rebuilt_170726_B1_2B_81_64K.rom

# 验证本地构建产物与本仓库固件 SHA-256 逐字节一致：
sha256sum /tmp/rebuilt_170726_B1_2B_81.bin firmware/170726_B1_2B_81_uaspfix.bin

# 运行 51 项独立对抗反变砖审查与 8051 微仿真：
python3 tools/asm1351_audit.py \
  --orig-bin backups/backup_170726_B1_2B_80_*.bin \
  --new-bin /tmp/rebuilt_170726_B1_2B_81.bin \
  --orig-rom backups/backup_170726_B1_2B_80_*_64K.rom \
  --new-rom /tmp/rebuilt_170726_B1_2B_81_64K.rom
```

### 第 4 步：卸载分区并切换至 BOT（`usb-storage`）模式

**严禁在分区挂载状态或 `uas` 驱动下刷写固件！**

```bash
# 1. 卸载该磁盘上所有分区（将 sdX 替换为实际盘符）
sudo umount /dev/sdX* 2>/dev/null || true

# 2. 若当前处于 uas 模式，临时禁用 UASP 切回 usb-storage（BOT）模式：
echo "options usb-storage quirks=174c:55aa:u" | sudo tee /etc/modprobe.d/usb-quirks-temp.conf
# 重新插拔设备后检查，确认显示 Driver=usb-storage：
lsusb -t
```

### 第 5 步：安全烧录（自动备份 + 合成专属 ROM + 复位前 64K 读回校验）

```bash
sudo python3 tools/asm1351_tool.py flash-bin \
  --dev /dev/sgX \
  --bin firmware/170726_B1_2B_81_uaspfix.bin \
  --backup-dir ./backups \
  --yes-i-backed-up \
  --reset
```

`flash-bin` 会自动执行全套防变砖保护：
1. 拒绝挂载中的磁盘、拒绝 UASP 模式、拒绝 `SPI_WP=1`。
2. 擦除前强制再做一次完整的 64 KiB 备份并校验芯片签名 `0x2D`。
3. 提取本机原装 128 字节配置区 + 注入新固件，合成你的设备专属 64 KiB ROM 并计算 `0xEE69` 校验和。
4. 依次下发 `0xE1`（解锁擦除写配置）-> `0xE0` 校验配置 -> `0xE3`（写固件主体与尾部校验）。
5. 下发 `0xE2` 读回整片 64 KiB，`0x0003..0xFFFF` **100% 逐字节一致后**才发送 `0xE8` 冷复位重启。

### 第 6 步：在 Debian / Ubuntu 上持久化启用原生 UASP 并验证

```bash
# 1. 删除此前禁用 UASP 的 modprobe 配置
sudo rm -f /etc/modprobe.d/usb-quirks-temp.conf /etc/modprobe.d/usb-quirks.conf

# 2. 极其关键：重建 initramfs！否则重启后 initramfs 里残留的 usb-quirks.conf 仍会禁用 UASP
sudo update-initramfs -u -k all

# 可用 lsinitramfs 二次确认 initramfs 中已无 usb-quirks.conf：
sudo lsinitramfs /boot/initrd.img-$(uname -r) | grep usb-quirks || echo "Clean: no usb-quirks in initramfs"

# 3. （可选）安装 udev 规则关闭 USB 自动休眠
sudo cp examples/99-asm1351-uasp.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules && sudo udevadm trigger

# 4. 重新插拔或重启后验证 UASP、固件版本、SPI 校验及只读压测：
lsusb -t
sudo python3 tools/asm1351_tool.py info --dev /dev/sgX
sudo python3 tools/asm1351_tool.py verify --dev /dev/sgX --bin firmware/170726_B1_2B_81_uaspfix.bin
sudo python3 tools/asm1351_tool.py stress --dev /dev/sgX --seconds 15 --qd 24 --block-kb 128
```

正常预期：
- `lsusb -t` 显示 `Driver=uas, 5000M`（或 Gen2 口 `10000M`）
- `info` 显示 `FW Version : 170726_B1_2B_81` 且 `Mode (9000) : ... (UASP=ACTIVE)`
- `stress` 无损只读压测 `io_err=0`、`e4_err=0`、`9280.7_hits=0`

---

## Windows（x64 / ARM64）使用与刷机说明

- **无需任何第三方驱动**：刷入 `170726_B1_2B_81` 后，Windows 10/11（含 Windows To Go / 移动固态系统）直接稳定使用系统自带 **`uaspstor.sys`**，消除资源管理器卡死、事件查看器 Event `129`/`153` 重置与随机掉回 USB 2.0 问题。
- **最安全的刷机方式**：建议使用 **Linux Live USB** 引导后执行 `tools/asm1351_tool.py flash-bin`，可自动备份原机 64 KiB ROM、完整保留你的 128 字节配置区并在复位前全片校验。**不要**通过 WSL2 `usbipd-win` 刷写，也**切勿**在从该 ASM1351 盘启动 Windows 的状态下直接刷写本盘。
- **离线工具支持原生 Windows PowerShell**：`tools/asm1351_patch.py`、`tools/asm1351_audit.py`、`tools/dis8051.py` 及单元测试均可在 Windows 原生 Python 3 下直接运行。
- 详细步骤（PowerShell 检查 UASP 与事件日志命令、关闭 USB 选择性暂停、从 `usbstor.sys` 切回 UASP、MPTool 注意事项）请见 **[docs/WINDOWS.md](docs/WINDOWS.md)**。

---

## 校验和参考

| 文件 | 大小 | 8-bit 校验和 | SHA-256 |
|---|---:|---:|---|
| 原厂基线 `170726_B1_2B_80.bin`（本仓库不直接分发） | 60,902 B | `0x4C` | `c57657f7c5cfbaf24499cbec3989180f7711999de60ada4904d5bb19673a8aa2` |
| 修复固件 `firmware/170726_B1_2B_81_uaspfix.bin` | 60,902 B | `0xAD` | `eb1a60b96568a23b677b1ac8965acd9d72262d71a8855f5ab7ea76ef9ea09280` |

---

## 离线单元测试

```bash
bash tools/verify_all.sh
```

---

## 开源协议与版权声明

- 本仓库所有原创代码、反汇编器、补丁工具、对抗审查器、单元测试、补丁清单与文档采用 **MIT License** 开源（详见 [LICENSE](LICENSE)）。
- `firmware/170726_B1_2B_81_uaspfix.bin` 为基于祥硕原厂 `170726_B1_2B_80` 的 114 字节互操作性缺陷修复衍生二进制件，原厂代码版权归 ASMedia Technology Inc. 所有，仅供个人合规硬件修复与技术研究使用。详见 [LICENSE](LICENSE) 与 [docs/DISCLAIMER.md](docs/DISCLAIMER.md)。
