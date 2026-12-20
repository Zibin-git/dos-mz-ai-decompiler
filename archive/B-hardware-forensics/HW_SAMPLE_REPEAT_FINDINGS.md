# 硬件控制类样本 REPEAT.EXE 分析 finding

> 本文件记录"硬件控制类 EXE 如何在逆向车间验证"的**样本证据与方法边界**。
> 定位：find/edit 是文件/文本程序（行为全在 INT21 + 输出字节），
> REPEAT 是硬件控制器（核心行为在 `in/out` 端口电平），验证尺子必须换。

## 1. 样本与溯源

| 项 | 值 |
|---|---|
| 文件 | `REPEAT.EXE`, 57,875 B, MZ |
| SHA-256 | `58cf03a4a6bd4759f2070bee28279e5c296590429dfea6369579c951ba7ec8d8` |
| 作者 | KB5RYO (Scott Billingsley), Borland C++ 3.0, Version 2A, 2000-12-11 |
| 用途 | 业余无线电中继台控制器（并口控制 PTT/COR/Tone/ID + 看门狗 + 鸣叫 + 呼号 ID） |
| 来源 | https://www.qsl.net/kb5ryo/version2.htm , 下载 repeat.zip |
| 授权 | 免费分享 + "as is" 免责声明，**无正式许可证** → 仅本地分析样本，不入库/再分发 |
| 本地 | `D:/tmp/g34_repeat/`（EXE/CFG/网页/电路图 rep_sch.jpg 全在此） |

## 2. 硬件资料可得性（决定虚拟模型保真度上限）

- **页面正文**给并口引脚定义（作者原话）：
  - Pin 13 Select = Tone encode input
  - Pin 3 IO2 = ID output
  - Pin 16&17 = Ground
  - Pin 2 IO1 = PTT output
  - Pin 11 Busy = COR input
- **手绘电路图** `rep_sch.jpg`（`control.htm` 弹窗 `newWindow()` → `control.htm` → `<img src=rep_sch.jpg>`）：
  - Pin 2 (PTT) → 两级 7404 → 1K → 2N2222 → 继电器线圈（并联 1N914 续流二极管）
  - Pin 3 (ID) → 两级 7404 → ID pulse
  - Pin 11 (COR) / Pin 13 (Tone) → 各两级 7404 缓冲
- **缺失**：时序图（tail / beep / 看门狗时长）、负载/响应特征（继电器吸合时间、COR 去抖、电台侧电气）、端口基址常量。

**结论**：数字层（引脚↔电平）可建准；时序层只能半虚拟（常数在代码里但无硬件图核对）；电气层虚拟不了也不该假装。

## 3. 机器码证据（回看指令，非伪代码）

线性扫 30 处 `in/out`（多为 PIC/PIT/CRT/扬声器），逐处回看确认：

- **0xa89** `mov dx,[bp-0x38]; inc dx; in al,dx` — LPT 状态口（基址+1）读 COR/Tone。
  基址变量 `[bp-0x38]` 唯一赋值在 **0x575** `mov [bp-0x38],ax`，
  而 AX 来自 **0x56f** `call 0xe25`（入参 `0x40`）→ **端口基址运行时获取**（疑 BIOS 数据区 40:xx），
  非硬编码 0x278。→ 虚拟并口必须支持"基址可配置/注入"。
- **扬声器链** 0x2bf6 `in al,0x61` / 0x2bfe `out 0x61,al` / 0x2c02 `out 0x43,al` /
  0x2c06-0x2c0a `out 0x42,al`（8254 ch2 + PC speaker gate）。
- **0x2060** `mov dx,0x3da` + `ror al,1` 循环 = 读 CRT 状态口等垂直消隐（**不是并口**，勿误判）。
- **伪影警告**：线性扫出的 `int 0x35`/`int 0x39`（0x310/0x313）在 DOS 不存在，是字节错位解码；
  其相邻 `out dx,al`(0x312) 同样不可信。关键常量必须逐条回看指令确认。

## 4. 验证路线（设计，非已实现）

真机验证 = **同一虚拟硬件 + 同一引脚激励，两版各跑一遍，录端口事件流，比第一处分歧**：

1. 虚拟并口模型：数据/状态/控制寄存器 + 基址可注入 + 8253/8254 定时器 + speaker gate。
2. 引脚激励脚本：时间轴上 COR/Tone 的电平变化（如第 N tick 拉高 COR）。
3. 事件流：`(逻辑tick, 端口, 方向, 值)`；时间按事件序号对齐，不比绝对毫秒。
4. 比对器：逐事件 diff，报"第几个事件 / 哪个端口 / 原版值 vs 还原版值"。
5. 边界：只证明"软件对数字接口行为一致"，不证明物理整机一致；不接真天线/真电台，用假负载。

## 5. 当前 blocker（诚实标注 no_gradient）

- **dos_vm 无端口拦截能力**：`analysis/` 下无 `in/out` hook，只解释 INT21。
  虚拟并口不能挂进现有 VM，需先扩展指令解释器 → 本次会话未实现到可跑 parity。
- `hw_trace_forensics.py` 的静态指印只能给"可能碰硬件"的线索，
  不能定时序/触发条件（其 coverage_gaps 已显式标注需动态插桩）。
- 下一步前置工作：给 VM 加 port I/O 拦截 + 可控虚拟时钟，再接 B2/B3。

## 6. 对车间工具的验证（已落地）

用 REPEAT + 两个新增代表性硬件样本实测 `hw_trace_forensics.py`：
- `cmos.com`（FreeDOS CMOS 工具，直接 `out 0x70/in 0x71`）— COM 格式
- `SPF2K3VC.EXE`（SPFDisk 硬盘工具）— MZ，32 位端口指令

发现并修复三处（P13-G42）：COM 崩溃 / 32 位前缀漏扫 / 通用端口误报。
详见 `docs/STAGE_REVIEW.md` 与 `tests/test_p13_g42_hw_trace_forensics.py`。
