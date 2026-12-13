# 贪吃蛇样例：原程序 vs 逆向还原程序 对比 matrix

> **更新（2026-12-13）**：本文记录的是 P4 初始版（sim=0.533，失败）。经 P6「静态语义 + 动态规格
> 合流」改造后已达到 **sim=1.0「行为一致」**（目标 ≥0.9），达标版见
> [`SNAKE_COMPARISON_MATRIX_P6.md`](SNAKE_COMPARISON_MATRIX_P6.md)。本文保留作失败根因的历史证据。

> 测试时间 2026-12-13 · 样例 `samples/src/snake_demo.c`（自动演示版贪吃蛇）
> 原程序 `samples/bin/snake.exe` · 逆向还原 `skills/p4_recon_codegen` 生成 C → OpenWatcom 重编译 `recon.exe`
> 证据：Ghidra 导出 `ghidra_export.json`、`report.json`、DOSBox-X trace、差分回路结果全部落盘。

## 0. 样例设计（为什么选它）

贪吃蛇是比 hello 更真实的被测目标：**多函数 + 二维状态 + 循环 + 字符串常量 + 非零退出码**，
能同时考验静态伪代码导出、字符串还原、INT21 语义回溯与动态行为比对。
为适配 DOSBox-X 无头环境，做成**自动演示版**：固定移动路径 + 固定食物位置，不用键盘输入
（读键会阻塞），trace 完全可重复。输出统一走 `INT 21h AH=09h`（DS:DX → `$` 结尾串），
退出 `AH=4Ch` 返回得分（2 表示吃到两个食物）。

## 1. 核心对比 matrix

| 维度 | 原程序（元程序） | 逆向还原程序 | 判定 |
|---|---|---|---|
| 源码形态 | C 源码 137 行（`snake_demo.c`，含结构体式二维状态、4 方向表、路径表） | 自动生成的 C 骨架 20 行（3 个 `$` 串 + `intdos` 输出 + `return 0`） | ❌ 控制流/状态机未还原 |
| MZ 文件大小 | 2102 B（装载模块 2054 B） | 1550 B（装载模块 1502 B） | — 小 26%（丢失游戏逻辑） |
| MZ 重定位条目 | 4 | 4 | ✅ 同为 small model 标准布局 |
| 入口 IP | `0x02C4`（Ghidra: `entry` @0x102C4） | `0x00D6`（编译器生成的 `_main_` 入口） | — 入口偏移不同属正常 |
| 装载模块熵 | 6.803 | 6.793 | ✅ 均非加壳（低熵正常代码） |
| 静态函数数 | 38（Ghidra 导出，含 C runtime 库函数） | 1（main） | ❌ 库函数/游戏函数均未被识别还原 |
| 关键业务字符串 | `=== SNAKE DEMO (auto) ===`、`YOU WIN! score=2`、`GAME OVER` + 6 帧地图 | 3 个 `$` 结尾串全部找回（含 `\r\n` 转义），6 帧地图为运行时生成故静态不可见 | ⚠️ 静态串 3/3 命中；动态帧不可还原属预期 |
| INT21 AH=09h 调用 | 8 次（标题 + 6 帧地图 + 结束消息，食物修正版） | 3 次（标题 + YOU WIN + GAME OVER） | ❌ 缺 5 帧 |
| 退出码 | `AH=4Ch AL=02`（得分 2） | `AH=4Ch AL=00` | ❌ 得分状态未还原 |
| 控制台输出字节 | 405 B/轮（2 轮窗口一致） | 56 B | ❌ 仅 14% |
| 抽象事件序列 | `LOAD` + 8×`CALL:09h` + `EXIT:2` | `LOAD` + 3×`CALL:09h` + `EXIT:0` | ❌ 序列长度 10 vs 5 |
| 序列相似度 | — | — | **0.533（行为偏离）** |
| 地址级探针命中 | 跳过（38 函数 > 12，C runtime 栈尾声会破坏 stub） | 不适用 | ⚠️ 诚实降级，无地址级证据 |
| 交叉验证语义桥 | 输出桥命中（405 B ↔ 静态串长度），INT21 桥命中 | — | ✅ 静态×动态在**原程序**上自洽 |
| P2/P3 LLM 槽 | trace 摘要 + 佐证推理均 `mode=llm` | — | ✅ 动态叙述可用 |
| P4 代码生成槽 | — | `mode=rule`（GLM API 临时 `WinError 10061` 拒绝连接，规则骨架降级） | ⚠️ 本次未用上 LLM 推理 |

## 2. 关键发现（逆向分析师视角）

### 2.1 静态证据的「可见 / 不可见」边界
Ghidra 对 C runtime 程序的静态导出呈现典型分层：

- **可见**：Ghidra 手动字符串扫描抓到 3 个业务 `$` 串（addr `0x10742/0x1075f/0x10773`），
  但**抓不到运行时逐帧地图** —— 地图是运行时在 `frame[]` 缓冲区逐字节渲染的，静态字节流里不存在。
  这是 P4 降级骨架只能输出 3 条消息的根因，也是「逆向程序只写 3 串」的直接证据。
- **半可见**：`int21_static` 回溯只拿到 C runtime 库函数（`FUN_1000_048b`）的 `AH=4A/4C/40`，
  我们源码里 `put_string()` 的 `AH=09h` 经 `intdos()` 库封装后**静态回溯丢失**
  （`ah=None` 的调用点占多数）。P4 新增的 `$` 结尾串兜底路径正是为补这个洞。
- **不可见**：得分变量 `score`、蛇身数组 `sx/sy`、路径表 `PATH[]` 的语义 —— 这些在伪代码里
  是寄存器/栈操作，试验版模型未能在本次 API 可用期内推理。

### 2.2 探针在 C runtime 程序上的适用性边界
手写汇编样例（hello/multiseg）探针工作正常（地址级 confirmed 0.95）；但贪吃蛇 `snake.exe`
有 38 个函数，其中大量是编译器生成的栈尾声（`MOV SP,BP; POP DI; POP SI; POP BP`）。
stub 探针把入口指令搬到模块尾再回跳，会破坏这类函数的栈平衡 —— 实测打补丁后程序
刚启动就挂死（DOSBox-X 日志只有 `AH=30,AL=0` 的 runtime 调用，无任何业务 `AH=09h`）。
据此在 `backend/app.py` 加了函数数 > 12 的诚实跳过门：宁可没有地址级证据，也不产生误证据。

### 2.3 差分回路的判别力
同一套 `diff_run` 在手写汇编样例上给出 `sim=1.0 行为一致`（正确代码）与 `0.857 行为部分一致`
（LLM 缺陷代码）；在贪吃蛇样例上给出 `0.533 行为偏离`。梯度合理，说明评价器的区分度可信 ——
低分不是评价器误判，而是还原程序确实丢了游戏逻辑（5 帧 + 得分状态）。

## 3. 证据定位

| 结论 | 证据文件 | 定位 |
|---|---|---|
| 原程序 8 次 AH=09h / EXIT:2 | `data/analysis_out/<sha>/dyn_run*/dosbox-x.log` | `DEBUG DOSMISC:Executing interrupt 21, ah=9` ×8 / `ah=4c, al=2` |
| 38 静态函数 / 3 `$` 业务串 | `data/analysis_out/<sha>/ghidra_export.json` | `.functions[]`（38 项）、`.strings[]` @0x10742/0x1075f/0x10773 |
| 语义桥命中 / 405 B 输出 | `data/analysis_out/<sha>/report.json` | `.summary.program_output_bytes_windows=[405,405]`、`.summary.string_output_evidence=true` |
| 逆向程序 3 次 AH=09h / EXIT:0 / 56 B | `D:/tmp/snake_diff2` | `recon/c_drive/recon.exe` 动态窗口 + `full_result.json` |
| 序列相似度 0.533 | `D:/tmp/snake_diff2/full_result.json` | `.similarity`、`.seq_orig`、`.seq_recon` |
| P4 规则降级原因 | 同上 | `.codegen.meta.reason = 槽 p4_recon_codegen 全部 provider 不可用: WinError 10061` |
| 探针跳过原因 | `report.json` / task | `probe_warning = 函数数 38 > 12 (C runtime 程序), 探针跳过以避免栈尾声破坏` |

## 4. 结论与后续

- **本次测试证明**：平台对**手写汇编样例**能形成完整证据链（地址级探针 + 差分高相似），
  对**C runtime 编译样例**能稳定产出静态/动态/语义桥证据与诚实的行为偏离判定，
  但自动代码还原在试验版（GLM-4-Flash，且本次 API 不可用）下不足以重建游戏状态机。
- **下一步提升点**：① P4 换稳定 provider 重试 LLM 推理（本次网络拒绝属环境问题，非代码缺陷）；
  ② 把 `frame[]` 运行时缓冲区的写入模式纳入 P3 佐证推理（从伪代码数组索引还原「逐帧渲染」语义）；
  ③ 探针 v3 增加栈尾声安全门（检测 `MOV SP,BP; POP…` 前缀跳过），让 C 程序也能安全打地址级探针。
