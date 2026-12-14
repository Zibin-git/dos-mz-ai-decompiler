# P10 实施记录：Rerun Parity + QAS + 硬件取证工具化

> 日期：2026-12-14。目标：把 WORK_PLAN §4 的 B/C 两段（保底层 + 逻辑层）从方案落成可运行工具并验证。
> 结论：**三个新工具全部实现并通过端到端验证**；parity 工具在类 D/clrs 上正负例均正确；
> QAS 对真还原 1.0、对空壳 0.75（区分度成立）；硬件取证经一轮 gap 迭代把假阳性从 300+ 降到可信的 1–14 命中。

---

## 1. 本轮交付物

| 文件 | 职责 | 状态 |
|---|---|---|
| `docs/WORK_PLAN.md` | 固化讨论目标与方法点（本轮行动基线） | ✅ 新建 |
| `tools/rerun_parity.py` | 保底验证器：编译 recon→new.exe、同环境对跑、真实输出逐字节+SHA256+退出码 | ✅ 实现+验证 |
| `tools/hw_trace_forensics.py` | 类 S 端口/显存取证：Ghidra 伪代码 + exe 机器码 + 动态日志钩子 | ✅ 实现+验证+迭代 |
| `tools/ctrg_extract.py` | CTRG 抽取：C/T/E/R 节点 + cause/guard/produce/bind 关系（含 P/V 节点） | ✅ 实现+验证 |
| `tools/qa_eval.py` | QAS 评估：四层各 8 题 + 反事实一致性 | ✅ 实现+验证+迭代 |
| `analysis/diff_loop.py` | 增 `parity_run()` 接入点 | ✅ 改 |
| `tests/test_p10_tools.py` | 10 个 unittest 用例（四工具纯函数回归） | ✅ 10/10 通过 |

---

## 2. 验证结果（全部实测）

### 2.1 Rerun Parity（保底）

| 案例 | 结果 | 证据 |
|---|---|---|
| clrs 原版 vs `p7_recon.c` | **parity=True（保底通过）** | 双方 out.txt 81 bytes，`sha256=34603cf0b31a69a…`（完全一致），exit=7，conf 环境等价 |
| clrs 经 `diff_loop.parity_run()` 接入 | 保底通过 | 同上，确认接入层正确 |
| find 同 exe 自比（类 D 正例） | 保底通过 | `find FINDME data.txt` → 55 bytes，`sha=283f9c4a98466f59`，exit=0 |
| find 内容篡改（负例） | 保底失败 + 首差异诊断 | offset=0，`0x2D` vs `0x44`，上下文 `----------------` vs `DIFFERENT OUTPUT` |

**迭代修复的 2 个真 bug**（单元测试驱动）：
1. `exit_code_from_trace` 正则 `4[cC]\b` 在真实格式 `ah=4c, al=7` 上 `\b` 边界失效、且退出码可能是 1 位——
   改为 `(?:\s*h)?` 可选后缀 + `{1,2}` 位宽，并对真实 clrs trace 回归（取最后一次 ah=4c → exit=7）。
2. `conf_identical` 直接比字节会因 orig/recon 目录路径不同永远 False——
   改为 `conf_signature`（归一化绝对路径后的 SHA256），验证"环境等价"而非"字面相同"。

### 2.2 QAS 逻辑评估（上限）

| recon | QAS | 判定 | 分层 | 反事实 |
|---|---|---|---|---|
| clrs `p7_recon.c`（真算法还原） | **1.0** | 达标 | L1/L2/L3/L4 全 1.0 | consistent |
| clrs `clrs_p4/recon.c`（空壳，仅 print 标题 + return 0） | **0.75** | 未达标 | L4=0.25 | inconsistent |

**区分度成立**：空壳过不了 QAS（尤其 L4 参数推断与反事实），真还原满分。
ground truth 来自受控实证：clrs 原版 exit=7、变体（target=6）exit=3，均为实跑 out.txt 所得。

**迭代修复的 3 个 gap**（追求诚实而非凑分）：
1. target 提取：P7 recon 用 `binary_search(a,10,7)` 而非 `int target=7` → 增加调用第 3 实参提取。
2. 退出码提取：取到 `binary_search` 内的 `return -1`/`return mid` → 改为只切 main 函数体取 return。
   （期间发现正则 `(\w+)\s+\(` 因 `main(void)` 无空格而漏切，改为 `\bmain\s*\(`。）
3. 条件表达式空格：`lo <= hi` vs `lo<=hi` → 归一化空格后比对。

### 2.3 硬件取证（类 S）

| 样本 | Ghidra 伪代码 PORT_REF | VRAM_REF | exe 标准端口命中 | 证据形态 |
|---|---|---|---|---|
| mode（硬件 I/O） | 0 | 3 | 1 × `E6 21 OUT PIC1-mask` | 端口在机器码层，伪代码内联为寄存器 |
| mem（内存管理） | 0 | 0 | 1 × `E4 40 IN PIT-ch0` | 同上 |
| edit（UI，解压版 1689 函数） | 0 | 1 | 14 × `E4 40 IN PIT-ch0` | 显存段引用在伪代码，端口在机器码层 |

**关键诚实发现（推翻此前 grep 误报）**：此前 `outp: 20` 是注释文本 `input value of stackpointer`
被正则误匹配，非真实端口调用。Ghidra 对这三个样本**没有**还原出 `outp()` 调用，
端口 I/O 主要内联在机器码或 DX 间接形式中。

**一轮 gap 迭代（假阳性治理）**：线性扫 E4–EF 初版得 300+ 候选，直方图前几是
0x83/0x89/0x50/0xE8（ModRM 字节与 CALL 操作码误命中）——纯噪声。
加入**标准 PC 端口白名单**分级后：high（标准端口立即数，可信）/ medium（DX 间接，无法静态定性）/
low（非白名单立即数，噪声），可信命中降到 mode=1、mem=1、edit=14。

### 2.4 CTRG 抽取

- 单元测试：从合成伪代码抽出 C=3/T=4/R=3（含 cause/SEQ 边），4 类 T 节点（端口读写/显存/return）齐全。
- 真实样本：mode C=1124/T=234/R=950；edit C=7307/T=805/R=6414——控制流骨架可结构化抽取。
- **迭代修复 1 个 bug**：cause 边用 `range(line_no, ...)` 把 1-based 行号当 0-based 索引，
  跳过了 `if (...) { outp(...) }` 同行触发 → 改为从 `line_no-1` 起扫并用触发节点真实 id。
  修复后合成测试 cause 边正确生成；真实样本 cause=0 符合 G17（端口不在伪代码里）。

### 2.5 正式测试套件

- `tests/test_p10_tools.py`：10 个 unittest 用例覆盖四工具纯函数逻辑，**10/10 通过**
  （`python -m unittest tests/test_p10_tools.py -v`）。

---

## 3. 新增 Gap 表条目（回填 P8 G15+）

| # | 断裂层 | 现象 | 根因 | 状态/对策 |
|---|---|---|---|---|
| G15 | ④ 保底 | DOSBox trace 只有 CON 字节数无内容 | `trace_normalizer.con_write` 只累加 bytes | ✅ 已解决：shell 重定向 `> out.txt` 取真实字节（rerun_parity） |
| G16 | ④ 保底 | 两目录 conf 路径不同导致 parity 误判失败 | 直接比 conf 字节 | ✅ 已解决：conf_signature 归一化路径 |
| G17 | ③ 取证 | 端口证据在 Ghidra 伪代码层全 0 | 编译器内联 I/O / DX 间接 / BIOS 代理，Ghidra 不产 `outp()` | ⚠️ 部分解决：exe 机器码白名单扫 + 标注 coverage gap；**定性仍需外部 I/O 插桩（Bochs/QEMU）** |
| G18 | ③ 取证 | 机器码线性扫 300+ 假阳性 | 无反汇编，数据/ModRM 字节误命中 | ✅ 已解决：标准端口白名单分级 |
| G19 | ④ QAS | P4 空壳 L2 得满分（虚高） | L2 问题偏重"输出机制"类，空壳恰好答对 | ⚠️ 诚实边界：QAS 度量 recon 信息量非空壳，空壳总分 0.75 仍不达标；后续可加 L2 深度题 |

---

## 4. 经验教训（新增，用户指定必记）

9. **保底验证必须拿"内容"而非"字节数"**：trace 的 `Writing N bytes to CON` 会放过"长度对内容错"。
   shell 重定向读 out.txt 是唯一可靠路径——这是 parity 能否成为 ground truth 的分水岭。
10. **"同环境"要比环境等价而非配置字节相同**：两个隔离目录的绝对路径必然不同，直接比 conf 字节
    会让 parity 永远失败；归一化路径后的指纹才是正确判据。
11. **grep 证据必须核对上下文，否则注释也会"命中"**：`outp: 20` 实为注释 `input value of stackpointer`
    的误匹配——量化证据前先看原始行。
12. **无反汇编的机器码线性扫只能当 candidate**：必须用端口语义白名单分级，否则 300+ 命中里 99% 是噪声。
    静态取证的价值在"缩小可疑区间"，定性必须靠动态插桩。
13. **QAS 的目标函数要"反空壳"**：如果只问"输出机制"，一个 print 标题的空壳也能拿满分。
    参数推断（L4）和反事实一致性才是识别空壳的关键层——达标线必须靠这两层守住。

---

## 5. 诚实边界（本轮）

1. `rerun_parity.py` 的类 S 快照钩子（`capture_snapshot`）是**占位**，默认 `unavailable`——
   DOSBox-X 无头构建无逐端口日志，类 S 的完整 parity 仍需外部 Bochs/QEMU 插桩（对应 G17）。
2. QAS 原型只在 clrs 一个有完整 ground truth 的样例上验证；D/S 其余 5 样本的题目集尚未生成
   （需要各自的受控实验），当前 QAS=1.0 只证明"评估器 + clrs"可用，不代表全语料达标。
3. parity 通过 ≠ 逻辑正确（硬编码可过）——本轮用 QAS 反事实补这道防线，但两者都只覆盖测过的输入。
4. 本轮未解决 G13（P4 空壳 / P9 通用还原）——这是 S 类 3/3 的真瓶颈，仍属 WORK_PLAN §4-D 后续工作。
