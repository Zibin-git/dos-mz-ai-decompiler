# DOS 16 位 MZ AI 反编译平台 — 工作计划 v1.0

> 日期：2026-12-14。状态：**执行中**（本文是把历次讨论固化的行动基线）。
> 来源：P1–P9 迭代、开源语料 P8 报告、QAS 逻辑评价设计、用户拍板决策。
> 仓库分支：`feat/snake-e2e-rag`；远端：`Zibin-git/dos-mz-ai-decompiler`。

---

## 0. 一句话目标

把平台从「自建样例模式内过拟合（sim=1.0）」推进到「**真实开源程序上逻辑可问答 + 重编译对跑保底**」，
D 类 3/3、S 类 3/3 达标，最终验收用 **Rerun Parity（保底）+ QAS≥0.9 与反事实一致性（上限）**，
sim 只作进度参考、不再当达标印章。

---

## 1. 已立目标（清晰、不再讨论）

| # | 目标 | 出处 |
|---|---|---|
| T1 | D 类 3 样本（xcopy/find/edlin）+ S 类 3 样本（edit/mem/mode）各 **3/3 成功** | 用户「D 类 S 类通过测试都应该是 3/3 成功」 |
| T2 | S 类覆盖 **CPU/内存优化管理（mem）+ UI（edit）+ 硬件 I/O（mode）** 三类能力 | 用户「S 类所选软件应包含 CPU 内存优化管理、UI、硬件接口 I/O」 |
| T3 | 达标线 sim 满分 1.0、阈值 **≥0.9**；S 类同样 ≥0.9 | 用户「sim 也是满分 1.0 的话，达标也是 0.9 或以上」 |
| T4 | 不要求 90% 语句 matched，只要 recon 能回答**条件、条件关系、触发参数、结果** | 用户「说的是整体的逻辑对，并不要求 90% 语句都 matched」 |
| T5 | **Rerun Parity 作保底**：new.exe 与 original.exe 同环境对跑一致，取代 sim 保底 | 用户「如果答案是 Yes，我们用这个验证作为保底，而不是用 sim value」 |
| T6 | 语料**只做评测报告**，GPL 可安全使用；遵守 No AI Policy | 用户「只做评测报告（GPL 可安全用）」 |
| T7 | 优先 GitHub **高 fork** 仓库；找 gap 后**自主迭代改进**并记录经验教训 | 用户「提示搜寻 github 分叉比较多的仓库」「自主进行改进」 |

---

## 2. 有用的方法点（已验证或已论证，纳入基线）

### 2.1 评价刻度（三层分离，职责不同）

- **保底（必要条件）`Rerun Parity`**：recon 重编译 new.exe → 同 DOSBox-X 版本/conf/输入/挂载目录 →
  输出**真实内容**逐字节 + SHA256 + 退出码全等。已从 clrs 实测：
  `out.txt` 81 bytes、`sha256=34603cf0b31a69ae…`，原版与 recon 版逐字节相等。
  - **关键坑**：DOSBox-X trace 只记 `Writing N bytes to CON`（字节数无内容），
    必须用 DOS shell 重定向 `prog.exe > out.txt` 读真实字节，否则内容错但长度同会漏判。
- **上限（充分条件）`QAS ≥ 0.9` + 反事实一致性**：CTRG 图上四层问答
  （L1 条件识别 / L2 触发识别 / L3 关系推理 / L4 参数推断，各 8 题）。反事实：用未在取证中出现的
  条件组合让 recon 推断、再让原 exe 实跑验证——防 P6/P7 那种模式内背答案。
- **进度指标（不达标印章）`sim_D` / `sim_S`**：`sim_D = SequenceMatcher(LOAD + N×CALL:09h + EXIT)`；
  `sim_S = (stringF1 + funcRatio + dataSim + constF1)/4`（协议 v1.1）。**只作迭代参考**。

### 2.2 形式化：CTRG（条件-触发-结果图）

`CTRG = (C, T, E, R)`：C 条件 / T 触发 / E 结果 / R 关系边
（`cause` 条件→触发、`guard` 条件组合 AND/OR/XOR/SEQ/PRECEDENCE、`produce` 触发→结果、`bind` 参数取值）。
P8 实测扩展：T 增 **P（端口读写）/ V（显存写）** 节点，R 增 `bind(索引端口→数据端口)`、
`produce(计算结果→显存字符)`、`guard(条件→端口写)`。用户要的「条件关系/触发参数/结果」即这张图。

### 2.3 类 S 显存与端口取证（最新讨论，待落地）

- **静态**：扫 I/O 指令机器码 `E4/E5/E6/E7/EC/ED/EE/EF`（IN/OUT 的 imm8 与 DX 形式），
  做 `mov dx,imm` 常量传播得 `PORT_REF`；找 `mov ax,0B800h/0A000h` + `mov es,ax` 得 `VRAM_REF`。
  - 端口语义样例：`3D4/3D5` CRT 索引/数据、`3C8/3C9` DAC、`40–43` PIT、`21` PIC、`60/64` 键盘、`3F8` 串口。
  - 显存布局：文本 80×25 = B800:0000 起 4000 字节；图形 = A000 段 64KB bank。
- **动态**：端口事件日志 `{指令地址, 端口, 方向, 宽度, 值}`；VRAM 在稳定态快照做差分
  `{变化地址, before, after, 触发函数}`。DOSBox-X 端口日志有限，必要时 Bochs / QEMU。
- **两坑**：① BIOS 代理（`int 10h` 改模式，程序无 OUT 指令）需把 int21/int10 参数与 BIOS 端口写关联；
  ② 显存异步重绘噪声 → 稳定态采样。
- **Parity 升级为四元组**：stdout 哈希 + **端口事件序列摘要 + VRAM 稳定态哈希** + 退出码。

### 2.4 P9 通用还原生成器（补 P8 唯一真差距）

Ghidra 伪代码 → C 七层流水线：L1 Normalize（净化 `unaff_*`/`in_*`/`CONCAT22`）→ L2 SymbolMap →
L3 CallGraph（拓扑序）→ L4 Translate（控制流原样保留 + goto 标签化）→ L5 Emit →
L6 Verify（wcc 编译闭环 + 语句级回退桩）→ L7 Evaluate。
**关键判断**：Ghidra 已做完最难语义（`if`/`while`/函数骨架完好），P9 只做净化+翻译+校验；
输出「可编译近似 C」即可——parity + QAS 取代语句匹配率后，不要求漂亮的 C。

### 2.5 采集与口径（P8 经验教训，固化）

1. **UPX 压缩是静态还原头号杀手**：edit.exe 压缩版导出 1 函数、解压版 1689 函数；评估前必查 `packed_hint`。
2. **GitHub `git clone` 在代理下不可靠，API tarball 稳定**；submodule/config.h 是盲区需单补。
3. **Windows 工具链路径方言**：wlink/upx 不认 `/d/...`，须 `D:/...`。
4. **口径不对称会系统性低估**：常量排除链接器地址（≥0x1000）、字符串溯源率单列（exe 串可溯源 91–98%）。
5. **静态保真度 ≠ 还原能力**：P4 对真实程序只产 `return 0` 空壳，不可用静态 0.44–0.55 冒充达标。
6. **泛化是真瓶颈**：P4/P6/P7 各为预设模式定制，真实通用控制流全崩——1.0 是过拟合。

---

## 3. 当前 Gap（P8 gap 表 G1–G14，按证据链分层）

| 优先级 | Gap | 状态 |
|---|---|---|
| P0 | **G13** P4 对真实程序生成空壳，无通用控制流还原 → S 类 3/3 根因 | ⚠️ P11 部分解决：编译闭合 90–96%、0.58–1.58 万行控制流；语义还原仍缺 → G20–G24 |
| P0 | 显存/端口 parity 缺口（§4.5.4 诚实边界 1）：类 S 不走 stdout | ⚠️ P10 探针已建；P11 生成器保留 out()/in()；动态端口日志仍缺 |
| P1 | **G14** xcopy/edlin 无参数挂起，类 D 只验证 1/3（find） | ✅ P11 已补脚本：find 4 场景 / xcopy 2 / edlin 1（`qas_evidence.json`） |
| P1 | QAS/CTRG/反事实工具链全「待建」（QA 设计 §7） | ✅ P10 建工具；P11 生成 6 样本 192 题（`samples/oss/*/QAS.json`） |
| P2 | **G6** edit 178KB Ghidra 分析超时 | ⚠️ 数据已导出可用，待加长超时 |
| P2 | **G7** fdapm/himem/mouse 汇编/`.SYS` 不可评估 | 已用 C 写 mem/mode 绕开覆盖要求 |
| ✅ | G1–G5/G8–G12：采集、编译、UPX、口径等已解决（详见 P8 报告 §3） | 已闭环 |

---

## 4. 本轮实施计划（按依赖顺序，每步可独立验收）

### A. 工作计划固化（本次已完成）
- [x] `docs/WORK_PLAN.md`（本文）

### B. 保底层：Rerun Parity 工具化（P0）
- [x] `tools/rerun_parity.py`：编译 recon→new.exe → 同环境对跑 → 真实 `out.txt` 逐字节 + SHA256 + 退出码；
      支持输入脚本 / DOS 8.3 短名隔离目录 / 首差异 offset 诊断 / 类 S 快照钩子占位。
- [x] `analysis/diff_loop.py` 增 `parity_run()` 接入。
- [x] 验收：clrs 原版 vs `p7_recon.c` parity=True（复现已测 SHA256）；find 类 D parity 跑通。

### C. 逻辑层：CTRG + QAS + 硬件取证（P0）
- [x] `tools/ctrg_extract.py`：从伪代码+trace 抽 (C,T,E,R)，含 P/V 节点。
- [x] `tools/hw_trace_forensics.py`：静态扫 IN/OUT/显存段 → PORT_REF/VRAM_REF；动态快照差分。
- [x] `tools/qa_eval.py`：受控实验固 QA 对、四层计分、反事实一致性。
- [x] 验收：clrs QAS 原型（L1–L4 各 8 题）；mode/edit 的 PORT_REF/VRAM_REF 非空且语义可核对。

### D. 通用还原层 P9（P0，主线）
- [x] `tools/p9_generate.py` 七层流水线（G13）：6 样本编译链接全通，函数体编译率 90–96%（详见 P11）。
- [~] 验收：mem/e/dit/mode 产出非 `return 0` 的可编译 recon ✅；但 parity 全失败、QAS 0.25–0.41 ❌ → 语义还原（G20–G24）为主战场。

### E. 类 D 补齐（P1）
- [~] xcopy/edlin 参数/stdin 脚本已完成（P11）；类 D 3/3 parity 未达成（G13 语义缺口）。

### F. 文档回填与推送
- [x] gap 表新增 G15–G24、经验教训回填 `OSS_CORPUS_REPORT_P8.md`；
      验收结构写入 `EVALUATION_PROTOCOL.md` / `QA_LOGIC_EVALUATION_DESIGN.md`。
- [x] commit + push `feat/snake-e2e-rag`；评估 PR#5 更新。

---

## 5. 最终验收结构（不可再降）

```
保底（必要条件）：Rerun Parity = True（类 S 含端口/显存四元组）
上限（充分条件）：QAS ≥ 0.9 + 反事实一致性
进度指标（不盖章）：sim_D / sim_S（v1.1）
诚实边界：只覆盖测过的输入；parity 通过 ≠ 逻辑正确；类 S 弱可观测题单列不计分母
```

---

## 6. 自主迭代规则（用户指定，全程遵守）

1. 每阶段先找 gap → 实施 → 再评估 → 回填，步步逼近；不靠调口径凑分。
2. 静态保真度不得冒充还原能力；空壳 recon 如实报告为 0。
3. 每个转换/替换保留原注释与证据 ID，可回溯到 Ghidra 导出或 trace 事件。
4. 类 S 类 D 一视同仁 3/3；S 类能力覆盖三类不可挑简单程序蒙混。
5. 不执行来源不明二进制；GPL 样本仅做评测、隔离 DOSBox-X 克隆环境运行。

---

## 7. P11 结果与下一阶段（2026-12-14 追加）

### 7.1 本轮完成
- **QAS 题目集**：6 样本 × 4 层 × 8 题 = 192 题 + 10 道 exe 实证题；期望值=源码探针，答案=recon 探针（差分，非自证）；注释在评分前剥离。
- **G13 生成器**：七层流水线 + wcc 编译闭环；6 样本编译链接全过，函数体编译率 90.0–95.8%，存活控制流 5,785–15,820 行。
- **交叉验证**：源码推导的退出码与 exe 实跑逐步一致（find 4 场景、xcopy 2、edlin 1、mem 1、mode 1）。

### 7.2 诚实结论
- G13 解决「**编译闭合 + 控制流保留**」，未解决「**语义还原**」：
  - L1 条件识别几乎全 0（Ghidra 把 INT 21 的 AH/AL 折叠进 `in_AX`，`swi(0x21)` 不可读）；
  - 字符 switch 变数值 switch（G21）；字符串 xref 未绑定（G22）；
  - recon 可启动但不产出（G23）→ parity 全失败。
- QAS：空壳 0.00–0.03 → G13 0.25–0.41（+0.22–0.41），离 0.9 仍远。

### 7.3 下一阶段（按优先级）
1. **G20 机器码级 INT 21 语义恢复**：扫 `B4 imm / B8 imm16 / CD 21`，与 trace 的 AH/AL 对齐，生成 `exit(n)`、`print(s)`、`open/read/write`。
2. **G23 C runtime 入口重建**：从 `entry` 的 `__astart` 链恢复 `main` 调用与段初始化，先让 mem/mode 输出表头。
3. **G22 字符串 xref 对齐**：MZ 段基址 + 偏移 → 字符串地址，绑定到具体写调用。
4. **G21 字符 switch 恢复**：用 case 常量 + 字符串池反查命令字母。
5. **G24 edit 增量生成**：函数级缓存，避免 1689 函数全量重生成（P11 已把 >10 min 降到 ~1.5 min）。
6. **G25 edit 容量墙**：1.18 MB 代码超 DOS 640KB（E2120）→ 只还原被覆盖的调用子树，或 overlay 分卷。

### 7.4 决策：按功能块重组 vs 按行分片（2026-12-14 追加，实测后定）

**结论：做功能块重组，但它治的是质量，不治体积。**

实测（详见 `P11_QAS_G13_REPORT.md` §3.4，E1–E5）：

- `-ml` 下**每 .c 即一个独立 CODE 段**，所以「116 片」早就是 116 段；
  E2120 的成因是**装载总量**（655 KB 镜像实测 `errcode=8`），不是段数或寻址。
- 跨段 far 调用实测正确（exit=34），分块在 ABI 上无风险。
- 块内 near 化只省 ≈1 B/调用 → edit 量级约 30–60 KB，对 1.18 MB 无决定性作用。

因此 P12 的定位与顺序：

| 步 | 内容 | 判据 |
|---|---|---|
| P12-a | **先修 G26**（entry 反编译失败）→ 从入口做可达裁剪 | 全量代码 1.18 MB → ≤500 KB 且能装载 |
| P12-b | **块划分**：调用图社区 + INT 簇 + 字符串 xref 簇 + 数据共享，块内 ≤56 KB | 跨块边数 / 总边数 最小；每块可单独编译 |
| P12-c | **块级 ABI**：`recon/recon.h` 声明 + `blocks.json` 块表 + 段名 `P_<BLOCK>_TEXT` | 块间调用与参数个数一致，无 loose 降级 |
| P12-d | **重组**：`wlink` 按块表固定段序，输出 map 校验每段 ≤64 KB | 链接 0 错 + DOSBox-X 装载成功 |
| P12-e | **评测**：oracle 用**段表**（重定位表 → 4 个目标段，二进制可得），不看源码 | 我们切出的段数与边界可逐项比对 |

硬前提：P12-a 不成立时，P12-b～d 只是把 1.18 MB 均匀切得更漂亮，仍然装不进 640 KB。

**2026-12-15 落地（P12-a 部分 / B1 完成）**

- ✅ **P12-a(根选择)**：`--entry-from-jmp` 按 `jmp` 目标建根，edit 的根精确指到
  `FUN_29c4_0135`（IP=0x0135）。
- ✅ **P12-a(函数体) / G29 已攻破**：诊断证明 listing 无静态重叠
  （`overlap pairs=0`，`0x29ffa` 无引用），是 decompiler 对 C runtime startup 链的
  内部状态 bug，三种修法（清 listing / 前移入口 / 重开项目）均无效。改为从二进制
  调用图找 main：`tools/main_entry.py` 用 WATCOM CRT 字节签名
  `56 31 f6 56 0e e8 94 ff 5e cb` @ `0x2a2eb` 锁定 main thunk（无调用者），
  main 主体 `FUN_29c4_0647 @ 0x2a287` 已成功反编译并固化到
  `data/analysis_out/edit_p12/main_body.json`（5 函数 / 231 行）。
  注：entry 链本身仍未反编译成功，但**用户 main 函数体已拿到**，不再是 blocker。
- ✅ **P12-b/c/d**：`--seg-layout` 按段表分块 + `#pragma code_seg`，edit 链接通过，
  `236,918 B`（原版 1.33×），63 个 CODE 段、最大 14,741 B，DOSBox-X 装载运行不崩溃。
- ✅ **B1**：`tools/seg_layout.py` 重定位表 → `segments.json`；clrs 与 Ghidra 块逐字节一致。
- 新 gap：**G27** 数据段假函数（edit 280 个，Ghidra 把字符串当指令）→ 已用
  `--drop-data-funcs` 过滤；**G28** 补桩覆盖 + 名字装饰（已修）；**G29** 入口函数反汇编重叠。

**下一步（按优先级）**：用已拿到的 main 作 `--prune` 根做可达裁剪并复测体积 →
补 C runtime 初始化（G23，让 recon 不空转）→ P12-e 段表比对评测。

**2026-12-15 G29 落地**：`tools/main_entry.py`（CRT 签名 + 二进制调用图，clrs 无假阳性）、
`tests/test_p12_main_entry.py`（11 条）、诊断脚本 `DiagOverlap.java`。全量 51 条测试通过。

---

## 8. P12 收官：main 根裁剪 + G23 存活 + P12-e 段比对（2026-12-15 晚）

### 8.1 P12-a 收尾 —— user main 作裁剪根（此前裁剪形同虚设）
- **发现**：`--prune` 原根是 jmp 目标 `FUN_29c4_0135`，但它自身反编译失败、**根本没被翻译**
  → 不在 `functions` 里 → 可达闭包只有它自己 → 裁剪无效（实测 1625 函数一个没裁）。
- **修复**：`p9_generate.py --main-entry main_entry.json` 读 G29 CRT 签名锁定的 user main
  (`FUN_29c4_0647`)，其 `0445/0555/376e` 调用链完整 → 可达闭包 **132/1625（8%）** 真正生效。
- **副带 bug**：把 user main 设为入口后，`main()` 写死无参调用 `f_0647()` 与 1 形参冲突
  （E1151）→ `_main_invocation()` 按形参个数补零实参（对应 CRT 的 `FUN_29c4_0647(0)`）。
- **结果**：edit 全量 236,918 B → 裁剪后 **24,662 B**（原版的 0.14×）；compile/link 均 OK，
  4 片（BX + B0/B1/B2），DOSBox-X 装载 exit=0。

### 8.2 G23 实质进展 —— 关键函数从桩恢复为存活
- **根因（比"CRT 初始化缺失"更精确）**：main 空转不是入口问题，而是 **关键函数被降级成桩**：
  `f_0445`(命令行解析)、`f_376e`(环境初始化) 在 stubbed 名单里 → `f_0445()` 返回 0 → main 直接返回。
- **根因细分（两类 Ghidra 全局符号未声明 → 编译 E1011/E1045）**：
  1. 无名 RAM 引用 `iRam00039ca8`（5 个）与 `UNK_` 映射的 `u_771a` 等（10 个）→ 补 `extra_globals`。
  2. 指针型 DAT 全局 `g_8ba0` 被统一声明 `unsigned char`，但代码里 `g_8ba0[3]` / `*g_8ba0`
     → E1045/E1029；新增 `detect_pointer_globals()` 按**用法证据**（下标/解引用/指针赋值）
     识别并声明为 `unsigned short *`，可推广、非地址特化。
- **结果**：stub_count **14 → 7**；存活行数 3607 → 4008；核心链
  `f_0647→f_0445/f_376e→f_0555→f_1a9c` **全部 LIVE**。
- **DOSBox 实跑**：CON 写入 **1 → 344 次**（进入编辑器 UI 输出路径）；但 stdout 重定向
  `> out.txt` 捕到 **0 字节**——edit 的 UI 写 CON/显存直通，不走重定向，属类 S 弱可观测边界
  （§5 已声明），**parity 仍不能据此判过**。诚实边界保留。

### 8.3 P12-e —— 用段表作 oracle 的段比对评测
- 新工具 `tools/seg_eval.py`：两路独立证据比对，6 维 D1–D6：
  代码段数 / 段号覆盖 / 入口段归属 / 数据段假函数过滤 / 单段体积<64KB / 编译链接闭合。
- D5 用 wlink `option map` 的**真实段字节**（B1=10,573 B，远小于 64KB）；无 map 时退回行数代理。
- **结果：PASS 6/6**。独立信号 D3（入口段归属 oracle=2 recon=2）与 D4（drop 280 假函数）均通过。
- 诚实边界：段表既作 oracle 又作分块输入，D1/D2 是声明-落地一致性，非独立发现能力。

### 8.4 测试与交付
- 新增 `tests/test_p12_seg_eval.py`、`tests/test_p12_g23_recon.py`；全量 **68 条测试通过**。
- 产物：`data/analysis_out/edit_p12_pruned/`（recon / report / blocks / seg_eval / map / trace）。
- 未闭合边界：G20 参数伪寄存器（L4 不可满分）、G23 的 CRT 段初始化与显存 parity（类 S 弱可观测）。



---

## 9. P13 语义恢复（本地分支 `feat/p13-semantic-recovery`，未推送）

### 9.1 P13-step1（commit `04d4b91`）—— 伪代码语法修复，编译存活率归零桩
- 修 4 类 WATCOM C89 编译失败（`code*` 返回 void E1052 / 字节字段 `x._0_1_` 读写 E1032 /
  栈别名 `_puStack_x` E1011 / `register0x...` 与 `iRam/uRam/cRam` 未声明 E1011）；
  另补指针实参→指针形参的显式强转（E1176，5 样本仅 1 处，mem f_2b88）。
- 结果：find/xcopy/mem/mode/edlin **stub 全 0**，compiled_body_ratio 1.0；
  `tests/test_p13_g23b.py` 8 条。

### 9.2 P13-step2（G20）—— 机器码级 INT 21 语义恢复
- `tools/int21_recover.py`：不读源码/伪代码，直接扫 MZ 镜像 `CD 21`，同基本块向前
  48B 回看 `B4 imm8`(AH)/`B8 imm16`(AX)/`B0 imm8`(AL)/`BA imm16`(DX)/`B9 imm16`(CX)，
  按 DX 解析 `$`(DOS 09h)/NUL(C 串)/CX 定长字面量；输出 `sites[]` + `function_summary`
  （按 recon 符号 `f_xxxx` 汇总 AH/kinds/names/strings/exit_codes）。
- **归属修正**：导出里的 `size` 是 `getBody().getNumAddresses()`（体内指令地址数）而非
  连续字节长度，不能拿 `entry+size` 当区间；改为优先用导出 `int21_static` 的
  `getFunctionContaining` 归属，其余按“最近前驱函数入口”分区（与 Ghidra 归属 137/138 一致）。
- **边界修正**：回看不再把 0x70–0x7F 当基本块边界——它们常是上一条 MOV 立即数字节
  （如 `b4 09 ba 70 00`），会漏掉 MOV AH；在 5 样本上 AH 恢复集合不变，合成用例修复。
- **5 样本实测**（D:/tmp/p13_*/int21.json）：

| 样本 | 位点 | AH 已知 | 字符串 | 归属 | Ghidra oracle AH 一致 |
|---|---|---|---|---|---|
| find | 36 | 34 | 2 | 36/36 | 24/24 |
| mem | 26 | 24 | 2 | 26/26 | 15/15 |
| mode | 29 | 28 | 2 | 29/29 | 21/21 |
| edlin | 31 | 29 | 2 | 31/31 | 19/19 |
| xcopy | 50 | 47 | 2 | 50/50 | 30/30 |

  注：oracle 只统计导出 `int21_static` 中 AH 非空的位点；我们额外恢复了 10–18 个 oracle
  未解析位点，且无一与 oracle 冲突。find `trace_check`：动态 INT21 400 次，动态 AH 集合
  `{0x2,0x30,0x4a,0x4b,0x4c,0x63,0x66}`，静态覆盖 `0x30/0x4a/0x4c/0x63/0x66`；
  未覆盖 `0x2`(逐字符输出，经函数指针 `[0x2b6]` 间接调用) 与 `0x4b`(DOSBox 装载侧)。
- **接入 recon**：`p9_generate.py --int21-json` 把函数级语义并入 `report.json.dos_int21`；
  PRELUDE 的 `swi` 原为 `return 0`，使 `(code *)swi(0x21)` 得 0、`(*pcVar)()` 解引用
  并调用 → DOSBox 报 Illegal Unhandled Interrupt；改为返回占位函数指针变量的地址
  （宏保留 `swi(0x21)` 文本供静态探针识别），编译链接 OK、stub 0。
- **测试**：新增 `tests/test_p13_g20.py` 13 条；全量 **91 条通过**。

### 9.3 G30（已闭合，commit `step3`）—— 函数误切 + 伪代码丢块

**两层根因：**

1. **函数按跳转目标误切**：`ExportFunctions.createMissingFarTargets` 把所有
   `CALL`/`JMP`（含近跳转）目标都当 far 目标补建函数，并把容纳函数收缩到
   `tgt-1`。一个真实函数被按内部跳转/尾块反复切开（find：f_0f2e → f_0f45/
   f_1063/f_1071/f_107a；全样本函数数虚高约 2 倍：find 202、mem 286、mode 265、
   edlin 310、xcopy 512），伪代码重复、`swi(0x21)` 归属与机器码错位。
   修复：仅对 `CALLF/JMPF/LCALL/LJMP` 走原清理/收缩逻辑；近 `CALL/JMP` 目标
   若已落在任何既有函数体内则跳过（只有确实漏建、不在任何函数体内的近目标才补建）。
2. **伪代码 “Removing unreachable block” 丢块**：Ghidra 默认把 MZ 函数建模为
   `__cdecl16near`（参数全在栈上），而样本是 Watcom 16 位代码，参数经
   AX/BX/CX/DX 传递。默认约定下 CALL 输入不含这些寄存器 → `LEA BX,[BP-x]; CALL
   helper` 的指针被当死值 → 反编译器误判栈槽 [bp-0xa] 在调用后不变 → 常量传播把
   分支折叠为常量 → 块被删（find f_0f2e 一口气丢 28 块，`swi(0x21)` 6→2；
   把初始化目标换成 [bp-0xc] 的对照实验立刻降到 4 块，坐实为栈槽常量折叠）。
   修复：导出前把所有非 thunk 函数调用约定改为 `__regcall`（输入 AX,BX,CX,DX），
   指针参数/寄存器参数对反编译器可见；f_0f2e 恢复 6/6 块、0 警告。
3. **终止 INT 21 后数据被当指令 → 重叠反编译失败**：5 样本共有的 Watcom 运行时
   副本（227B 函数 + 23B 包装）以 `INT 21 AH=4C` 结束，紧随其后的 Open Watcom
   版权串被 auto-analysis 线性反汇编并吞进函数体，产生重叠指令导致
   “Bad instruction count exceeded”。修复：`markTerminatingInt21()` 识别
   `INT 21` 前的 `MOV AH,4Ch/00h`（或 `MOV AX,imm16` 高字节），置
   `FlowOverride.RETURN`，终止后的字节不再进入 CFG。

**修复后导出指标（5 样本，v4 导出见 `D:/tmp/p13_export_v4/`）：**

| 样本 | 函数数 旧→新 | 反编译失败 旧→新 | unreachable 警告 旧→新 | oracle AH 一致 |
|---|---|---|---|---|
| find | 202→100 | 3→0 | 32→3 | 29/29 |
| mem | 286→139 | 3→0 | 12→12 | 15/15 |
| mode | 265→129 | 3→0 | 30→3 | 24/24 |
| edlin | 310→154 | 3→0 | 35→1 | 22/22 |
| xcopy | 512→228 | 3→0 | 33→3 | 35/35 |

- 除 entry/thunk 与尾跳转包装函数（pseudo 跟随 JMP 进入被调函数体，会重复计数
  swi）外，所有函数 `swi(0x21)` 数 == 机器码体内 `CD 21` 数。
- 仍余少量非 INT21 类警告，属既有/其它问题：Ghidra 跳表恢复失败
  （find 0d20 / mode 27eb / xcopy 1a14 “Could not recover jumptable … Too many
  branches”，归 G21 字符/跳转 switch）、mem 0361(11 块)/mode 08ea(1)/xcopy
  36da(1) 的少量 unreachable 块（旧导出同量存在，无 INT21 位点）。
- edit 样本（多段、0x39ef4 数据）同步改善：1689→826 函数、失败 64→31，余下失败
  集中在其数据区/小跳块（未纳入本轮 5 样本验收范围，记入 G30-残）。

**空洞代码与归属诚实化**：5 样本中均有少量 Ghidra 未建模的代码空洞（典型是
Watcom 运行时的辅助函数对：open/create、63h/66h 等，其入口无引用或调用者在空洞内）。
`int21_recover` 原先按“最近前驱入口”会把空洞位点冒名归给前一个函数；现改为
入口+size 近似范围内才归为该函数，否则标 `(uncovered)` / `gap_uncovered`，
并输出 `uncovered_gap` 计数（find 3、mem 2、mode 3、edlin 5、xcopy 4）。
p9 报告 `dos_int21` 增补 `attributed`/`uncovered_gap_sites`。

**测试**：`tests/test_p13_g20.py` 增补空洞归属用例；全量 **92 passed**。

### 9.4 P13-step4（G23）—— 运行期崩溃根因与影子 DGROUP 内存镜像

**崩溃根因（find 实测，链路闭合到机器码层）：** 不是函数指针初始化，而是
**入口启动代码的段/栈副作用丢失 + large-model far 指针落到段 0**：

1. 原程序是 Watcom 16 位单代码段 + 单 DGROUP（数据段紧跟代码段，映像尾部 0x364 B
   起是字符串表；启动代码 `entry → 0x1147` 用 `mov cx,0x2ba; mov es,cx` 取
   DGROUP，`mov ss,cx; mov sp,0x3300` 切栈，`rep stosb` 清零 `0x364..0x2b0b` 的 BSS）。
2. Ghidra 伪代码把段寄存器/栈指针赋值折叠成未初始化局部 `unaff_DS/unaff_ES`
   （导出带 `WARNING: This function may have set the stack pointer`），recon 不执行
   这些段切换；同时分片编译用 `-ml`（large model），伪代码里的绝对偏移常量
   `*(T*)0x2dd`、`(char*)0x2b10` 被编译成 **far 指针且段部为 0**：
   `mov ds,0; mov [bx],...`（反汇编 recon entry 实证）。
3. 于是启动清零循环 `0x27a7` 字节直接写**线性 0x364..0x2b0b（段 0：IVT 尾/BDA/
   DOS 低区/内核常驻区）**，而不是自己的数据段。DOSBox-X trace 里程序首条 DOS
   调用 `ah=30` 后即消失，随后 `Illegal Unhandled Interrupt Called 21` ×2 并无限
   `Called 6`——DOS 低区被抹后 INT 21 处理链失效，执行落空触发非法指令异常 6。
4. 即便改 small model（DS 相对），原程序 DGROUP 偏移与原语义词仍不匹配：
   recon 自己的栈/globals 在 DGROUP 低偏移，会被启动 BSS 清零抹掉；且原数据段的
   字符串表/BSS 初始状态缺失。

**修复（`tools/p9_generate.py --shadow-mem --orig-exe <orig.exe>`）：**
- `shadow_layout(export, orig_exe)`：从原 MZ 头 + 导出 `memory_blocks` 还原 DGROUP
  布局——`dseg_off`（紧邻未初始化 DATA 块的已初始化数据块起点）、`init_bytes`
  （原 EXE 映像尾部 0x364..0x24d4 B 数据段初始化镜像）、`init_len`、
  `stack_top = e_ss*16 + e_sp - dseg_off`（5 样本换算后均为 0x..10 对齐），
  `window = max(stack_top+0x100, DATA 块尾-dseg)`。
- `emit_shadow_asm()` + `assemble_shadow()` + `link_shadow()`：无 CRT 启动桩
  （wasm）：`SHADOW` 段放 DGROUP:0（init 字节 + `db tail dup(0)` 清零区），
  **不建 wlink STACK 段**避免 DGROUP 尾被推过 64 KB；启动桩 `ES=DGROUP` 清零
  `init_len..window`，再 `DS=SS=DGROUP; SP=stack_top`，直接 `call entry_`，
  退出走 `mov ax,4c00h; int 21h`。链接时启动桩对象排第一（保证 SHADOW 在
  DGROUP:0），默认库只按需拉 `__U4D` 等算术助手，不拉 cstart。
- small-model 编译加 `-s` 去掉 `__STK` 栈检查；`emit_c(zero_init_globals=True)`
  把 g_/u_/register0x 等未初始化全局显式 `=0` 放进 `_DATA`（排在 SHADOW 之后，
  DGROUP 内连续，不再把 `_BSS` 甩到代码段之后撑爆 64 KB）；shadow 模式跳过未
  引用的字符串常量表。报告新增 `result.shadow`（布局参数、init sha256、
  wlink map 中 SHADOW 段落位证据 `shadow_para/shadow_off/shadow_size`）。

**静态/无头验证（`D:/tmp/p13_shadow/<name>/`，5 样本）：**

| 样本 | 编译+链接 | stub | SHADOW@DGROUP | window | stack_top | init_len |
|---|---|---|---|---|---|---|
| find | OK | 0 | 0000:0000 / 0x3410 | 0x3410 | 0x3310 | 0x364 |
| mem | OK | 0 | 0000:0000 / 0x9550 | 0x9550 | 0x9450 | 0x16c2 |
| mode | OK | 1（`_DAT_0000_0463` 旧问题同基线） | 0000:0000 / 0x2e60 | 0x2e60 | 0x2d60 | 0x24d4 |
| edlin | OK | 0 | 0000:0000 / 0x5820 | 0x5820 | 0x5720 | 0xb76 |
| xcopy | OK | 0 | 0000:0000 / 0xa8a0 | 0xa8a0 | 0xa7a0 | 0x1390 |

- 反汇编 shadow find recon `entry_`：常量地址读写全部是 `DS` 相对（无 `mov ds,0`），
  清零循环写 `DS:0x364..0x2b0b`；g_ 全局位于 0x683e（window 之后），不重叠；
  `SP=0x3310` 栈生长在清零区之上。
- 新增 `tools/emu_probe.py`（unicorn 16 位真实模式无头探针；DOSBox-X 命令本轮被
  沙箱拦截时的替代观测）：按 DOS 规则装 MZ/重定位、记录线性 <0x1000 写入、拦
  INT 21h 退出/AH=30/AH=4A。
  - 旧 large-model find recon：低区写入 8 处（0x2dd/0x2df/0x2c8/0x32c/0x2c0/0x364…）
    复现段 0 破坏；
  - 新 shadow find recon：**低区写入 0**，DS=ES=SS=DGROUP 一致，跑过启动进入主逻辑，
    直到 `f_0d20` 的 `mov bx,[bx+0xc03]; call [bx]` 跳表调用（该表在原程序代码段，
    Ghidra 伪代码按 DS 偏移读成 0 → 跳到数据区非法指令）——即已知 **G21 跳表**；
    mem/mode/edlin/xcopy 同样低区写入 0、SP 贴近各自 stack_top，300k 指令预算内未
    退出（DOS 调用的 `swi` 占位为空操作，主循环空转）——对应 **G20 DOS 服务语义**。
- 边界：影子模式仅支持单段可容纳样本（总行数 ≤40000，xcopy 修复 STACK 后通过；
  再大需裁剪）；mode 的 1 个 stub 与默认 large-model 基线一致（`_DAT_0000_0463`
  未映射低区符号）。真正 parity 还差 G21 跳表与 G20 DOS 调用实现。

**测试**：新增 `tests/test_p13_g23_shadow.py` 7 条（合成 MZ 布局、find 真实样本镜像、
asm 形状/常量、zero-init 全局、map 解析、emu_probe 冒烟）；全量 **99 passed**。

### 9.5 P13-step5（G21）—— Watcom 跳表/字符 switch 恢复

**机器码根因：** 5 样本共 7 处 Ghidra 报 `Could not recover jumptable ... Too many
branches`，均为 Watcom 16 位 switch 分发：
`mov cx,N; mov di,<keytable>; repne scasb/scasw; shl cx,1; mov di,cx;
mov ax,cs:[di+disp]; jmp ax`（scasw 变体 `shl cx,1; mov di,cx; cs:[di+disp]`，目标是
段内偏移 ushort；部分函数带 `mov di,keytable+k; add di,2` 调整）。
Ghidra 把 `cs:[di+disp]` 近似成 DS 相对读表 → 读到 0/跳数据区，伪代码退化为
`(*(code *)*(undefined2 *)(idx*2+disp))()`；且跳表目标常被误建成独立函数
（find 的 `FUN_1000_0d20`）。

**修复：**
- `analysis/ghidra-scripts/ExportFunctions.java` 新增 `analyzeWatcomSwitch` +
  `recoverJumpTables`：对所有 computed `JMP`（op0 单寄存器）向前找表读取
  `MOV dst, seg:[idx+disp]`，再向前最多 40 条（不越函数入口，允许跨 Jcc，
  遇 CALL/RET/INT/JMP/IRET/LOOP 停）识别 `MOV CX,imm`（scanCount）、
  `MOV DI,imm`（keytable，SCAS* 元素宽度补偿 +2/+1）、`MOV DI,CX`（scasw 变体），
  得到 `tableBase = diFromCx ? disp : diImm + scasElem + disp`；逐项校验表内
  ushort < imgSize 且 scanCount<=128。对命中项：把跳表目标上的独立函数 `removeFunction`
  合并回所属函数、按需反汇编，构造 `new JumpTable(jmp, dests, override=true, 0)`
  并 `writeOverride(func)`，再 `CreateFunctionCmd.fixupFunctionBody`；输出 JSON 新增
  `"switch_recovery": [{jump, function, table, entries, words[]}]`（jump/table 为
  Ghidra flat 地址 = loadBase + 段内偏移，words 为段内偏移）。执行顺序提前到
  `createMissingFarTargets` 之前，避免跳表目标被补建为独立函数。
- `tools/p9_generate.py` 新增 `apply_switch_recovery(raw, export)`：
  1. **地址标签模式**（`JumpBasicOverride` trivial 回退）：case 值 >= load_base 且
     `值-load_base ∈ words` → 从后往前把 `case <flat>:` 改写为 `case 0x<off>:`；
  2. **下标模式**：case 值 ∈ `[0, entries)` → 计算表序中首次见完全部唯一目标的
     `last_j`（trialNorm 见完唯一目标即停导致表尾重复目标丢 case），对每个缺失 k
     找同目标 `words[j]==words[k]` 的已有 label 锚点，倒序插入 `case k:`（保留缩进/
     换行）；无锚点但有 `default:` 记 `default_covers`，否则 `unresolved` →
     `status=partial`；
  3. 块关联按 `override_jmp_<seg>_<off>_case_` 标签里的跳转偏移匹配，或函数内唯一
     switch；边界 `function_not_found/empty_table/no_switch_block/switch_block_ambiguous/
     unrecognized` 保持伪代码不变并记录 status。
  - 新增 `fix_dangling_labels`：C89/WATCOM E1084 —— override 生成的 switch 尾部空
    case 紧贴 `}`（如 mem `f_285c` 的 `case 0x11:` 后即 `}`）补空语句 `;`。
  - `build()` 在 `split_functions` 后调用补丁，报告新增 `result.switch_recovery`。

**静态/无头验证（`D:/tmp/p13_g21_test/<name>/`，5 样本，Ghidra 重导 + shadow 重建）：**

| 样本 | 跳表处数 | 伪代码补丁 | 编译+链接 | stub | 跳表警告 |
|---|---|---|---|---|---|
| find | 1 | index: missing [13] 补到 case 5（'x' 与 'X' 同 hex 块） | OK / 1 轮 | 0 | 0 |
| mem | 1 | index: 18 项全唯一，last_j=17 无缺失 | OK / 1 轮 | 0 | 0 |
| mode | 3 | 1772 address 重标 13 个 flat 地址；2341 index 补 [6,7]；26e5 index 补 [12] | OK / 2 轮 | 1（`f_08ea`，旧基线同） | 0 |
| edlin | 1 | index: 补 [14] | OK / 1 轮 | 0 | 0 |
| xcopy | 1 | index: 补 [10] | OK / 1 轮 | 0 | 0 |

- 7 处 `switch_recovery` 全部 `status=ok`；5 样本伪代码 `Could not recover jumptable`
  警告归零；find `FUN_1000_0d20` 已合并回 `f_0c1f`，其伪代码出现完整
  `switch(iVar4){case 0..12,13,default}`。
- emu_probe（300k 预算）：mem/mode/edlin/xcopy `done=limit`、低区写入 0；find
  从旧版 68,802 条指令崩溃推进到 **196,167 条**（越过 G21 跳表点），随后在
  `cs:0x1b0` 报 `UC_ERR_INSN_INVALID`。
- find 新崩溃根因（trace 实证，**非 G21 补丁缺陷，也非 G20 swi 占位**）：
  `f_0c1f` 的 switch 已正常工作并进入 printf 格式化循环；它调用 `f_0b01` 输出字符时，
  `mark_loose` 已将 `f_0b01`（原 4 参签名）降级为「无形参 + 形参当局部变量」，调用方
  按 ABI 把流指针放 AX，而 `f_0b01` 体内的 `param_1` 被编译到 BX；此时 BX 在 `f_0c1f`
  里是格式串循环指针（0x38..0x3b），`f_0b01` 把格式串字节当流指针 word 解引用并
  逐字节写 `(*stream)++ = c`，写坏代码段（实测 `f_0b01` 的 `mov [si],al` 在
  cs:0x15c 把 `cs:0x124` 的 `jmp` 首字节清零，累计 1129 次代码区写）、触发
  `f_0aea→f_0ace→f_1976` 错误路径递归，最终耗尽仅 0x100 字节的栈（SP 0x3310→0
  回绕 0xFFFE→退回到 code 区 0x354a），执行被栈覆写的指令而崩。属
  `mark_loose` 寄存器参数语义丢失边界 → 留给后续 gap（与 G20 DOS 调用/寄存器
  参数恢复一并处理）。

**测试**：新增 `tests/test_p13_g21_switch.py` 15 条（_parse_c_int、
_find_switch_blocks 括号/字符串配对、case 标签行锚定、index 补标签/default_covers/
partial、多 switch 块按 override 标签定位、address 重标、各边界不改伪代码、
fix_dangling_labels E1084）；全量 **114 passed**。

### 9.6 P13-step8/9（P0/P1/P2）—— clone 可运行、用户定向评分、语义 gap 收口

**P0（A+C+D）**：README 去“设计阶段”，新增 30 秒 Quickstart；`requirements.txt`、
`tools/smoke_all.py`、`tools/platform_env.py`、`.github/workflows/smoke.yml`、
`docs/VERSION_RUNLOG.md`。修 Ghidra Windows/POSIX 启动与 JDK 探测、DOSBox-X
可执行名搜索、Watcom host bin 目录与后缀、临时目录默认值、`models.yaml`
缺失回退、p6 demo 绝对路径。NOTICE 增加依赖许可证与 unicorn 授权歧义说明。
验收：全量 122 passed；9/9 样本冒烟通过；find recon 196,167 指令结果不回退。

**P1（B）**：新增 `/api/probe`（用户条件→原 exe/recon exe 同配置双跑）、
`/api/probe/feedback`、`/api/qas-h`；`backend/qas_h.py` 写 `data/qas_h.json`
并计算 `QAS_H`；前端 QAS-H 面板（条件/参数、命令行、输入文件、recon 路径、
双跑结果、体验差异反馈）。验收：全量 128 passed；前端 build 通过；
本机真实 DOSBox-X 双跑受沙箱策略拦截，以 stub 单测覆盖路径。

**P2（G20/G22/G25）**：
- **G20 寄存器 ABI 残留**：`pad_missing_args` 在编译前把“实参数少于形参”的
  调用点补 0，保留 Ghidra `__regcall` 的 AX/BX/CX/DX 前 N 参语义，避免
  `mark_loose` 把整个函数改成无形参原型后形参变未初始化局部。find
  `f_0b01` 从 loose 恢复为 4 参原型；5 样本 compile_ok / shadow link_ok
  全部保持，find 从 196,167 指令后崩溃变为 1,000,000 指令无错误、无低区写。
  仍存 gap：INT21 仍是占位，recon 不产出真实 DOS 输出
  （5 样本 300k 预算内无中断），需要下一阶段建模流/缓冲区与 INT21 服务。
- **G22**：新增 `tools/string_xref.py`，从机器码 `MOV reg,imm16` 把字符串偏移
  绑定回函数（find 3 处 3 串），p9 `--string-xrefs` 写入报告并在 recon C
  以注释保留证据，不强行生成无依据的 C 语句。属取证级部分闭合。
- **G25**：edit 用 `--prune --main-entry --drop-data-funcs` 生成 4 个 TU，
  compile_ok / link_ok，pruned 665，new.exe 30KB（容量墙不再阻塞），
  emu_probe 926 指令后停在 INT21 AH=35，无错误、无低区写。
- **mode 前导下划线数据符号**：`symbol_map` 增补别名，`apply_symbols` 兼容；
  mode stub 1→0，compile 1 轮通过。

**测试**：新增 `tests/test_p0_platform_smoke.py` 8 条、
`tests/test_p1_probe_qash.py` 6 条、`tests/test_p2_g20_g22.py` 3 条；
全量测试与冒烟见 `docs/STAGE_REVIEW.md` 最终记录。

### 9.7 P2 追加：G27 真实 INT21 thunk

- `p9_generate.py --real-int21`（需 `--shadow-mem --orig-exe`）用
  `int21_service_map` / `rewrite_real_int21` 把 `swi(0x21)` 改为 asm thunk 直调；
  `emit_shadow_asm` 每个 AH 生成一个 `mov ah,NN; int 21h; ret` 近过程。
- `emu_probe.py --dos-services` 最小模拟 4A/30/09/02/06/0E，记录 stdout 与
  未实现服务；默认探针语义不变，P0 冒烟不回退。
- find 实测首次中断 AH=4A（与原 exe 首个服务一致），31/40 站点带 AH；
  新增 `tests/test_p2_g27_int21.py` 4 条；全量 135 passed，smoke 9/9。
- 剩余 gap：9 站点无静态 AH；深跑 DS 被污染成 2（段语义），尚未到退出/输出。

### 9.8 P1 追加：内置 DOS 虚拟机（真机双跑，无外部进程）

- 新增 `tools/dos_vm.py`：unicorn x86-16 执行原生 MZ + Python 实现的 INT 21h 服务层
  （PSP/命令行/环境块、`>` `>>` `<` 重定向、虚拟 C: 盘文件、DTA、4E/4F DOS 通配符、
  控制台 I/O、设备信息、内存块、退出 4C/00/20），不启动任何外部进程。
- 校准：`find.exe` hit/miss/no_args/bad_switch 四场景与 `edlin.exe` edit_exit
  共 5/5 场景的 out.txt 字节/SHA256/长度/退出码与 DOSBox-X 采样证据全等。
- `probe_service.run_probe` 三引擎回退：`dosbox-x` → `dos_vm` → `emu_probe`；
  `/api/probe` 支持 `engine`；`/api/env` 报 `probe_engines`；
  `rerun_parity.run_capture` 支持 `engine=auto|dosbox-x|dos_vm` 与 `same_engine` 校验。
- 实测：全量 147 passed；smoke 9/9；find 原 exe 自身双跑 `parity=True`；
  find 原 exe vs 当前 recon `parity=False`（真实捕获 57B/exit0 对 26B/limit 的差异）。
- Gap：VM 不含 TUI BIOS/端口与真实时钟（mem/mode 被 int12/int2f 截停，xcopy 未校准）；
  DOSBox-X 外部进程在代理沙箱内仍会被拦截，只有 1 次单场景无头试跑成功。

### 9.9 工作清单补充：备用 DOS 虚拟机（用户点名）

- 用户要求把"当前沙箱跑不了 DOSBox-X 时，能否改用其它主流虚拟机"列入工作清单。
- **现状更新（G29 实测）**：DOSBox-X 在本机可用——`rerun_parity.run_capture(engine='dosbox-x')`
  跑 find hit 场景得到 57B、SHA256 `f0e90f…`，与 qas_evidence 原版证据逐字节一致；
  SDL "Failed to get window info" 只是无头显示噪声。不需要为 parity 另装虚拟机。
- **保留的备用路线（按需启用，不默认引入依赖）**：
  1. `dos_vm`（进程内 unicorn MZ + DOS 服务）已是确定性兜底，5/5 文本场景校准；
  2. Bochs / QEMU 用于 DOSBox-X 无法覆盖的 BIOS/端口/真实时钟场景（mem/mode/xcopy），
     只做证据补充，不进 CI 默认路径；
  3. VirtualBox / VMware 仅在需要完整 DOS 客户机环境时人工启用，自动化流水线不依赖。
