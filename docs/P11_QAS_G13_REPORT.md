# P11 — QAS 题目集（6 样本）与 G13 通用还原生成器实施报告

> 日期：2026-12-14。分支 `feat/snake-e2e-rag`。
> 承接：`docs/WORK_PLAN.md`（目标 T1–T7）、`docs/P10_PARITY_QAS_IMPLEMENTATION.md`、
> `docs/P9_RECON_GENERATOR_DESIGN.md`、`docs/QA_LOGIC_EVALUATION_DESIGN.md`。
> 本轮两件事：① 为 D3+S3 六个开源样本生成完整 QAS 题目集；② 落地 G13 生成器并实测。

---

## 0. 结论摘要（先看这里）

| 事项 | 结果 | 判定 |
|---|---|---|
| QAS 题目集 | 6 样本 × 四层 × 8 题 = **192 题**（另加 10 道 exe 实证题），每题带 `src:`/`exe:` 证据 | ✅ 完成 |
| 题目可信度 | 期望值全部由**原源码 + 原 exe 实跑**计算；源码期望与 exe 实跑交叉一致（find 4 场景、xcopy 2、edlin 1、mem 1、mode 1） | ✅ |
| P4 空壳基线 | mem **0.031**、edit **0.000**（32 题 × 4 层） | 空壳被正确判负 |
| G13 生成器 | 6 样本 Ghidra 伪代码 → C；**5/6 编译+链接通过**；函数体编译率 **90.0–95.8%**；产出 **0.58–18.1 万行**真实控制流 | ✅ 不再空壳 |
| edit（最大样本） | 1,603 函数、90.03% 编译、18.1 万行、116 片全部编译通过；产物膨胀 6.6×，单模块超 DOS 640KB（E2120） | ⚠️ 容量边界（G25） |
| G13 的 QAS | 0.25–0.41（对比空壳 0.00–0.03，**+0.22–0.41**） | ⚠️ 远未达标 0.9 |
| Rerun Parity | find / mem **保底失败**：退出码可对齐（mem 0=0），stdout 不等（807 vs 0 字节） | ❌ 未过保底 |
| 核心结论 | **G13 解决的是「编译闭合 + 控制流保留」，没有解决「语义还原」**：Ghidra 伪代码丢失 INT 21 的 AH/AL 设置、字符 switch、字符串 xref，导致条件/退出码/参数不可问答 | 新 gap G20–G26 |

---

## 1. QAS 题目集：怎么保证不是自证

### 1.1 差分探针法

`tools/qas_suite.py` 对每个样本定义 32 条锚点（L1–L4 各 8 条）。每条锚点只声明：

```
(层, 题面, 探针名, 探针参数, 证据)
```

- **期望值** = 探针在**原程序源码**上计算；
- **答案** = 同一探针在**recon 文本**上计算；
- 两侧输入不同（source vs recon），所以不是「自己判自己」；
- 探针只看结构与常量（退出码、中断号、端口号、字符串字面量、条件守卫、switch 字母），不看变量名。

### 1.2 期望值的双源交叉验证

每个样本都跑了原 exe（DOSBox-X，shell 重定向取真实 stdout）：

| 样本 | 场景 | 源码推导 | exe 实测 | 一致性 |
|---|---|---|---|---|
| find | 命中 | 0 | **0**（57 B） | ✅ |
| find | 未命中 | 1 | **1**（27 B） | ✅ |
| find | 无参数 | 1（缺搜索串） | **1**（390 B usage） | ✅ |
| find | 非法开关 /Z | 2（default→exit 2） | **2**（390 B usage） | ✅ |
| xcopy | 无参数 | 4（fileargc<1 → help） | **4**（2285 B help） | ✅ |
| xcopy | 文件未找到 | 1（`!file_found`） | **1**（终端直写，stdout 0 B） | ✅ |
| edlin | 打开并 `e` 退出 | 0 | **0**（335 B banner） | ✅ |
| mem | 默认 | 0 | **0**（807 B 内存表） | ✅ |
| mode | 默认 | 0 | **0**（757 B 端口状态） | ✅ |
| edit | —— | 0/1 | 不可观测（int 16h 直读键盘，无 stdin 入口） | 如实标注 |

> find 的 `no_args` 不是 2：源码里 `default:`（未知开关）才 exit 2，缺搜索串走 `c>=argc → exit 1`。
> 实测纠正了想当然的预期，这正是要双源验证的原因。

### 1.3 防刷分

- 评分前 `strip_comments()`：注释里写答案不算；
- 集合型题目要求**集合相等**（不是包含），例如中断号集合、DOS 功能号集合；
- 数值题要求数值相等，字符串题要求规范化后相等。

### 1.4 题目样例（mem）

```
L1-01 扩展内存探测（E801/E820）用哪个 BIOS 中断？      expect [21]      src:mem.c:557
L1-05 指定模块不在内存时退出码？                       expect 2         src:mem2.c:974
L2-01 输出内存表头用什么字符串？                        expect true      src:mem.c
L2-07 CMOS 索引端口方向？                               expect "OUT"     src:mem.c
L3-02 内存探测是否先于结果输出？                        expect true      src:mem.c
L4-04 CMOS 数据端口地址？                               expect [112,113] src:mem.c
```

---

## 2. G13 生成器：`tools/p9_generate.py`

### 2.1 七层流水线（实现与设计对齐）

| 层 | 实现 | 说明 |
|---|---|---|
| L1 Normalize | 去 `WARNING` 块、去 `__cdecl16near/far`、`undefined1/2/4`→typedef、`halt_baddata()`→死循环 | 保留原控制流 |
| L2 SymbolMap | `FUN_/DAT_/LAB_/UNK_/PTR_` → `f_/g_/L_/u_/p_`；兼容 `thunk_` 前缀与尾下划线 | 原名写注释，可回溯 |
| L3 CallGraph | 调用图 + 拓扑序（叶子先；环内保序） | 保证先定义后调用 |
| L4 Translate | 签名/局部变量/`goto`/`switch` 原样；`CONCAT*`/`CARRY*`/`SUB*` 助手宏；`out()/in()`→`outp/inp` | 不做类型推断 |
| L5 Emit | 单 TU + prelude（16 位 typedef、`dos.h`、`conio.h`、字符串常量表） | 字符串表来自 exe 字符串区，注明 xref 未绑定 |
| L6 Verify | `wcc -0 -ms` 编译 → 错误行定位函数 → 降级桩 → 重试（≤10 轮） | 降级函数计入 `stub_count` |
| L7 Evaluate | 编译率/存活行数 → QAS / parity | 见 §3 |

### 2.2 两个关键降级（显式记录，不隐藏）

1. **统一返回 `long`**：Ghidra 常把 `void`/指针返回值函数用在表达式里（E1052），统一 `long` 换取编译闭合；原返回类型写入注释 `(orig_ret: ...)`。
2. **参数降级**：调用实参个数与形参不一致时（Ghidra 原型传播不完整），该函数改为 C89 空参数表 `long f();`，形参降级为函数首部局部变量。代价是**参数传递语义丢失**，`report.loose_params` 列出全部受影响函数。

### 2.3 编译闭合实测

| 样本 | 类别 | 翻译函数 | 降级桩 | 函数体编译率 | 存活控制流行 | 编译轮数 | 链接 |
|---|---|---|---|---|---|---|---|
| find | D | 201 | 20 | 90.05% | 5,785 | 4 | ✅ |
| xcopy | D | 511 | 27 | 94.72% | 15,820 | 4 | ✅ |
| edlin | D | 309 | 13 | 95.79% | 8,834 | 4 | ✅ |
| mem | S | 285 | 28 | 90.18% | 10,206 | 4 | ✅ |
| mode | S | 264 | 15 | 94.32% | 7,678 | 4 | ✅ |
| edit | S | 1,603 | 162 | 90.03% | 181,075 | 3（分片 116） | ❌ E2120：MZ 超过 640KB |

对比 P4 空壳（272 字节、11 行、`return 0`）：**G13 产出的是真实控制流图**，虽然语义未完全还原。

---

## 3. 评估：G13 到底走到了哪

### 3.1 QAS（四层各 8 题，达标 ≥0.9）

| 样本 | P4 空壳 | G13 | 增量 | L1 | L2 | L3 | L4 |
|---|---|---|---|---|---|---|---|
| find | — | **0.250** | — | 0.000 | 0.375 | 0.375 | 0.250 |
| xcopy | — | **0.250** | — | 0.125 | 0.125 | 0.375 | 0.375 |
| edlin | — | **0.406** | — | 0.000 | 0.625 | 0.500 | 0.500 |
| mem | 0.031 | **0.281** | +0.250 | 0.125 | 0.500 | 0.250 | 0.250 |
| mode | — | **0.344** | — | 0.125 | 0.625 | 0.250 | 0.375 |
| edit | 0.000 | **0.219** | +0.219 | 0.000 | 0.500 | 0.125 | 0.250 |

**L1 条件识别几乎全 0，是诚实的瓶颈**：Ghidra 伪代码把 INT 21 调用译成
`pcVar1 = (code *)swi(0x21); (*pcVar1)();`，AH/AL 的设置被折叠进 `in_AX` 等未初始化伪寄存器。
因此「什么条件导致 exit(4)」在 recon 里没有可读证据，自然不会答对。

### 3.2 Rerun Parity（保底门槛）

| 样本 | 编译链接 | stdout | 退出码 | 判定 | 首差异 |
|---|---|---|---|---|---|
| find | ✅ | 0 B vs 390 B | 0 vs 1 | ❌ | 长度不同 |
| mem | ✅ | 0 B vs 807 B | 0 vs 0 | ❌ | 长度不同 |
| clrs（对照，P7） | ✅ | 81 B 逐字节相同 | 7=7 | ✅ | 无 |

> 保底机制工作正常：它没有给出虚假的通过。G13 的产物能编译能启动，但不产生原程序的输出。

### 3.3 edit（1,689 函数，178 KB）：分片编译通过，链接撞上 DOS 640KB 墙

edit 是最大样本（UPX 解压后 1689 函数、20 万行 C）。过程与结论：

1. 单 TU 编译：`***FATAL*** segment too large` —— small 模型单代码段 64KB；
2. 改为**按累计行数分片**（每片 ~2000 行 → 116 片）+ 分片编译缓存 + 分片编译闭环：
   - 1,603 函数翻译、162 桩、**函数体编译率 90.03%**、存活控制流 **181,075 行**；
   - 第 3 轮分片编译 **0 错误**；
3. 链接：`format dos` + `libpath lib286/dos` 解决 clibs；自动补桩解决 Ghidra 助手
   （`LOCK_/UNLOCK_/POPCOUNT_/sysret_/LocalDescriptorTableRegister_`）；
4. 最终仍失败：`E2120: application too large to run under DOS`。

**要点：不是 edit 不能在 DOS 跑，而是我们的 recon 太"肥"。** 对照数据：

| 量 | 原版 edit.exe | 本轮 recon |
|---|---|---|
| 机器码/目标码 | **178 KB**（编译器优化后紧凑编码） | `_TEXT` 溢出 1,185,885 B ≈ **1.18 MB** |
| 函数数 | 1689（含静态链接的 C 运行时/kitten/printf/浮点格式化） | 1,603（**全量**翻译，未裁剪） |
| 编译选项 | Borland 优化 + 紧凑调用 | `wcc -0`（无优化）+ `-ml` far 调用 + 逐语句展开 |
| 装载方式 | 单模块 178 KB，实模式 640 KB 内轻松容纳 | 单模块 >640 KB，无 overlay |

即：DOS 实模式**段内 64 KB、装载空间 640 KB**，原版 178 KB 完全没问题；
失败是「全量函数 + 无优化 + far 调用 + 全量常驻」造成的约 **6.6 倍膨胀**。

另一处关键阻碍：本导出的 `entry` **反编译失败**
（`Bad instruction count exceeded ... Instruction overlaps instruction`，size=2），
所以无法从入口做可达子树裁剪，只能全量翻译。记为 G26。

可行方向：① 从入口/覆盖路径做可达裁剪（先修 G26）；② 开 `-O` 优化；
③ overlay 分卷；④ 只还原 QAS/parity 覆盖的调用子树。记为 G25。

**副产品**：发现并修掉两处 O(n²) —— `arg_counts`（逐函数全文扫描）与 `call_graph`
（1689² 次正则）。mem 生成从 ~40 s 降到 **6.4 s**，edit 从 >10 min 未完成降到
**~1.5 min**（含 116 片编译）。

---

## 4. 本轮自主迭代修的 bug（按发现顺序）

| # | 现象 | 根因 | 修复 |
|---|---|---|---|
| 1 | `verify` 无法解析 | 生成器 stdout 截断 4000 字符 | 读 report.json（流程问题） |
| 2 | 大量 `E1022 near 'uint'` | Ghidra 类型 `uint/ulong/byte/word` 未定义 | prelude 补 typedef |
| 3 | `E1052 Expression has void type` | 空壳桩 `void f(){return (void)0;}` 非法 | void 桩改为空体 |
| 4 | `E1011 'bool' has not been declared` | Ghidra 用 `bool` | `typedef unsigned char bool` |
| 5 | `E1151 参数个数不一致` | 原型 `f()` 与定义 `f(params)` 不一致 | 原型使用完整形参表 |
| 6 | 仍 E1151 | 调用实参个数与形参不一致（Ghidra 原型传播不全） | 引入 loose 机制（空参数表 + 形参降级局部变量） |
| 7 | `E1011 'true' has not been declared` | Ghidra 输出 `true/false` | `#define true 1 / false 0` |
| 8 | 链接 `CONCAT11_/CARRY2_ undefined` | 助手函数只写了 CONCAT22 | 补 CONCAT11/12/21/44、CARRY2/4、SUB84 |
| 9 | 链接 `f_1e68_ undefined` | `thunk_` 前缀/尾下划线未映射；未导出函数被调用 | 正则兜底映射 + 未导出符号自动补桩 |
| 10 | 链接 `out_/in_ undefined` | Ghidra 端口伪函数 `out()/in()` | 宏映射到 `outp/inp`（同时保留类 S 端口语义） |
| 11 | edit 生成 6.5 min 未完成 | 参数一致性逐函数全文扫描 O(n²) | 单遍 `collect_call_args`（mem 6.4 s） |

---

## 5. 新 gap（回填 WORK_PLAN）

| Gap | 描述 | 影响 | 下一步 |
|---|---|---|---|
| **G20** | Ghidra 折叠 INT 21 的 AH/AL 设置（`swi(0x21)` + `in_AX` 伪寄存器），退出码/条件不可静态恢复 | L1 全 0、parity 失败 | 机器码层恢复：扫 `B4 xx / B8 xx4C` 立即数 + 与 `CD 21` 关联；或动态 trace 对齐 |
| **G21** | 字符 switch 被译成数值 `switch(iVar1)`，命令字母丢失 | edlin/find 命令集不可问答 | 反查 case 常量 + 字符串/字符表；或从字符串表恢复命令集 |
| **G22** | 字符串地址 xref 未绑定（导出 strings 有值，伪代码无引用） | 只能给常量表，不能证明「哪里输出」 | 用 MZ 段基址 + 偏移把 `0xNNNN` 引用对齐到字符串地址 |
| **G23** | 编译闭合 ≠ 可运行：recon 启动即返回，stdout 0 字节 | parity 全失败 | 需要 C runtime 入口（`_main`/`__astart`）与段初始化还原，或从 `entry` 真调用链重建 |
| **G24** | edit 规模（1689 函数）生成耗时长 | S 类 3/3 时间成本 | ✅ 已优化：单遍扫描 + 分片缓存，>10 min → ~1.5 min；可续做函数级持久缓存 |
| **G25** | edit 全量还原膨胀 6.6×（1.18 MB vs 178 KB），单模块超 DOS 640KB | 无法链接（E2120） | 可达子树裁剪 + `-O` + overlay 分卷 |
| **G26** | 该 edit 导出的 `entry` 反编译失败（指令重叠/计数超限，size=2） | 无入口 → 无法做可达性裁剪，只能全量翻译 | 换入口定位（MZ 头 CS:IP + 重定位）、或改用未加壳版本的干净导出 |

---

## 6. 交付物

| 文件 | 说明 |
|---|---|
| `tools/qas_suite.py` | 题目集生成 + 评分（差分探针、去注释、动态实证题） |
| `samples/oss/{find,xcopy,edlin,mem,mode,edit}/QAS.json` | 冻结题目集（含期望值、探针、证据 ID） |
| `samples/oss/{find,xcopy,edlin,mem,mode}/qas_evidence.json` | 原 exe 受控实证（退出码/长度/SHA/首行） |
| `tools/p9_generate.py` | G13 生成器（七层 + 编译闭环 + 降级记录） |
| `docs/P11_QAS_G13_REPORT.md` | 本报告 |
| `tests/test_qas_p9.py` | 探针/生成器单元测试 |

---

## 7. 诚实边界

1. QAS 只覆盖**测过的输入**；未测分支不构成证据。
2. recon 的字符串常量表是**数据恢复**，不等于「程序在该处输出」；相关题目只能证明常量存在。
3. G13 的编译率是**函数体编译通过率**，不是语义正确率；`loose_params` 与统一 `long` 返回是显式降级。
4. edit 的动态行为（显存/端口）本轮**不可观测**，其题目中的动态实证题数为 0，已在 `qas_evidence.json` 注明。
5. parity 失败是**结论**，不是待修 bug：它精确指出 G20/G23 是下一阶段主线。
