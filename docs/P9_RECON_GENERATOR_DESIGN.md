# P9 通用还原生成器设计方案 v0.1

> 日期：2026-12-14。状态：方案稿，待评审后实施。
> 定位：补上 P8 定位出的唯一真差距——**"证据 → 还原代码"** 这一段。
> 设计原则：不凭空造反编译器；以 Ghidra 已产出的伪代码为输入，做**净化 + 翻译 + 校验**。

---

## 1. 结论先行

P9 要补的不是"又一个模板填充器"，而是一个 **Ghidra 伪代码 → 可编译通用 C 的翻译器**（`p9_pseudocode_recon.py`）。

核心判断来自 P8 的实证数据：

| 事实 | 数据（mem / mode / edit） | 设计含义 |
|---|---|---|
| 伪代码 **已含控制流骨架** | `if`: 185/162/853 函数；`while`: 128/98/430；`for`: 65/34/181 | **不需要**从字节码重建 CFG，直接翻译伪代码即可 |
| 函数级内部调用普遍 | 278/286、261/265、1619/1689 函数含 `FUN_*()` 调用 | 调用图可直接从伪代码抽取 |
| 伪代码 artifact 海量污染 | `unaff_*`: 3399/1151/**294762** 次；`in_*`: 1074/1379/**370046** 次 | **清洗层是成败关键**，不清洗 100% 编译失败 |
| 静态证据无损 | exe 串溯源率 91%/93%/98% | 输入侧够用，不必增加新的取证手段 |
| P4 产物是空壳 | 三个样本全生成 11 行 `return 0` | P4 的"扫 AH=09h"范式对通用程序不可扩展 |

**一句话**：Ghidra 已经把最难的反编译语义做完了，P9 负责把它的"带artifact 伪代码"变成"能编译、能评估的 C"。

---

## 2. 架构：七层流水线

```
[输入] Ghidra export JSON + exe bytes + (可选) trace
   │
   ├─ L1 Normalize   伪代码净化：去 Ghidra artifact、签名归一化
   ├─ L2 SymbolMap   符号恢复：DAT_/FUN_/字符串地址 → 具名实体
   ├─ L3 CallGraph   调用图重建：拓扑序 + 前向声明
   ├─ L4 Translate   语句翻译：控制流原样保留 + goto 标签化 + 类型修复
   ├─ L5 Emit        代码生成：按拓扑序输出多函数 C
   ├─ L6 Verify      编译闭环：wcc 编译 → 逐语句回退 → 重试
   └─ L7 Evaluate    双口径评估：artifact 真口径 + attest 上界（分离报告）
   │
[输出] recon_p9.c + p9_symbols.json + P9_EVALUATION.md
```

### L1 Normalize（净化层，最高优先级）

Ghidra 伪代码不是合法 C。按实测频率逐类处理：

| artifact | 实测出现 | 处理规则 |
|---|---|---|
| `unaff_DS` / `unaff_SS` / `unaff_*` | edit 294762 次 | 声明为全局段寄存器变量 `static unsigned short unaff_DS;`，保留原名（不猜语义） |
| `in_AX` / `in_DX` / `in_*` | edit 370046 次 | 提升为函数形参 `unsigned short in_AX`，按函数签名去重 |
| `CONCAT22(hi,lo)` / `CONCAT16` | edit 685 次 | 宏定义 `#define CONCAT22(h,l) (((unsigned long)(h)<<16)\|(unsigned short)(l))` |
| `__cdecl16near` / `__cdecl16far` | edit 223 个签名 | 删除调用约定标记，映射返回类型 |
| `thunk_FUN_xxxx()` | mem 28 次 | 替换为 `FUN_xxxx()` |
| `DAT_xxxx` / `0x8bf6` 裸地址 | edit 369 次 | 交给 L2 建具名全局 |
| `goto LAB_xxxx` | mem 52 / edit 251 函数 | L4 插入标签声明 |
| 未定义类型 `undefined2/4`, `ulong`, `uint` | 普遍 | typedef 映射到 `unsigned short/int/long` |

**原则**：每个转换都保留 `/* P9-N: 原文 */` 注释，避免静默改写造成的证据丢失。

### L2 SymbolMap（符号恢复）

不靠 LLM 猜函数名（那是不可靠的证据造假）。用可核对的静态证据：

- `DAT_xxxx` → 查 `memory_blocks` + exe 文件偏移，读出初始值，命名 `g_DAT_xxxx` 并生成 `static int g_DAT_xxxx = <值>;`
- `FUN_xxxx` → 保持地址名，但额外生成 `p9_symbols.json`，记录每条可追溯证据：
  - 该函数引用的字符串地址（来自 `strings[]`）
  - 该函数内出现的 int21 调用（来自 `int21_static[]`）
  - 被哪些函数调用（来自 L3）
- 字符串地址 → `static const char s_xxxx[] = "...";`，值来自 Ghidra `strings[]`

这样 `funcRatio` 能按函数实体数对齐，而命名不真实性不会污染证据链。

### L3 CallGraph（调用图）

从每个函数伪代码里正则抽 `FUN_[0-9a-f_]+\s*\(`：

- 构建有向图 → 拓扑排序决定 emit 顺序
- 强连通分量（递归/互递归）→ 输出前向声明，不强行拆环
- 无法解析的外部调用（库函数如 `intdos`、`faralloc`）→ 保留原型声明

### L4 Translate（语句翻译）

**控制流不重写**——伪代码里的 `if/while/for/switch` 直接保留（这是 P8 数据支持的关键决策）。只做三件事：

1. `goto LAB_xxxx` → 在目标行插入 `LAB_xxxx: ;`，并在函数头声明 `__label LAB_xxxx;`（OpenWatcom 支持）或改 `while(1)+break` 结构（二选一，编译验证后定）
2. Ghidra 特有的强制转换与位运算 → 宏补齐后原样保留
3. 语句级置信度标记：含 `unaff_*`/裸地址/CONCAT 的行标为 `LOW`，其余为 `HIGH`

### L5 Emit（代码生成）

- 每个 Ghidra 函数 → 一个 C 函数，顺序由 L3 拓扑序决定
- 头部统一输出 L1 的类型/宏定义 + L2 的全局与字符串表
- 保留 `/* P9 source: <entry> size=<n> */` 溯源注释

### L6 Verify（编译闭环）

复用 P4 的"编译重试"思路，但**粒度从整文件降到语句级**：

```
for attempt in 1..3:
    wcc -bt=DOS -0 -ms -c recon_p9.c
    if success: break
    解析编译器错误行号 → 定位对应函数
    该函数内置信度 LOW 的语句逐条替换为 <类型> stub = 0; 并注释原文
```

失败函数不静默删除——保留函数签名 + 桩体，让 `funcRatio` 反映真实恢复率。

### L7 Evaluate（双口径，严格分离）

| 口径 | recon 侧来源 | 用途 |
|---|---|---|
| `sim_S_artifact` | L5 生成的 `recon_p9.c` | **真达标线**（≥0.9），对齐协议 v1.1 |
| `sim_S_attest` | Ghidra 静态导出 | 仅作"结构可提取性上界"诊断，**不得**冒充达标 |

评估器用现有 `tools/static_struct_eval.py` 的新 mode：`--recon-src recon_p9.c`，从还原产物直接抽函数/串/常量/数据段，与源码 ground truth 比。

---

## 3. 与 P4/P6/P7 的关系

P9 **不替换**现有生成器，而是作为通用层：

| 生成器 | 模式 | P9 之后 |
|---|---|---|
| P4 | AH=09h 字符串序列 | 保留为 fast path；P9 处理 P4 无法覆盖的程序 |
| P6 | 网格状态机 | 保留；P9 不依赖 trace 模式 |
| P7 | 数组排序/查找 | 保留；P9 可作为 P7 未触发时的 fallback |
| **P9** | **任意通用 C 控制流** | **新增**：吃 Ghidra 伪代码，输出可编译 C |

调度顺序：`P4/P6/P7 模式匹配 → 命中则用专用生成器；未命中 → P9`。

---

## 4. 实施路线（每阶段独立可验收）

| 阶段 | 内容 | 验收线 |
|---|---|---|
| **P9-a** | L1 净化器 + L4 单函数翻译；测试床用 mem 的 118 个中等伪代码函数 | 逐函数编译成功率 ≥ 80% |
| **P9-b** | L2/L3/L5/L6，mem 整体生成 | `sim_S_artifact ≥ 0.9` 或定位到新的具体断裂点 |
| **P9-c** | edit（1689 函数）压测 + mode（硬件 I/O） | 两者编译通过；`sim_S_artifact` 报告真实值，不凑分 |

每阶段结束更新 `OSS_CORPUS_REPORT_P8.md` 的 gap 表（新增 G15+）和经验教训。

---

## 5. 接口定义

```python
# skills/p9_pseudocode_recon.py
def normalize_pseudocode(pc: str) -> tuple[str, dict]:
    """L1: 返 (净化后伪代码, 引入的声明集合)."""

def build_symbol_map(d: dict, exe_path: str|Path) -> dict:
    """L2: FUN_/DAT_/字符串地址 -> 具名实体 + 可核对证据."""

def build_call_graph(functions: list[dict]) -> tuple[list[str], dict]:
    """L3: 返 (拓扑序 entry 列表, 调用图邻接表)."""

def translate_function(f: dict, symbols: dict) -> tuple[str, dict]:
    """L4: 单函数翻译, 返 (C 代码, 语句置信度表)."""

def generate(d: dict, exe_path: str|Path, out_dir: str|Path) -> dict:
    """总入口: 返 {recon_c, symbols_json, verify_report}."""
```

与现有管线的接入点：`analysis/diff_loop.py` 增加 `pseudocode_diff_run()`，在专用生成器未命中时调用 `generate()`。

---

## 6. 诚实边界（必须保留）

1. **P9 输出的是"可编译的近似 C"，不是源码级还原**。命名保持 `FUN_xxxx`，不伪造语义名。
2. **编译通过 ≠ 行为等价**。编译通过只证明语法合法；行为是否一致仍需 trace + sim_D（类 D）或结构指标（类 S）判定。
3. **`sim_S_attest` 永远不等于达标**。0.44–0.55 的静态上界与 artifact 真口径必须分列两栏。
4. **不确定语句用桩 + 注释保留**，不删除、不猜测。桩的数量本身是能力度量。
5. **Ghidra 伪代码的 artifact（尤其 `unaff_*`）可能隐含未恢复的寄存器语义**；翻译保留它们不等于恢复它们，这部分 gap 要单列。

---

## 7. 风险与对策

| 风险 | 影响 | 对策 |
|---|---|---|
| edit 的 66 万次 artifact 清洗引入语义错误 | 生成代码逻辑失真 | 每个替换保留原注释；L6 逐语句回退 |
| 251 个函数含 `goto`，标签化可能失败 | 编译不过 | 编译验证二选一策略（`__label` vs `while+break`） |
| 1689 函数编译耗时过长 | 迭代慢 | 分模块生成 + 函数级增量编译 |
| 伪代码函数名无语义导致 funcRatio 口径争议 | 指标失真 | 按函数实体数对齐，不按名字对齐；证据入 symbols.json |
| wcc 编译通过但 dosbox 跑不起来 | 行为不可验 | 分两类报告：编译通过率 vs 可运行率，不混淆 |

---

## 8. 评审要点（请拍板）

1. 是否同意"**翻译 Ghidra 伪代码**"路线（vs 从字节码自建 CFG）？——我强烈建议同意，P8 数据显示伪代码控制流骨架完好。
2. `sim_S_artifact ≥ 0.9` 是否作为 P9 唯一达标线，`sim_S_attest` 仅诊断？
3. P9-a 先拿 mem（286 函数）当测试床是否合适？edit 太大，先压测它成本过高。
