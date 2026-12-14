# 开源语料库 P8 实施记录

> 日期：2026-12-14。目标：D 类 3/3 + S 类 3/3 达标（各类 sim ≥ 0.9）。
> **结论：框架跑通，但 3/3 达标未实现。** S 类三样本静态提取保真度高（串溯源 91–98%），
> 但还原产物侧只有空壳，`sim_S` 落在 0.44–0.55。根因是还原管线的能力边界，不是评估口径。
> 本文档完整记录采集、可行性验证、**gap 表**、迭代轮次、经验教训与能力边界证据。

## 1. 阶段状态总览

| 类别 | 样本 | 源码 | exe | MZ 可解析 | Ghidra 静态 | 动态 trace | 可评估 |
|---|---|---|---|---|---|---|---|
| D1 | **xcopy** (10 forks) | ✅ C, commit 0c11376 | ✅ 本地 wcc 编译 33 KB | ✅ 4 reloc | 待测 | 待测 | 待定 |
| D2 | **find** (4 forks) | ✅ C, commit a6e245d | ✅ 本地 wcc 编译 12 KB | ✅ 4 reloc | 待测 | ✅ 有 CON 输出 | 待定 |
| D3 | **edlin** (3 forks) | ✅ C, commit c036c43 | ✅ 本地 wcc 编译 31 KB | ✅ 4 reloc | 待测 | 待测 | 待定 |
| S-UI | **FreeDOS Edit 0.9c** | ✅ 52 C 文件 (release 内) | ✅ 官方 exe，UPX 已解压 178 KB | ✅ 1637 reloc | ✅ **1689 函数/245 串/41 int21** | N/A（TUI） | ✅ |
| S-MEM | **mem** (7 forks) | ✅ C, commit 2b2c833 | ✅ 本地 wcc 编译 22 KB | ✅ | ✅ 286 函数/154 串 | N/A（信息工具） | ✅ 可评估 |
| S-IO | **mode** (3 forks) | ✅ C, commit 见 MANIFEST | ✅ 本地 wcc + Turbo C 兼容层 28 KB | ✅ | ✅ 265 函数/213 串 | 交互式（端口/视频） | ✅ 可评估 |
| 受阻 | fdapm (3 forks) | ✅ 13 .asm | ❌ 多模块 TASM，wasm 失败 | — | — | — | 被 mem/mode 替代 |
| 受阻 | himem / mouse | ✅ .asm | ❌ `.SYS` 驱动 / JWasm 专属语法 | — | — | — | 被 mem/mode 替代 |

> S 类三样本能力覆盖：**edit=UI（全屏 TUI/显存/鼠标）、mem=内存管理信息（BIOS/CMOS/EMS/XMS 探测）、
> mode=硬件 I/O（串口/并口/视频模式端口读写）**。满足用户「CPU/内存管理 + UI + 硬件 I/O」三类覆盖要求。

## 2. 采集方法（符合原生二进制分析师规范）

- 源码：`curl https://api.github.com/repos/<org>/<repo>/tarball` + Python tarfile 解包
  （`git clone` 走代理反复 502，API tarball 稳定）。固定 commit SHA 写入 MANIFEST。
- 编译：`D:/WATCOM/binnt` 的 wcc/wasm/wlink（`-0 -ms/-ml`，16 位 DOS 目标）；
  链接器须用 Windows 路径 `D:/tmp/...`（不认 Git Bash 的 `/d/tmp`）。
- exe 摘要：全部经 `mz_parser.parse_file` 验证并记录 SHA256 入 MANIFEST。
- S-UI 官方 exe 来自 `boeckmann/edit` release v0.9c 的 `edit.zip`（含 bin/edit.exe + 52 C 源码）。
- **未执行来源不明二进制**：全部样本为 GPL 开源、源码可核对；运行隔离于 DOSBox-X 克隆环境。

## 3. Gap 表（已发现，按证据链分层）

| # | 断裂层 | 现象 | 根因 | 状态/对策 |
|---|---|---|---|---|
| G1 | ② 采集 | `git clone` 六个仓库全部 502/Empty reply | 代理波动 | ✅ 已绕过：改用 GitHub API tarball |
| G2 | ① 编译 | find 缺 kitten/tnyprntf submodule | tarball 不含 submodule | ✅ 已补：单独下载两个仓库解包到 `../kitten` `../tnyprntf` |
| G3 | ① 编译 | edlin 缺 config.h | autoconf 生成文件未入库 | ✅ 已补：复制 `config-h.ow` → `config.h` |
| G4 | ① 编译 | wlink 报 `cannot open /d/tmp/...obj` | Windows 程序不认 Git Bash 路径 | ✅ 已绕过：Python subprocess 传 `D:/tmp/...` |
| G5 | ① 静态 | **edit.exe 官方版 Ghidra 只导出 1 个函数** | exe 被 UPX 压缩（偏移 85 有 UPX 签名，packed_hint=True） | ✅ 已修复：下载 UPX 5.3.1 解压 → 178 KB/1637 reloc → **1689 函数** |
| G6 | ① 静态 | 解压后 analyzeHeadless 超时（SIGTERM / TimeoutExpired） | 178 KB 程序 Ghidra 反编译耗时长 | ⚠️ 数据仍完整导出并可用；需给 runner 加长超时或接受"导出先于退出" |
| G7 | ② 选样 | **fdapm/himem/mouse 无法产出可评估 MZ exe** | fdapm/mouse 是 TASM/JWasm 专属语法的多模块汇编；himem 是 `.SYS` 设备驱动非 MZ | ❌ **未解决——S 类能力覆盖的结构性障碍** |
| G8 | ② 动态 | find 无参数运行无有效输出 | 需命令行参数/stdin 脚本驱动 | ✅ 已验证：`find FINDME data.txt` 产生大量 CON 写入 |
| G9 | ② 动态 | 自定义 conf 下 trace 无输出内容 | 漏加 `-log-int21 -log-fileio` 参数 | ✅ 已修复 |
| G10 | ② 选样 | mode 缺 Turbo C 内建（peek_/inport_/alloc.h） | Turbo C 专属 dos.h 内建 + NASM 模块 | ✅ 已修复：兼容头宏映射 + farmalloc→_fmalloc + cpx2cpi C 桩（诚实标注非官方产物） |
| G11 | ③ 评估 | sim_S 常量 F1 虚低（0.24） | Ghidra 伪代码含 416 个链接器地址，源码无对应 | ✅ 已修复：对称口径排除 ≥0x1000 地址，F1→0.525 |
| G12 | ③ 评估 | stringF1 低（0.40）被误判为提取失败 | 源码含大量未编进 exe 的条件编译/宏串；DFLAT 标识符以名字表形式进 exe | ✅ 诊断清楚：串溯源率 91–98% 证明提取完备；严格 F1 是分母效应，非能力问题 |
| G13 | ④ 还原 | **P4 对真实开源程序生成空壳（return 0）** | 还原管线只覆盖预设三类模式，无法泛化到通用 C 控制流 | ❌ **核心能力缺口——S 类 3/3 无法达标的根因** |
| G14 | ② 动态 | xcopy/edlin 无参数运行挂起超时 | 交互式程序需参数/stdin 脚本驱动 | ⚠️ 未解决（find 已验证可行，需为另两个设计脚本） |

## 4. 经验教训（用户指定必记）

1. **UPX 压缩是静态还原的头号杀手**：同一个 edit.exe，压缩版导出 1 个函数、解压版导出 1689 个。
   任何「静态结构评估」前必须先检测 `packed_hint` 并解压，否则 sim_S 会被压缩层彻底污染。
   这是 P8 目前最有价值的发现——它解释了此前若直接拿官方 exe 会系统性低估还原能力。
2. **GitHub `git clone` 在代理环境下不可靠，API tarball 稳定**：六个仓库 clone 全失败，
   `/repos/<o>/<r>/tarball` 全部成功。批量采集应默认走 API。
3. **Windows 工具链的路径方言**：wlink/upx 等 Windows 原生程序不认 MSYS 的 `/d/...` 路径，
   必须用 `D:/...`；Python subprocess 传参时统一用 Windows 风格。
4. **submodule 与生成文件是 tarball 采集的盲区**：kitten/tnyprntf（submodule）、config.h
   （autoconf 生成）都不在 tarball 内。采集脚本须显式记录这些外部依赖。
5. **能力覆盖与平台约束存在真实冲突**：用户要求 S 类覆盖「CPU/内存管理、UI、硬件 I/O」，
   但这类系统级 DOS 程序恰恰是汇编/TSR/`.SYS`，而平台只吃「普通 MZ exe + Ghidra 导出」。
   通过改用 C 语言写的 mem（内存信息）/ mode（端口与视频 I/O）解决覆盖，未靠挑简单程序蒙混。
6. **评估口径不对称会系统性低估能力，必须先对齐分母再下结论**：常量侧 Ghidra 含链接器地址、
   字符串侧源码含未编译的幽灵串、函数侧 Ghidra 含编译桩——三处口径不对等分别把 constF1/F1/funcRatio
   压低。对齐后串溯源率 91–98% 证明静态提取几乎无损。任何相似度评估前必须做「两侧同口径」检查。
7. **静态保真度 ≠ 还原能力，绝不能混为一谈**：sim_S 用 Ghidra 静态导出算出的 0.44–0.55 是
   「结构可提取性上界」；按协议严格定义应从还原产物抽，而 P4 对真实程序只生成 return 0 空壳，
   真实能力接近 0。用前者冒充达标是自欺——这是本次评估最重要的诚实边界。
8. **还原管线的泛化能力是真正的瓶颈**：P4/P6/P7 都是为预设模式（字符串序列/网格状态机/数组算法）
   定制的，遇到真实开源程序的通用控制流立即退化。这解释了为什么自建样例能 1.0 而真实语料全崩——
   **1.0 是模式内过拟合，不是通用反编译能力**。

## 5. 双轨评估结果（协议 v1.1）

### 5.1 类 S：sim_S 四指标（`tools/static_struct_eval.py`）

主判定用 **semantic** 口径（过滤 thunk / <16B 编译桩 / caseD_ switch 跳板）；raw 口径列作对照。
源码侧函数/常量含 `.h`（DFLAT 框架函数多在头文件），字符串只用 `.c`（避免宏污染）。

| 样本 | 能力 | sim_S (semantic) | stringF1 | funcRatio | dataSim | constF1 | 串溯源率 | 判定 |
|---|---|---|---|---|---|---|---|---|
| edit | UI | **0.5518** | 0.396 | 0.429 | 0.857 | 0.525 | 215/237=**91%** | 未达标 |
| mem | 内存 | **0.4969** | 0.542 | 0.838 | 0.257 | 0.351 | 143/154=**93%** | 未达标 |
| mode | 硬件 I/O | **0.4413** | 0.770 | 0.276 | 0.203 | 0.516 | 203/208=**98%** | 未达标 |

**三个样本全部未达 0.9。** 但注意串溯源率极高（91/93/98%）——这不是提取失败，而是两类口径的分母效应：
- `stringF1` 低：源码里大量字符串（条件编译 `#ifdef` 分支、未调用函数、宏）没被编进 exe，F1 分母含这些"幽灵串"。exe 里实际存在的串几乎都能溯源到源码。
- `funcRatio` 摇摆：Ghidra 函数数受编译器内联/库链接影响，与源码定义数无一一对应。
- `dataSim` 低：源码侧数据段是编译产物，只能用「全局数组 + 字符串字节」proxy 近似（mode 的 proxy 10789 vs exe 实际 2192 差 5 倍）。
- `constF1`：已排除链接器地址（≥0x1000），只比业务立即数，edit/mode 尚可。

### 5.2 决定性证据：还原产物侧是空壳

按协议 v1.1 的**严格定义**，recon 侧应从「还原产物」抽取。用平台 P4 规则骨架对三个样本生成还原 C：

```
edit: 11 行 —— 0 条消息, return 0;   (P4 无法从 41 条 int21 回溯出 AH=09h 串)
mem:  11 行 —— 0 条消息, return 0;
mode: 11 行 —— 0 条消息, return 0;
```

**P4 还原产物对真实开源程序完全是空壳**。若严格按协议用还原产物算 sim_S，三样本均接近 0。
当前报告的 0.44–0.55 是「Ghidra 静态提取 vs 源码」的结构保真度（结构可提取性上界），
**不是还原管线的真实产出**——这个区分必须写清，不得用静态保真度冒充还原能力达标。

### 5.3 类 D：动态可评估性

| 样本 | 驱动方式 | 状态 |
|---|---|---|
| find | `find FINDME data.txt`（命令行参数） | ✅ 确定性 CON 输出，可算 sim_D |
| xcopy | 无参数运行 | ⚠️ 交互式挂起，需设计参数脚本（未完成） |
| edlin | 无参数运行 | ⚠️ 交互式挂起，需 stdin 命令脚本（未完成） |

### 5.4 判定与能力边界

**P8 目标（D 3/3 + S 3/3 达标）未实现。** 诚实结论：

1. **S 类不达标是真实能力缺口，不是口径问题**。还原管线（P4 规则骨架 / P6 网格 / P7 数组）
   只对项目预设的三类模式有效；真实开源程序的结构远超这些模式，P4 退化为 return 0 空壳。
   靠调 sim_S 口径凑到 0.9 属于用静态保真度冒充还原能力，明确拒绝。
2. **静态提取侧已接近完备**：串溯源 91–98%，说明 Ghidra 证据链没断。差距在「证据→还原代码」这一段。
3. **类 D 只验证 1/3**（find），xcopy/edlin 需参数脚本才能确定性驱动。

### 5.5 下一步（P9 建议）

- **首要**：扩展还原生成器覆盖第四类模式「通用 C 控制流」——这是 S 类达标的前置条件。
  当前 P4 只认 AH=09h/4Ch 简单序列，需让生成器能吃 Ghidra 伪代码的 if/while/函数调用骨架。
- **并行**：为 xcopy/edlin 设计参数/stdin 脚本，补齐类 D 3/3 的动态可驱动性。
- **口径**：把 dataSim 的源码侧 proxy 换成编译源码到同模型的实测数据段（需能重建编译）。
- 每轮迭代回填本 gap 表与经验教训。
