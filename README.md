# DOS MZ AI Decompiler

> DOS 16 位 MZ 可执行文件的 AI 辅助反编译平台 —— 静态反编译 × 克隆环境动态 trace 交叉验证 × 可插拔 LLM 技能层

![smoke](https://github.com/Zibin-git/dos-mz-ai-decompiler/actions/workflows/smoke.yml/badge.svg?branch=feat/p13-semantic-recovery)

**状态：可运行研究原型（P0–P13 最新进展在 `feat/p13-semantic-recovery` 分支；尚未合并 `main`）**

当前发布分支：`feat/p13-semantic-recovery` —— 编译器指纹识别 + 机器码证据恢复 + 无源码自适应逆向闭环（ARL）
+ 进程内 DOS 虚拟机（真机双跑）+ 真实 DOSBox-X 双跑已实测。验证分层与跨系统矩阵见
[`docs/VALIDATION.md`](docs/VALIDATION.md)，各版运行记录见 [`docs/VERSION_RUNLOG.md`](docs/VERSION_RUNLOG.md)。

## 30 秒 Quickstart（fresh clone，零外部工具）

```bash
git clone -b feat/p13-semantic-recovery https://github.com/Zibin-git/dos-mz-ai-decompiler.git
cd dos-mz-ai-decompiler
python --version                       # 需要 >= 3.10
python -m pip install -r requirements.txt
python tools/validate_all.py           # 一键：pytest + 9 样本冒烟 + FIND 行为基线 + 可选工具探测
python -m pytest -q                    # 只跑单元/回归测试 (197 passed / 11 subtests)
python tools/smoke_all.py              # 只跑 9 个入库 DOS exe 的 unicorn 冒烟
```

冒烟通过即表示：**clone 后的平台骨架、样本 exe、x86-16 执行探针与进程内 DOS 服务层可用**。
它不要求安装 Ghidra / DOSBox-X / Open Watcom；这些工具只在完整静态导出、
动态 trace 或 recon 重编译阶段按需调用（见下节与 [`docs/VALIDATION.md`](docs/VALIDATION.md)）。
每版程序的实际运行记录、finding 与踩坑见 [`docs/VERSION_RUNLOG.md`](docs/VERSION_RUNLOG.md)。

**fork 跟随上游**：

```bash
git remote add upstream https://github.com/Zibin-git/dos-mz-ai-decompiler.git
git fetch upstream && git rebase upstream/feat/p13-semantic-recovery
```

## 项目简介

本平台面向 DOS 时代的 16 位实模式 MZ 可执行文件，提供：

1. **静态反编译**：Ghidra headless 驱动，机器码 → C 风格伪代码；
2. **动态交叉验证**：克隆 DOS 环境（DOSBox-X heavydebug）插桩运行，trace 与静态分析互相印证；
3. **AI 技能层**：反编译流水线每一步（P0 预处理 / P1 静态 / P2 动态 / P3 验证 / P4 问答）均挂载可插拔 LLM 技能插槽；
4. **交互式问答 + QAS-H**：用户对伪代码提问（回答强制证据定位），分析器发现歧义时**主动反问用户**；
   还可按用户给出的参数/条件让原 exe 与 recon exe **同环境双跑**，把答案正确性与“体验差异”反馈写回 QAS-H 评分；
5. **差分测试**：还原代码重编译后与原程序在同一克隆环境中对比行为，量化还原一致率。

**模型策略**：试验版使用免费大模型（GLM-4-Flash 免费云 / Ollama 本地 Qwen2.5-Coder / OpenRouter 免费档），统一 OpenAI 兼容适配器；正式版切换商用模型仅改 `configs/models.yaml` 的 profile，零代码改动。

## 架构总览

```
┌─ L1 前端 UI ──── 上传 / 伪代码视图 / trace 时间线 / 对话面板 / 问题卡片
├─ L2 问答引擎 ─── MCP 模式驱动 Ghidra + RAG 知识检索 + 反问调度器
├─ L3 知识库 ───── SQLite + 向量检索，统一 20 位线性地址（seg*16+off）主键
├─ L4 静态分析 ─── Ghidra headless（MZ loader + x86 16-bit Real Mode）
├─ L5 动态验证 ─── DOSBox-X heavydebug 插桩 → trace 归一化 → 差分测试
└─ L0 LLM 网关 ─── 全步骤可插拔技能层：免费/本地模型 ↔ 商用模型热切换
```

详见 [docs/DESIGN.md](docs/DESIGN.md)（完整技术选型）与 [docs/ROADMAP.md](docs/ROADMAP.md)（M1-M5 里程碑）。

## 仓库结构

```
├── configs/            # 模型与运行配置（models.yaml.example 等）
├── docs/               # 设计文档、路线图
├── backend/            # FastAPI 后端（上传/流水线调度/知识库）
├── frontend/           # React + Monaco 前端
├── analysis/           # Ghidra 脚本与静态分析导出器
├── emulator/           # DOSBox-X 插桩封装与 trace 归一化器
├── skills/             # LLM 技能插槽（提示词模板/Schema/评测）
├── tools/              # 评估与还原工具：smoke_all（跨平台冒烟）/ emu_probe（unicorn x86-16 探针）/ platform_env（外部工具发现）/ rerun_parity（保底）/ qa_eval / qas_suite（题目集）/ p9_generate（G13/G21/G23）/ seg_layout / main_entry / seg_eval / ctrg_extract / string_xref（G22 字符串 xref 取证） / hw_trace_forensics / static_struct_eval
├── samples/            # 带源码的验证样例（ground truth）+ oss/ 开源语料
└── scripts/            # 辅助脚本
```

## 环境准备（外部工具）

本仓库**不收录、不随包分发** Ghidra / DOSBox-X / Open Watcom，也不自动下载。克隆或 fork 后需自行安装（或复用本机已有安装）并按下表设置环境变量；代码会按 Windows / Linux / macOS 自动选择可执行文件名、路径分隔符和宿主 bin 目录。三个工具**按需安装**：只做静态分析可只装 Ghidra；要跑动态 trace / rerun parity 需 DOSBox-X；要重编 recon C 或重编样例才需 Open Watcom。运行时平台均以**独立子进程**调用它们（命令行 + 配置文件），无代码链接、无工具代码修改。

| 工具 | 用途 | 推荐版本 | 获取来源（官方发布页） | 路径与环境变量（括号内为默认） |
|---|---|---|---|---|
| **Ghidra** | 静态反编译：headless 驱动 `analysis/ghidra-scripts/ExportFunctions.java`，导出 `ghidra_export.json` | Ghidra 12.2（需 JDK 21+，实测 JDK 25） | https://github.com/NationalSecurityAgency/ghidra/releases | `GHIDRA_HOME`（`D:/tools/ghidra_12.2_PUBLIC`），须含 `support/analyzeHeadless(.bat)`；JDK 用 `JAVA_HOME`（或 `JAVA_HOME_CANDIDATES`，分号分隔多个候选路径） |
| **DOSBox-X** | 动态验证：无头运行被测 exe，以 `-silent -log-int21` 输出 INT 21h / 文件 I/O debug trace，供 trace 归一化与 rerun parity 使用 | DOSBox-X（实测 2026.12.01 构建；需支持 `-silent` 与 `-log-int21` 的 debug 日志构建；逐指令 heavydebug 仅 vsbuild 可用） | https://github.com/joncampbell123/dosbox-x/releases | `DOSBOXX_HOME`（`D:/tools/dosbox-x`），目录下递归查找 `dosbox-x.exe`（可位于任意子目录，如 `bin/x64/Release/`） |
| **Open Watcom 2.x** | 16 位重编译：`wcc -0 -ms/-ml`、`wlink format dos`、`wasm`，用于编译 recon C 与重编样例（差分回路） | Open Watcom 2.x（须用 NT 宿主目录 `binnt`；`binw` 是 16 位宿主，x64 Windows 无法运行） | https://github.com/open-watcom/open-watcom-v2/releases | `WATCOM_HOME`（`D:/WATCOM`），须含 `binnt/wcc.exe`、`binnt/wlink.exe`、`h/`、`lib286/` |

PowerShell 示例（按实际安装位置替换）：

```powershell
$env:GHIDRA_HOME = 'D:\tools\ghidra_12.2_PUBLIC'
$env:DOSBOXX_HOME = 'D:\tools\dosbox-x-vs64\bin\x64\Release'
$env:WATCOM_HOME = 'D:\WATCOM'
```

Linux / macOS 示例（按实际安装位置替换；也可用 PATH 自动发现）：

```bash
export GHIDRA_HOME=/opt/ghidra_12.2_PUBLIC
export DOSBOXX_HOME=/opt/dosbox-x          # 或直接 DOSBOXX_BIN=/opt/dosbox-x/bin/dosbox-x
export WATCOM_HOME=/opt/watcom             # Linux 宿主 bin 目录通常为 binl
```

`JAVA_HOME` 未设置时按 `JAVA_HOME_CANDIDATES` / PATH / 常见安装目录探测；
`WORKBUDDY_WORK_DIR` 可覆盖所有临时工作目录（默认系统 temp）。

**许可声明**：这些工具受各自许可证管辖——Ghidra 为 Apache License 2.0，DOSBox-X 为 GPL-2.0，Open Watcom 为 Sybase Open Watcom Public License。本仓库不收录、不再分发这些工具本身，仅以独立进程方式调用；完整第三方声明见 [`NOTICE`](NOTICE)。

## 里程碑

| 阶段 | 交付物 |
|---|---|
| M1 骨架 | exe 上传 + MZ 解析 + Ghidra headless 伪代码 + Web 查看 |
| M2 动态 | DOSBox-X 无头插桩 + trace 入库 + 地址对齐 |
| M3 交叉验证 | 命中比对 + int 21h 参数佐证 |
| M4 语义桥 | 程序窗口归因（mount.com 误归因修正）+ 输出/INT21 语义桥 ✅ |
| M4.5 地址级 | stub 探针（INT 21h AH=30h AL=idx 标记）→ 函数地址级确认 ✅；多段 far call 目标 + near/far jmp 自适应 ✅ |
| M4.5 LLM 层 | P2 trace 摘要 + P3 佐证推理槽（GLM-4-Flash 试验版，规则降级）✅ |
| M4 问答 | RAG 问答（BM25-lite 证据检索 + `[E编号]` 定位引用）+ 歧义反问卡片 ✅ |
| M5 差分 | OpenWatcom 重编译对比回路 ✅（diff_loop）；P4 LLM 伪代码→还原 C 自动闭环 ✅ |
| M6 行为还原 | P6 静态+动态合流 → 贪吃蛇 sim 1.0 ✅；P7 data 段数组+退出码消歧 → CLRS 排序+查找 sim 1.0 ✅（真算法还原）；阶段评估协议 v1.0 ✅ |
| P8 开源语料 | D/S 六样本采集（高 fork GPL 仓库，仅评测）+ gap G1–G14：**静态提取保真 91–98%，但 P4 生成空壳 → 1.0 是模式内过拟合** ✅ 已定位 |
| P10 保底+逻辑 | Rerun Parity 保底验证器（真实输出逐字节+SHA256+退出码）+ QAS 四层逻辑评估 + 反事实一致性 + 类 S 端口/显存取证 + CTRG 抽取 ✅ 实现并验证（详见 `docs/P10_PARITY_QAS_IMPLEMENTATION.md`）|
| P11 题目集+G13 | 6 样本 × 四层 × 8 题的 QAS 题目集（差分探针 + 原 exe 实证）+ G13 生成器：Ghidra 伪代码 → 可编译 C（编译率 90–96%，0.58–1.58 万行控制流）；parity 仍失败 → 语义还原是下一主线（详见 `docs/P11_QAS_G13_REPORT.md`）|

### 评估协议

- **阶段评估 v1.0**：`docs/EVALUATION_PROTOCOL.md` —— 样例选取标准 + 14 维矩阵 + 黑盒行为判定 +
  证据链断裂点定位 + 诚实边界。首份报告 `docs/CLRS_ALGO_EVALUATION.md`（CLRS 插入排序+二分查找联合）：
  协议成功区分出与贪吃蛇不同的失败模式——静态证据充分但卡在生成层，据此实施 P7（数组算法还原）后 CLRS sim 0.5→1.0，并在变体样例上验证通用性。

### M4/M4.5 关键机制

- **程序窗口归因**：动态证据按被测程序名切窗（EXEC 命中 → AH=4Ch），mount.com 噪声被剔除；匹配不到 = 诚实标记未执行。
- **语义桥**：静态字符串长度 ↔ 动态窗口 CON 输出字节数；静态 `MOV AH,imm` 回溯 ↔ 动态功能号交集。
- **stub 探针**：函数入口 3 字节 near jmp → 段尾 stub 发标记调用（AH=30h 只读安全）→ 窗口内标记 = 地址级 confirmed（0.95）。
- **LLM 技能层**：`configs/models.yaml` 切换 provider/模型零代码改动；试验版输出 confidence ≤ 0.6 且推测必带「推测_」前缀；LLM 无权改判探针/语义桥硬证据。
- **LLM key**：试验版设环境变量 `ZHIPU_API_KEY`（GLM-4-Flash 免费档）；未配置时全部槽自动降级规则版。

## 许可证

平台自身代码以 **Apache License 2.0** 授权，全文见 [`LICENSE`](LICENSE)（含明示专利许可）。Copyright 2026 Zibin-git。

- **第三方评测样本**：`samples/oss/` 下均为第三方 DOS 程序（如 FreeDOS 的 edlin/find/mem/mode/xcopy、boeckmann/edit 等），多数为 GPL-2。它们是评测语料而非平台作品，不随本项目重新授权，各自版权与许可详见 [`NOTICE`](NOTICE) 及各样本 `MANIFEST.json` / `src/` 内的许可证文件。
- **外部工具**（Ghidra、DOSBox-X、Open Watcom）以独立进程调用，不随仓库分发。
- **反编译重建产物**（如 `data/analysis_out/` 下的 recon C）为评测中间产物，不入库、不随本仓库分发。

完整第三方声明见 [`NOTICE`](NOTICE)。
