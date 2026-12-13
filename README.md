# DOS MZ AI Decompiler

> DOS 16 位 MZ 可执行文件的 AI 辅助反编译平台 —— 静态反编译 × 克隆环境动态 trace 交叉验证 × 可插拔 LLM 技能层

**状态：设计阶段 / Design Phase（v0.1，未进入编码）**

## 项目简介

本平台面向 DOS 时代的 16 位实模式 MZ 可执行文件，提供：

1. **静态反编译**：Ghidra headless 驱动，机器码 → C 风格伪代码；
2. **动态交叉验证**：克隆 DOS 环境（DOSBox-X heavydebug）插桩运行，trace 与静态分析互相印证；
3. **AI 技能层**：反编译流水线每一步（P0 预处理 / P1 静态 / P2 动态 / P3 验证 / P4 问答）均挂载可插拔 LLM 技能插槽；
4. **交互式问答**：用户对伪代码提问（回答强制证据定位），分析器发现歧义时**主动反问用户**，回答回写知识库；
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
├── samples/            # 带源码的验证样例（ground truth）
└── scripts/            # 辅助脚本
```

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

### M4/M4.5 关键机制

- **程序窗口归因**：动态证据按被测程序名切窗（EXEC 命中 → AH=4Ch），mount.com 噪声被剔除；匹配不到 = 诚实标记未执行。
- **语义桥**：静态字符串长度 ↔ 动态窗口 CON 输出字节数；静态 `MOV AH,imm` 回溯 ↔ 动态功能号交集。
- **stub 探针**：函数入口 3 字节 near jmp → 段尾 stub 发标记调用（AH=30h 只读安全）→ 窗口内标记 = 地址级 confirmed（0.95）。
- **LLM 技能层**：`configs/models.yaml` 切换 provider/模型零代码改动；试验版输出 confidence ≤ 0.6 且推测必带「推测_」前缀；LLM 无权改判探针/语义桥硬证据。
- **LLM key**：试验版设环境变量 `ZHIPU_API_KEY`（GLM-4-Flash 免费档）；未配置时全部槽自动降级规则版。

## 许可证

**License pending approval（许可证待批准）。**
Copyright (c) 2026. 本仓库当前公开可读，但在许可证正式批准前，**复制、修改与再分发均未获授权**。许可证批准后本节与 `LICENSE` 文件将同步更新。
