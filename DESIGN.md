# DOS 16 位 MZ 程序 AI 辅助反编译平台 —— 技术选型与架构设计

> 版本 v0.1 | 2026-12-12 | 状态：设计稿（未进入编码）
> 目标：上传 DOS 16 位 MZ exe → AI 辅助反编译为 C 风格高级代码 → 克隆 DOS 环境运行动态 trace → 静态×动态交叉验证 → 用户通过 UI 提问，分析器发现歧义时主动反问用户。

---

## 1. 范围界定

**支持**：纯 16 位实模式 MZ 可执行文件（COM/MZ），x86 实模式指令集，int 21h / BIOS 中断程序。
**暂不支持**（预留扩展）：NE（Win16）、LE/LX、DOS/4GW 等 DOS 扩展器程序、保护模式。

## 2. 总体架构（五层）

```
┌─ L1 前端 UI ──── 上传 / 伪代码视图 / trace 时间线 / 对话面板 / 问题卡片
├─ L2 问答引擎 ─── MCP 模式驱动 Ghidra + RAG 知识检索 + 反问调度器
├─ L3 知识库 ───── SQLite（结构化）+ 向量库（语义检索），统一「CS:IP 线性地址」主键
├─ L4 静态分析 ─── Ghidra headless（MZ loader + x86 16-bit Real Mode + 反编译器）
├─ L5 动态验证 ─── DOSBox-X heavydebug 插桩运行 → trace 归一化 → 差分测试
└─ L0 LLM 网关 ─── 贯穿 P0-P4 的可插拔技能层：试验版免费/本地模型 ↔ 正式版商用模型，配置热切换
```

**全平台主键约定**：所有函数/指令/事件统一用 20 位线性地址（seg*16+offset）对齐，Ghidra 地址与 DOSBox-X 日志地址一一映射——这是静态动态交叉验证的基石。

## 3. 复用件 vs 自研件清单（核心决策）

| 模块 | 决策 | 选型 | 理由 |
|---|---|---|---|
| 反编译引擎 | **复用** | Ghidra（Apache-2.0） | 唯一内置 MZ loader + 16 位实模式 + headless 的主流引擎 |
| 反汇编补充 | 复用 | Capstone（16 位模式） | 轻量，用于预处理阶段的快速扫描 |
| 脱壳 | 复用+自研 | UPX -d（若为 UPX 壳）；自研探测器识别 DIE/EXEPACK/LZEXE | DOS 加壳种类多，探测后按需手工/脚本脱 |
| 动态运行 | **复用** | DOSBox-X（heavydebug 模式） | 逐指令日志 + INT 调用记录 + 内存 dump，无头可脚本化 |
| LLM 驱动逆向的交互协议 | **复用模式** | 参考 GhidraMCP / ReVa 的 MCP 工具集设计 | 成熟开源模式，Apache-2.0，工具粒度设计可直接借鉴 |
| 向量检索 / RAG | 复用 | SQLite + sqlite-vec 或 FAISS | 伪代码与字符串语义检索 |
| Web 框架 | 复用 | FastAPI + React（Monaco 编辑器做伪代码视图） | 生态成熟 |
| **自研核心 ①** | **自研** | trace 归一化器：DOSBox-X 日志 → 结构化事件流（INT 调用+参数、内存读写热点、执行路径） | 无现成品 |
| **自研核心 ②** | **自研** | 静态×动态交叉验证器：函数命中比对、参数佐证、数据/代码边界判定、xref 补全 | 学术界有方法（PANDA/差分测试），无工程成品 |
| **自研核心 ③** | **自研** | 反问调度器：歧义检测点 → 问题卡片生成 → 用户答案回写知识库 → 触发增量重分析 | 首创点，无参考成品 |
| **自研核心 ④** | **自研** | 差分测试：还原代码用 OpenWatcom 编译成 MZ → 同环境运行 → 对比 int 21h 调用序列与输出 | 验证正确性的量化标准 |

## 4. 数据流水线（分阶段）

### P0 接收与预处理
1. MZ 头校验（'MZ' 签名、e_cs:e_ip 入口、重定位表解析）；
2. 加壳探测（熵分析 + 常见壳特征）；UPX 自动脱，其余壳标记并**反问用户**（「检测到 LZEXE 壳，是否提供脱壳后版本或允许自动尝试？」）；
3. 字符串表 / 导入（无导入表，靠 int 21h 调用统计）/ 编译器指纹（Turbo C / Borland / MSC 运行库签名识别，可整段标记为库代码）。

### P1 静态分析（Ghidra headless）
- 参数：x86:LE:16:Real Mode 语言，MZ loader，基址 0x0；
- 自定义 Ghidra 脚本（Java/PyGhidra）导出 JSON：函数表（地址/边界/伪代码）、CFG、字符串引用、int 21h 调用点（AH 功能号）；
- 产物入库 SQLite + 向量化。

### P2 动态 trace（DOSBox-X heavydebug）
- 环境快照封装：DOS 系统盘镜像 + AUTOEXEC.BAT/CONFIG.SYS + 外设驱动 + 一组用户提供的输入样本；
- 无头运行采集：逐指令执行日志、INT 调用及寄存器现场、显存 B800h 写入快照、文件 I/O；
- 归一化为事件流：`{线性地址, 事件类型, 寄存器现场, 时间戳}`，入库。

### P3 交叉验证（核心自研）
- **命中比对**：静态识别的函数 vs 实际执行路径，标记「确认/未执行/仅动态可见」；
- **参数佐证**：int 21h AH=3Fh 处静态推测「读文件」+ 动态 BX=句柄、CX=长度 → 提升伪代码注释置信度；
- **边界修正**：动态执行路径用于确认函数边界与数据/代码区分；
- **程序窗口归因（M4 修正）**：动态证据必须按被测程序名切窗归因（`EXEC:Execute`/目标文件读取命中 → 至 AH=4Ch），DOSBox-X autoexec 的 mount.com 也会产生 4B/4A/4C——全局匹配会造成加载证据误归因（M3 实测踩坑：sha 长文件名超 8.3 限制导致程序根本未执行，4Bh 全部来自 mount.com）；
- **语义桥（M4）**：① 输出桥——Ghidra 指令级回溯 `MOV DX, imm` 按块基址+dx 读 `$` 结尾字符串，长度 ↔ 窗口 CON 输出字节数精确匹配（回退：通用字符串扫描 ±1）；② INT21 桥——静态 `MOV AH, imm` 回溯提取的功能号 ∩ 动态窗口实际调用功能号；双桥命中置信度 0.9（无地址级覆盖封顶）；
- **stub 探针地址级命中（M4.5）**：函数入口写 3 字节 near jmp → 段尾追加 stub（无新增重定位，v1 仅单段模型 e_cs=0），stub 先发标记调用 `INT 21h AH=30h AL=函数索引`（取 DOS 版本号只读安全；未知功能号如 AH=F0h 会挂死 DOS 内核）再重放被覆盖原指令——窗口内出现标记即该函数地址级确认（confidence 0.95，状态升级 confirmed）。踩坑：x86 imm16 小端，AH=30h 必须在高字节（写反成 AH=01h 读键盘会挂死）；DOSBox-X 必须命令行传 `-log-int21 -log-fileio`（conf 配置不够），日志行偶发缺失靠双轮合并对冲；
- **地址映射提示**：Ghidra 装载块基址（`load_base`，典型 0x10000）↔ 运行时子进程 PSP 段+0x10（`DOS_AllocateMemory` 大块分配暴露，典型 0x822）；
- **差分测试（M5）**：还原代码（.asm→wasm / .c→wcc+wlink，OpenWatcom 16 位小模型）→ 同 DOSBox-X 克隆环境插桩重跑 → 抽象事件序列（LOAD/CALL:AH/OUTPUT:bytes/EXIT:code，剔除探针标记）SequenceMatcher 相似度 + 输出字节数一致 → 还原质量分（≥0.999 且输出一致 = 行为一致）。

### P4 问答与反问（LLM 层）
- 用户提问：RAG 检索伪代码/trace 证据 → 回答**必须附带证据定位**（函数地址 + 字节偏移 + trace 事件号）——沿用逆向分析师证据规范；
- **反问触发点**（自动检测）：① 间接跳转 `call ax` 未解析；② 未识别的库函数段；③ 字符串/数据语义不明；④ 加壳待处理；⑤ 推测命名待确认（统一「推测_」前缀）；
- 用户回答 → 知识库标注固化 → 触发增量重分析，循环。

## 5. LLM 技能化接入设计（试验版免费模型 → 正式版商用切换）

### 5.1 设计原则
1. **技能插槽（Skill Slot）**：P0-P4 每个步骤的 AI 能力都是独立插槽——每个槽 = 提示词模板 + 输入/输出 JSON Schema + 模型绑定 + 开关 + 版本号。可单独启停、换模型、灰度对比。
2. **统一适配器**：全平台只对接 OpenAI 兼容 API 一种协议。免费模型（GLM-4-Flash、SiliconFlow 免费档、OpenRouter `:free`）与本地模型（Ollama）、商用模型（DeepSeek、GLM 旗舰、Claude/GPT）共用同一客户端代码——**切换 = 改一份 models.yaml 的 profile，零代码改动**。
3. **试验版降级标注**：免费/本地模型产出一律 confidence ≤ 0.6 并强制「推测_」前缀，经 P3 交叉验证或用户确认后才升级置信度。
4. **审计**：每次技能调用记录（模型、版本、耗时、token 成本、输入摘要），支持回放与成本核算。

### 5.2 各步骤技能插槽表

| 步骤 | 技能槽 | 用途 | 试验版默认模型（免费） | 正式版建议 |
|---|---|---|---|---|
| P0 预处理 | 壳识别增强 | 熵值+特征之外的壳类型判读 | GLM-4-Flash | 商用同款 |
| P0 预处理 | 编译器指纹判读 | Turbo C/Borland/MSC 库代码段判定 | 本地 Ollama Qwen2.5-Coder-7B | 商用 |
| P1 静态 | 函数命名/注释 | 批量伪代码语义命名与注释（推测前缀） | GLM-4-Flash / DeepSeek 免费额度 | 商用旗舰 |
| P2 动态 | trace 摘要 | 事件流切片摘要、int 21h 调用语义解释 | GLM-4-Flash | 商用 |
| P3 验证 | 佐证推理 | 静态+动态证据合并、冲突裁决 | GLM-4-Flash | 商用旗舰 |
| P4 问答 | RAG 问答 | 证据定位式回答 | GLM-4-Flash / DeepSeek | 商用 |
| P4 反问 | 问题卡片生成 | 歧义点 → 用户可答的自然语言问题 | GLM-4-Flash | 商用 |
| M5 差分 | 失败诊断 | 还原代码与原程序行为偏差定位 | DeepSeek 免费额度 | 商用旗舰 |

### 5.3 模型配置示例（models.yaml）

```yaml
profile: trial              # trial | production —— 切换只改这一行
slots:
  naming:      {provider: glm-free, model: glm-4-flash, fallback: ollama/qwen2.5-coder:7b}
  trace_digest: {provider: glm-free, model: glm-4-flash}
  qa:          {provider: glm-free, model: glm-4-flash, fallback: ollama/qwen2.5-coder:7b}
providers:
  glm-free:  {base_url: https://open.bigmodel.cn/api/paas/v4, api_key: ${GLM_API_KEY}}   # 官方免费档
  ollama:    {base_url: http://127.0.0.1:11434/v1, api_key: ""}                          # 本地完全免费离线
  openrouter:{base_url: https://openrouter.ai/api/v1, api_key: ${OR_KEY}}                # 免费档备选
  production:{base_url: ${PROD_BASE_URL}, api_key: ${PROD_API_KEY}}                      # 正式版商用入口（预留）
```

## 6. 知识库 Schema（要点）

- `functions(id, linear_addr, name, confidence, pseudocode, decompiler, status)`
- `trace_events(fn_id, type, regs_json, io_ref)` —— 静态函数 ↔ 动态事件关联表
- `annotations(addr, kind, value, source[static|dynamic|user|llm], confidence)` —— 四来源置信度分层，用户标注最高优先
- `questions(id, addr, trigger_type, text, user_answer, resolved)`

## 7. 里程碑

| 阶段 | 交付物 | 验证基准 |
|---|---|---|
| M1 骨架 | exe 上传 + MZ 解析 + Ghidra headless 出伪代码 + Web 查看 | Turbo C hello world、DOS EDIT 级小工具 |
| M2 动态 | DOSBox-X 无头插桩 + trace 入库 + 地址对齐 | 带文件 I/O 的小程序 |
| M3 交叉验证 | 命中比对 + 参数佐证 + int 21h 注释自动生成 | 自写已知源码的 C 程序（有 ground truth） |
| M4 问答 | RAG 问答 + 证据定位 + 反问卡片 | 端到端演示 |
| M5 差分 | OpenWatcom 重编译对比回路 | 还原一致率报告 |

## 8. 风险与对策

1. **Ghidra 对某些 MZ 变体（.exe 覆盖、非标准头）解析失败** → 预处理阶段自研 MZ 兜底解析器；
2. **trace 文件巨大（GB 级）** → 采样 + 按 INT 边界切片入库，不整段入 LLM 上下文；
3. **时钟敏感程序** → DOSBox-X 周期精确模式 + 可调 cycles；
4. **LLM 幻觉** → 一切结论强制证据定位，未验证结论带「推测」前缀（沿用专家规范）；
5. **免费模型能力不足** → 技能槽统一降级标注（confidence ≤ 0.6）+ P3 规则验证兜底 + 关键槽可即时切换本地/商用模型，同一槽支持双模型对比评测；
6. **合规** → 仅分析有授权的目标；动态运行在隔离环境（DOSBox 本身即隔离，不触真实硬件）；
7. **DOSBox-X GPL-2.0 合规**（已核实）→ 仅以外部子进程方式调用（配置文件进、日志文件出，零代码耦合），不链接/不内嵌/不修改其源码，即不构成衍生作品；平台分发时要求用户自行安装 DOSBox-X 或捆绑时附带其许可证与源码地址；FreeDOS 环境镜像不进仓库，由用户自备。

## 9. M1 落地第一步（待确认后执行）

1. 目录骨架 `dos-decompiler-platform/{backend,frontend,analysis,scripts}`；
2. 安装/定位 Ghidra + JDK + DOSBox-X，写通「上传 → MZ 校验 → headless 导出 JSON」最小链路；
3. 用一个自带源码的样例程序跑通并人工核对伪代码质量。
