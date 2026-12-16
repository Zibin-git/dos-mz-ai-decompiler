# 阶段评估记录（P0 → P1 → P2）

> 每阶段记录：完成状态 / 与目标及验收标准的 gap / 关键问题 / 下一步计划。
> 全部检查点为本地提交，不推送。

## P0 — 仓库可运行 + 跨平台冒烟（A+C+D）

- **完成状态**：完成。
  - README 去除“设计阶段”，新增 30 秒 Quickstart 与跨平台环境说明。
  - 新增 `requirements.txt`、`tools/smoke_all.py`、`tools/platform_env.py`、
    `docs/VERSION_RUNLOG.md`、`.github/workflows/smoke.yml`。
  - 修复 `ghidra_runner.py`（Windows `.bat`/POSIX 启动、JDK 探测）、
    `dosboxx_runner.py`（`dosbox-x`/`.exe`、`DOSBOXX_BIN`）、
    `p9_generate.py`/`diff_loop.py`（Watcom `binnt`/`binl`、无 `.exe` 后缀）、
    `qas_suite.py`/`rerun_parity.py`（`D:/tmp` 默认目录）、
    `llm_adapter.py`（`models.yaml` 缺失回退 `.example`）、
    `p6_dynamic_recon.py`（硬编码本机绝对路径）。
  - NOTICE 补 Python/前端依赖与 unicorn 授权歧义、himem 许可证缺口、无 GPU 耦合说明。
- **验收标准对比**：
  - 目标：fresh clone 后 `pytest` + `smoke_all` 通过；本机 P13 结果不回退。
  - 实测：全量测试 **122 passed**（原 114 + P0 新增 8）；9/9 DOS 样本冒烟通过（无 CPU 错、无低区写）；
    find recon 重新构建 `compile_ok True / stub 0 / switch_recovery ok`，emu_probe 仍为 **196,167** 条指令后同一崩溃点。
  - Gap：CI 矩阵尚未在真实 GitHub runner 上执行（本地无 GitHub Actions 环境）；Windows ARM64 无 unicorn wheel，未纳入首轮矩阵。
- **关键问题**：
  - `unicorn` PyPI 元数据与上游 README 的许可证口径不一致，已在 NOTICE 标注，分发前必须解决。
  - 外部重型工具（Ghidra/DOSBox-X/Watcom）的完整链路仍绑定本机实测配置；跨平台只保证 T0 冒烟。
- **下一步计划**：进入 P1，实现用户定向问答与双跑差异评分最小切片；P2 再处理 G20/G22/G25。

## P1 — 用户定向问答与差异评分（B）

- **完成状态**：完成最小切片。
  - 新增 `backend/probe_service.py`：安全的 DOS 命令行/输入文件校验；以原 exe 实跑为 ground truth，
    用同一 DOSBox-X 配置双跑 recon exe，返回 stdout 预览/SHA256/退出码/trace 与 parity checks。
  - 新增 `backend/qas_h.py`：把用户问题、场景、证据、答案正确性、体验差异写入 `data/qas_h.json`；
    计算 `answer_accuracy / behavior_match_rate / experience_identical_rate / scenario_coverage / QAS_H`。
  - 后端新增 `POST /api/probe`、`POST /api/probe/feedback`、`GET /api/qas-h`。
  - 前端新增 QAS-H 面板：条件/参数、DOS 命令行、输入文件、recon exe 路径、双跑结果、一致性检查、反馈与评分显示。
- **验收标准对比**：
  - 目标：用户能问“传某参数/条件下输出什么、退出码多少”，系统双跑并给出可回溯证据；反馈可写回并产生评分。
  - 实测：全量测试 **128 passed**（新增 6 条 P1 单测）；前端 `npm run build` 通过。
  - 本机真实 DOSBox-X 双跑尝试触发沙箱安全策略拦截（命令未能完成），因此端到端实跑未纳入本阶段验收；
    双跑路径由 stub 单测覆盖，待有许可的环境补跑。
  - Gap：体验差异目前是 0–3 离散分，不含屏幕/显存快照；类 S 程序的“感觉差异”仍依赖 `hw_trace_forensics` 钩子。
    recon exe 默认从任务报告 `obj` 字段解析，未实现按 recon 源码在线编译。
- **关键问题**：
  - 沙箱策略阻止真实 DOSBox-X 子进程调用，属环境限制而非代码失败；CI 的 Tier-0 不依赖 DOSBox-X。
  - `data/qas_h.json` 是运行数据，被 `.gitignore` 忽略；不会污染仓库。
- **下一步计划**：进入 P2，优先修 find 的 `mark_loose` 寄存器参数 ABI（G20 残留），再处理 G22/G25。

## P2 — 核心语义 gap 收口（G20 / G22 / G25 / mode 符号）

- **完成状态**：完成可验证部分，保留明确的诚实 gap。
  - **G20 ABI**：`pad_missing_args` 在编译前按被调方原型补齐缺失实参，保留
    `__regcall` 前 N 个寄存器参数语义；find 的 `f_0b01` 恢复 4 参原型，
    loose 函数 69→38。5 样本重建全部 compile_ok / shadow link_ok。
  - **G22**：`tools/string_xref.py` 通过机器码 `MOV reg,imm16` 绑定字符串，
    p9 `--string-xrefs` 把证据写入报告与 recon C 注释（find 3 处）。
  - **G25**：edit 以 `--prune --main-entry --drop-data-funcs` 生成 4 TU，
    new.exe 30KB，compile/link 通过，容量墙不再阻塞。
  - **mode 符号**：`_DAT_` 前导下划线别名纳入 `symbol_map` 与 `apply_symbols`，
    mode stub 从 1 降为 0。
- **验收标准对比**：
  - 目标：P2 各 gap 有可复现证据；本机关键验证不回退；冒烟通过。
  - 实测：全量测试 **131 passed**；`smoke_all` 9/9；前端 build 通过。
    find recon 从 196,167 指令后非法指令 → **1,000,000 指令无错误、无低区写**；
    5 样本 300k 预算全部 `done=limit, error=None, low=0`；
    edit new.exe 30KB、emu_probe 926 指令后停在 INT21 AH=35；mode stub=0。
  - **Gap**：5 样本 recon 在探针里均 0 次 INT21，说明 `swi(0x21)` 占位与
    stream/缓冲区模型仍阻断真实 DOS 输出；G22 只绑定了 3/26 条 find 字符串
    （其余经表/LEA 间接引用，未强行猜测）。真实 DOSBox-X 端到端双跑受沙箱策略限制。
- **关键问题**：
  - 补齐实参解决了寄存器参数 ABI 崩溃，但没有把 INT21 服务语义接入生成代码；
    “能跑不崩”已达成，“行为等价”尚未达成。
  - 直接修改 `mark_loose` 全局策略曾可能导致类型不匹配；当前只补缺失参数、
    保留多余参数的保守降级，5 样本验证无回退。
- **下一步计划**：若继续，优先把 `int21_recover.json` 的 exit/print/write 证据
  编译进 `__dos_swi_stub` 的分派模型，并扩展 G22 到 LEA/表间接字符串引用；
  之后再做 QAS-H 真实双跑与 parity 端到端验收。

## P2 追加轮 — G27 真实 INT21 thunk（不回退既有验收）

- **完成状态**：完成可验证的语义接入，保留诚实 gap。
  - `p9_generate.py` 新增 `--real-int21`（仅 `--shadow-mem --orig-exe` 可用）：
    `int21_service_map()` 从 Ghidra `int21_static` 按「同函数出现次序」把 AH
    映射回 `swi(0x21)` 站点，并跟随 entry 的 2 字节短跳把 `FUN_1000_1147`
    的 AH 序列别名给 `entry`；`rewrite_real_int21()` 把调用点改为对 asm thunk
    的**直调**（避免经 `code *` 函数指针时用 BX 装地址、破坏 DOS BX 入参）。
  - `emit_shadow_asm()` 为每个 AH 生成 `mov ah,NN; int 21h; ret` 近过程及裸
    thunk；数量对不上的站点落 `dos_int21_raw()` 并写入报告 `unmapped`。
  - `emu_probe.py` 新增 `--dos-services`：模拟 4A/30/09/02/06/0E，记录
    `stdout`，未知服务继续执行并计入 `unimplemented`；默认行为不变。
- **验收标准对比**：
  - 目标：recon 从「从不产生中断」推进到「按原 INT21 服务号真实触发中断」，
    且 P0/P1/P2 既有验收不回退。
  - 实测：find 重建 `compile_ok=True / stub 0 / ah_set 31 of 40`；
    emu_probe 默认模式首次 INT21 `AX=0x4A4F`（AH=4A，与原 exe 首个服务一致），
    `low_writes=0`；`--dos-services` 模式 200k 指令内触发 65 次中断、
    `error=None`、无未实现服务。
    全量测试 **135 passed**（新增 4 条 G27 单测）；`smoke_all` 9/9 保持。
  - Gap：9 个调用点无静态 AH（entry thunk 1、FUN_1000_1e68 4，其余
    `raw` 落点），deep-run 时出现 DS=2 导致低区写；仍未到达退出或 DOS 输出。
- **关键问题**：Ghidra 把 `mov ah,NN` 折叠进 `CONCAT11` 返回值，编译期只能靠
  `int21_static` 的位置次序恢复 AH；DS 段寄存器被 recon C 的 `unaff_DS`
  伪变量污染，是下一个必须修的段语义问题。
- **下一步计划**：先修 `unaff_DS` 产生的段赋值（禁止把数据偏移当段加载），
  再补 G22 的 LEA/表间接字符串引用；之后恢复 QAS-H 真实双跑与 parity。

### P2/G27 迭代修正（同阶段内第 2 轮）

- 发现并修掉一个会**跳飞**的生成错误：第一轮只替换 `swi(0x21)` 词元，
  `pcVar = (code *)swi(0x21); (*pcVar)();` 变成 `pcVar = dos_int21_4a(); (*pcVar)();`，
  wcc 编成 `mov bx,ax; call [bx]`，把 INT21 返回的 AX 当函数指针，recon 每
  ~12.5k 指令就跳回启动桩、DS 被改成 0/2/3 并写低区。修正为整段改写：
  消除函数指针变量，直接生成 `dos_int21_XX(args)` 调用。
- 别名规则从 entry 扩展到所有 ≤32 字节跳板函数，按机器码 E9/EB 目标继承
  被跳函数的 INT21 站点（find: `FUN_1000_1e68` → `FUN_1000_12b8`）。
  静态映射从 31/40 提升到 **35/40**，`unmapped` 归零，剩余 5 处为静态 AH=None。
- emu_probe `--dos-services` 追加 AH=01/08 读入、AH=0A 缓冲输入。
- 复测：find `compile_ok=True / stub 0`；500k 预算内 `error=None, low_writes=[],
  DS=0x822` 稳定；65 次真实 INT21（AH=01/30），无未实现服务；
  仍未产出 stdout / 未退出，停留在反复读键盘的循环。
- 全量测试与冒烟在提交点复测，见 VERSION_RUNLOG。

### P2/G22b 迭代：LEA 与指针表间接字符串引用

- `tools/string_xref.py` 在 `MOV reg,imm16` 之外新增两类证据：
  `LEA r16,[imm16]`（`8D /r`, mod=00 rm=110）与「imm16 指向 near/far 字符串
  指针表」。每条 xref 带 `kind`，p9 报告新增 `by_kind`，recon C 注释同时标出
  证据类型；仍不强行生成无依据的 C 语句。
- 实测：find 无新增（它只用直接 MOV）；mem 4 串（+2 表间接）、mode 5 串
  （+4）、xcopy 5 串（+2）；edlin 2、edit 0 不变。新单测 1 条覆盖 LEA 与
  near/far 表三类。
- Gap：LEA 在这批 Watcom 样本里没有命中，属于防御性扩展；表间接可能有
  误报，已用 `kind` 标记供消费方降权。

### P1 追加轮：探针在无 DOSBox-X 环境下降级为 emu_probe

- `backend/probe_service.py` 在 DOSBox-X 不可用时不再只返回 `engine=unavailable`，
  改用 `emu_probe --dos-services` 对原 exe 与 recon exe 各跑一次，返回
  `engine=emu_probe`、stdout SHA256/长度、退出码、指令数、低区写、中断数与
  降级 parity checks；warning 明确声明命令行重定向/文件系统不在此模拟范围。
- 前端无需改动：`orig/recon/comparison` 字段兼容，`_public_run` 追加
  `done/insn_count/low_writes/intrs` 供展示。
- 单测：原 `unavailable` 用例改为验证降级路径，另加 divergence 检查，共 7 条。
- 本机真实端到端 `run_probe` 调用再次被沙箱安全策略拦截（SIGTERM），未强行
  重试；这里只声明单测覆盖的降级路径，不冒充 DOSBox-X parity 已验收。

### P2/G27c：静态 AH 无法判定的站点支持显式推断覆盖

- 新增 `--int21-ah-map`：JSON `{"functions":{"FUN_xxx":[ah,...]}}` 覆盖
  `int21_static` 中 `ah=null` 的站点；报告记录 `overrides_applied`，仓库内
  `configs/int21_ah_overrides.json` 写明推断依据（13-word DTA 写回 → findfirst
  4E / findnext 4F），默认不启用，避免把推断伪装成机器码证据。
- find 重建 `ah_set 37/40, raw 3`；emu_probe 1M 预算内 `error=None,
  low_writes=0, DS=0x822`，真实 INT21 以 AH=4E(55 次)/30(10 次) 为主。
- Gap：AH=4E 返回 0x12（无匹配）后 recon 仍循环调用 findfirst，未走到退出；
  这是 Ghidra `__regcall` 返回值/AX:DX 语义未还原的残留，不是 INT21 分派问题。
- 结论：本轮不再继续猜寄存器 ABI；保留已知 gap 与可复现证据，转入阶段收口。
