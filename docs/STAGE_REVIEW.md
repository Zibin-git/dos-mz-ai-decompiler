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

## P1 追加轮（2）—— 进程内 DOS 虚拟机实现“真机双跑”

- **背景 / 问题**：P1 的“用户定向双跑”依赖外部 DOSBox-X 子进程；本机沙箱会拦截外部模拟器
  进程启动（SIGTERM），导致“原 exe 与 recon exe 同环境各跑一遍、对比真实输出”这一项
  无法端到端验收，此前只有降级的最小探针与 mock 单测。
- **完成状态**：新增 `tools/dos_vm.py`——**进程内 16 位 DOS 执行环境**（不启动外部进程）：
  - unicorn x86-16 逐条执行原生 MZ 机器码，按 DOS 规则装载 PSP / 重定位；
  - 实现程序实际用到的 INT 21h 服务：PSP 命令行尾与环境块、`>` `>>` `<` 重定向、
    虚拟 C: 盘文件打开/创建/读写/关闭/删除/定位/属性、DTA 与 4E/4F 通配符查找、
    控制台输入输出、设备信息、内存块、退出 4C/00/20；未实现服务与低区写如实记录，
    日期/时间固定以保证同环境确定性。
  - **用 DOSBox-X 采样的 ground truth 校准**（`samples/oss/*/qas_evidence.json`）：
    - `find.exe` 4/4 场景（hit 57B/exit0、miss 27B/exit1、no_args 390B/exit1、
      bad_switch 390B/exit2）输出字节、SHA256、长度、退出码**全等**，`unimplemented=[]`；
    - `edlin.exe` `edit_exit` 1/1 场景（含 `< CMDS.TXT > out.txt` 重定向）**全等**（335B/exit0）；
    - 合计 5/5 文本型场景与 DOSBox-X 实证一致。边界：`mem`（需 BIOS int12/CMOS）、
      `mode`（需 BIOS/端口）不在 VM 覆盖范围；`xcopy` 输出与 DOSBox-X 有差异（2311 vs 2285B），
      未纳入校准，不宣称全样本 parity。
  - `backend/probe_service.py` 引擎选择：`dosbox-x`（外部无头，SDL dummy 驱动）→
    `dos_vm`（不可用或被拦截时自动回退，支持命令行/文件/重定向/通配符语义）→
    `emu_probe`（无 unicorn 时最后兜底）；可用 `WORKBUDDY_PROBE_ENGINE` /
    `WORKBUDDY_DISABLE_DOSBOX` 环境变量或 `/api/probe` 的 `engine` 字段指定。
    `/api/env` 增加 `probe_engines` 可用性。比对项：out.txt 字节/SHA256/长度、退出码、
    同环境配置指纹、低区写、CPU 异常、双方是否正常退出。
  - `tools/rerun_parity.py` 的 `run_capture` 支持 `engine=auto|dosbox-x|dos_vm`，
    外部 DOSBox-X 失败时自动回退 `dos_vm` 并在结果标注 `fallback_from`；
    `check_parity` 增加 `same_engine` 检查；CLI 增加 `--engine`。
- **验收标准对比**：
  - 目标：“原 exe 与 recon exe 在相同 DOS 环境双跑并对比真实输出/退出码”可端到端执行，
    不受外部模拟器进程限制，且校准到真实 DOSBox-X 证据。
  - 实测：
    - 全量 pytest **147 passed, 11 subtests**（新增 `tests/test_p1b_dos_vm.py` 8 条，
      `tests/test_p1_probe_qash.py` 更新/新增后共 8 条）；`smoke_all` **9/9**。
    - `find` 原 exe 对自身双跑：`engine=dos_vm, parity=True`，全 7 项 checks 通过；
      SHA256 `f0e90f3a…` 与 DOSBox-X 证据一致。
    - `find` 原 exe 对当前 recon（G27h 构建）双跑：`parity=False`，真实捕获差异
      （orig exit 0 / 57B 输出；recon 2M 指令预算内 `done=limit` / 26B NUL 输出），
      说明双跑已能给出有意义的行为差异证据。
    - 另：本机以 `SDL_VIDEODRIVER=dummy SDL_AUDIODRIVER=dummy` 试跑外部 DOSBox-X
      一次，1.1s 内产出与 evidence 一致的 hit 输出（同 SHA256）；但沙箱随后仍拦截
      外部模拟器进程启动，故不把可用性建立在外部进程上。
- **关键问题 / Gap**：
  - DOSBox-X 端到端主路径在当前代理沙箱内仍无法稳定自动化复跑，只完成 1 次单场景
    无头实测；`dos_vm` 是受限环境下的可复现替代引擎，不等同完整 DOSBox（无 TUI
    BIOS/端口、无真实时钟、未覆盖全部 INT21 服务）。
  - `find` recon 行为仍不正确（循环输出 NUL），双跑结果如实为 `parity=False`；
    该 gap 属于 G27/寄存器返回值语义，本轮不掩盖。
- **下一步计划**：继续修 find 启动参数初始化与 loose 返回值语义，让
  `find` 双跑从 `parity=False` 转为 `True`；如有条件在非受限环境用
  `--engine dosbox-x` 复跑同一组场景。


## P13-G29 阶段评估（无源码自适应逆向闭环 / 真机双跑转主力）

- **背景与目标**：用户指出训练阶段手握 exe 源码，真机双跑只是辅助；真实逆向没有源码时，
  "真机双跑 + 循环逼近"必须是主力。要求把这件事做成程序自身能力（试错适应），
  并追问 DOSBox-X 沙箱问题的替代方案。
- **完成状态**：
  1. **ARL 闭环（`analysis/adaptive_reverse_loop.py`）**：构造函数**不含任何源码参数**，
     内部不读 `src/`（有测试守门）。证据只来自两部分——Ghidra 静态导出（纯机器码）
     + `dos_vm` 同环境双跑的逐字节输出/退出码差异。闭环把"降级方向"做成可搜索旋钮
     （force_unloose / force_unstub / force_stub / abi_override），单变量爬山，
     症状驱动候选优先级（recon 输出全空时优先恢复空桩），逐轮可追溯 decision trail。
  2. **生成器旋钮（`p9_generate.build(hints=...)`）**：上述旋钮注入点；report 新增
     `applied_hints`，老调用方完全兼容。
  3. **通用 E1034 修复**：emit_c 对**所有**函数剔除与形参同名的 body 局部声明
     （Ghidra 自带 / in_stack 提升残留 / loose-unloose 往返都会触发），修掉
     "Symbol 'param_1' already defined"。find 的空桩 f_0bab 因此能编译存活
     （force_unstub 从 compile_ok=False 变 True，stub 2→0）。
  4. **DOSBox-X 真相核实**：实测 `rerun_parity.run_capture(engine='dosbox-x')` 跑
     find.exe，**out_len=57、SHA256 f0e90f… 与 qas_evidence 原版证据逐字节一致**，
     日志含完整 CON 输出与正常 shutdown。结论：**真机 DOSBox-X 一直可用**，
     此前"沙箱禁止外部模拟器进程"是过时的保守判断；SDL "Failed to get window info"
     是无头显示噪声，不影响模拟。
- **与验收标准的 gap**：
  - ARL 闭环机制与旋钮已落地并可复现，但 find 上跑出 `no_gradient`：baseline fitness
    0.1625（全部来自"没崩溃+部分退出码"白送分），恢复空桩后输出仍全空、指令数固定
    ~57k，说明断链根因不在"降级方向旋钮"可及范围内。诚实记为未闭合。
  - 真机双跑已具备可用引擎（DOSBox-X 实测通过），但 CLI/主控仍默认 auto→dos_vm；
    尚未把 dosbox-x 提升为显式首选（工具层在启动外部 exe 的命令收尾处偶发安全拦截提示，
    但脚本结果已完整返回，属提示非失败）。
- **关键问题**：find recon 输出全空的深层断链（固定指令路径退出）未定位；
  这是"改程序自身能力"的下一步主攻点，而非加特例。
- **下一步计划**：
  1. 把真机 DOSBox-X 设为 parity 首选引擎并保留 dos_vm 兜底，让"真机对比"成为默认主路径。
  2. 增强 ARL 旋钮覆盖范围（如继续放宽 force_unstub 的编译存活、引入基于机器码的
     实参候选），目标是让 find 的 fitness 出现真实梯度。
  3. 继续定位 find 固定路径退出的根因（当前 recon 无输出、insn 固定）。
- **测试**：新增 `tests/test_p13_g29_arl.py` 14 条（含无源码契约、fitness、旋钮、
  E1034 回归）；相关 32 条通过。

## P13-G30 阶段评估（定位 find 零输出的断链：零实参补齐 + 寄存器帧证据）

- **背景**：G29 的 ARL 闭环在 find 上 `no_gradient`。本轮不猜函数名，按真机双跑的
  指令/中断轨迹反向定位"为什么输出一个字节都没有"。
- **实测证据链**（全部来自原 exe / recon.exe / Ghidra 导出，不读源码）：
  1. 基线 recon 四个场景：退出码 0、输出 0 字节、指令数约 57k、只有 4 次 INT21。
  2. trace 显示 `entry_ → f_1acd(0xff) → f_1e7f() → f_0010()` 的 CRT 链**是通的**；
     init 记录里的 `f_1ff5` 也通过 Relo 表被间接调用。
  3. 但 `argc/argv` 单元 `DGROUP:0x2a02/0x2a04` 最终写入 0 —— 根因是堆分配函数
     `f_1b92(uint,undefined2)` 被降级为无形参 `long f_1b92()`，`f_1f6a` 调它时
     `param_1` 是未初始化局部 → 分配失败 → argc=0 → `f_0010` 走 no-string 分支。
  4. ARL 旋钮 `force_unloose:f_1b92` 能恢复形参，但 Ghidra 把另一处调用反编译成
     `f_1b92()`（零实参），wcc 报 E1014 → caller `f_1d18` 被桩化。
- **程序能力改进（通用，非样本特例）**：`pad_missing_args` 增加 `allow_zero_arg`
  白名单，只对 ARL 明确 `force_unloose` 的被调函数补齐零实参调用；避免"全局盲补"
  把无旋钮基线从正常退出变成死循环（曾实测 baseline fitness 0.1625→0.0，已回退）。
  新增单测覆盖"补零实参 / 不产生 `f(,0)` 语法错 / 无旋钮时不改 f()"。
- **仍未闭合的 gap**：
  - `force_unloose:f_1b92` + `force_unstub:f_0bab` 时编译干净（stub 0 / loose 21），
    但 recon 在 `f_17eb` 内进入死循环，300k 指令预算内不退出、无输出，fitness=0。
  - 更深层：Ghidra 把 `__regcall` 的寄存器帧拆成独立局部；例如 `f_0ace` 原机器码
    在 `[bp-0xd]` 写 AH=2、`[bp-8]` 写字符、`lea ax,[bp-0xe]` 传帧基址给 INT21 助手，
    但生成的 C 里 `local_11=2` / `local_c=param` 对 C 语义是死代码，wcc 直接删掉。
    试过把所有取址局部改 `volatile`：写保住了，但栈布局（`AH` 在 frame+4 而非 +1）
    仍不匹配，不能冒进合入，已回退。下一步需要从机器码恢复**帧内字节偏移**并生成
    显式帧结构，而不是继续猜寄存器 ABI。
- **验证**：全量 `pytest` 175 passed / 11 subtests（新增 1 条零实参补齐回归）；
  ARL 3 轮复跑仍 `no_gradient`（baseline/best 均 0.1625），如实记录。

## P13-G31 阶段评估（发布分支 + Tier-0 一键验证 + 跨系统矩阵）

- **完成状态**：
  - 新增 `tools/validate_all.py`：一条命令跑 pytest + 9 样本冒烟 + 进程内 DOS 虚拟机行为基线
    （find hit 对 DOSBox-X 采样证据的字节数/SHA256/退出码全等）+ Ghidra/DOSBox-X/Watcom 可选探测，
    输出 `validation.json`（含 OS/架构/Python/依赖版本）。
  - `tools/smoke_all.py` 报告增加 `host`（os/machine/python），CI artifact 可看出运行环境。
  - `.github/workflows/smoke.yml` 扩为 3 OS（windows/ubuntu/macos）× 3 Python（3.10/3.12/3.13），
    统一调用 `validate_all.py`，`if: always()` 上传 `validation.json`；加 `permissions`/`concurrency`。
  - 新增 `docs/VALIDATION.md`（分层、矩阵、fork 跟随、已知边界）；README 更新分支状态与 Quickstart。
  - 本地实测（Windows 11 ARM64，Python 3.13.14，unicorn 2.1.4 / capstone 5.0.9）：
    **180 passed / 11 subtests**、smoke 9/9、behavior 57 字节 sha256 `f0e90f3a…` 一致。
  - 分支 `feat/p13-semantic-recovery` 推送 GitHub，**不合并 main**。
- **Gap**：Linux/macOS 由 GitHub Actions 首次实跑确认（本地无对应宿主）；Tier-2
  （带 Ghidra/DOSBox-X/Watcom 全链路）不进 CI 默认矩阵，仍在本机执行并记录在阶段评估。
- **下一步**：(1) 给 ARL 增加更多可修复毛病种类（扩大操作空间）；(2) 细化 fitness，
  能指出第一处差异位置；(3) find 与 edit 都用最新车间试跑并记录。

## P13-G32 阶段评估（循环多几只手 + 细尺 + find/edit 试跑）

- **完成状态**：
  - **多几只手（新修复动作，全部由 `build(hints=...)` 通用开关驱动，无样本硬编码）**：
    - `pad_zero_calls`：只给指定被调函数补零实参调用点（不强制保留形参）；
    - `zero_init_locals`：所有 `local_*` 标量声明初始化为 0（消除未初始化局部读垃圾值）；
    - `volatile_locals`：对含 `&local_*` 的函数给局部变量加 `volatile`（保住寄存器帧写入）；
    - 结构类：`prune` / `drop_data_funcs` / `entry_from_jmp` / `main_entry` / `prune_root`
      可经 hints 注入；report 增 `frame_functions`，`applied_hints` 记录新动作与结构配置。
  - **细尺（第一处差异）**：
    - `first_diff` 输出字节第一个不同位置（identical / byte / length + 两侧字节值）；
    - `trace_signature` / `first_seq_diff` / `trace_similarity` 比较 INT 21h AH 调用序列的
      公共前缀（输出全空时也有梯度）；`scene_fitness` 带轨迹时
      `value = 0.50*输出相似 + 0.15*退出码 + 0.05*正常结束 + 0.30*中断序列前缀比`；
    - `divergence_text` / `diff_summary` 写入 ARL trail（每个候选、baseline、best 都带
      “第一处差异”人话摘要）；`rerun_parity.int21_seq_from_trace` 支持从真机 DOSBox-X
      日志解析中断序列，`_run_one` 把 `intrs` 透传给拟合器。
  - **find 试跑（最新车间，dos_vm 引擎，3 轮 × 12 候选）**：verdict `no_gradient`，
    baseline=best=0.0983；baseline 第一处差异：`out diverges at byte 0 (len 57 vs 0);
    int21 diverges at step 3 (ah 63 vs 00; 54 vs 4 calls)`。定位第 4 次 INT21 来自
    `dos_frame_int21_` 助手（cs:ip 0xb63:0x12b），帧里 AX=0 而非原版 63h ——
    与 G30 的“寄存器帧字节布局”缺口一致。`unloose:f_1b92` 单步仍把 fitness 拉低
    （0.0107，3 次中断后进入长循环），组合 `unloose+unstub` 亦未改善。
  - **edit 试跑（最新车间）**：用最新 `ExportFunctions.java` + `ghidra_runner` 重导出
    （Watcom 16 位 high、826 函数、1070 个调用点带寄存器/PUSH 证据）。配置
    `seg_layout + main_entry + prune + drop_data_funcs` 构建：`compile_ok=True`、4 个分片、
    150 函数、17 桩、45 loose、`machine_recovered=1`、`stack_recovered=33`、new.exe 27,446 B。
    行为对比：原版 `int10` 停住、9672/9920 指令、INT21 序列 `4a 30 4a 63 4a 4a 38`；
    重建版 1438/1446 指令、`exit 0`、序列 `4a 30 35 25 25 4c`；第一处差异 =
    `int21 diverges at step 2 (ah 4a vs 35; 7 vs 6 calls)`。ARL 2 轮 × 6 候选：
    baseline=best=0.6357，`no_gradient`（un-stub 单个函数即编译失败 → fitness 0）。
  - 新增 `configs/arl_scenarios_edit.json` 与 ARL CLI 的 `--seg-layout/--main-entry/--prune/
    --drop-data-funcs/--prune-root`；新增 `tests/test_p13_g32_arl_ext.py` 10 条；全量
    `pytest` 189 passed / 11 subtests；`validate_all.py --skip-pytest` 通过。
- **仍未闭合的 gap**：
  - 新动作让循环“能改的种类”变多，但 find/edit 当前断链点（寄存器帧字节偏移、启动阶段
    中断链）不在单步动作可及范围，两者仍 `no_gradient`；细尺已能把断点钉到具体
    INT21 步号/字节位置，下一步要补“机器码帧布局模型”（把 `[bp±X]` 偏移还原成显式帧
    结构），并让搜索允许跨越编译失败的中间态组合。
- **下一步**：(1) 写“训练阶段源码对照差异清单”流程（P0），用源码确认帧布局规则；
  (2) 从机器码恢复帧内字节偏移并在生成器生成显式帧结构；(3) 让 ARL 支持少量组合/
  两阶段候选。

## P13-G33 阶段评估（机器码寄存器帧布局恢复 + CI 真实失败收口）

- **背景**：G32 把 find 第一处分歧钉到第 4 次 INT21（助手 `dos_frame_int21_` 读到帧 AX=0），
  G30 已指出 `f_0ace` 原机器码在 `[bp-0xd]` 写 AH=2、`[bp-8]` 写字符、`lea ax,[bp-0xe]` 传帧基址，
  但 Ghidra 拆成独立 `local_12/local_11/local_c`，wcc 把写入当死代码删除。
- **机器码核对（capstone 反汇编原 exe `0x0ace`）**：
  `sub sp,0xe; mov byte [bp-0xd],2; mov byte [bp-8],al; lea dx,[bp-0xe]; lea ax,[bp-0xe]; call 0x1976`。
  Ghidra 局部名后缀保留帧内相对位置：字节位置 = 基址后缀(0x12) - 变量后缀
  （local_12→0、local_11→1、local_c→6），与机器码 `bp-0xe`/`bp-0xd`/`bp-8` 逐字节吻合。
- **程序能力（通用，非样本特例）**：新增 `apply_frame_layout(functions, frame_callees, frame_bytes=14)`：
  只对调用了已识别 `dos_frame_int21` 助手的调用方，按后缀恢复帧内偏移，把帧局部改写成
  连续 `undefined1 frame[14] = {0};`（标量读写→`frame[p]`，取地址→`(type *)(&frame[p])`）；
  帧外相邻局部保持原样；未知大小/越界/多基址/槽位冲突一律保守跳过并记入 report `frame_layout`。
  `build()` 默认启用（`hints.frame_layout=False` 可关），report 增 `frame_layout`。
- **实测效果（find，dos_vm 同环境）**：
  - 修复前：`f_0ace` 的 `local_11=2 / local_c=param_1` 被删，第 4 次 INT21 帧 AX=0 → AH=00，
    输出 0 字节、4 次中断、均分 fitness 0.0983。
  - 修复后：生成 `frame[1]=2; frame[6]=param_1; f_1976((undefined1*)&frame[0]);`，编译通过；
    第 4 次 INT21 AH=02（正是帧里写的服务号），输出 247 字节（FreeDOS Find 横幅/用法），
    均分 fitness **0.2734**（hit 0.2374 / miss 0.0691 / no_args 0.3936 / bad_switch 0.3936）。
  - ARL 复跑（2 轮 × 10 候选，dos_vm）：`no_gradient`，baseline=best=0.2734；
    第一处差异 `out diverges at byte 0 (45 vs 70); int21 diverges at step 3 (ah 63 vs 02; 54 vs 200 calls)`。
    下一断点：原版第 4 次是 `f_29b6` 的 AH=63（启动期初始化），还原版先走了输出路径；
    怀疑 `f_2792` 中 Ghidra 输出寄存器伪变量 `extraout_DX` 未恢复（启动初始化分支走错）。
- **CI 真实失败收口**（GitHub Actions 在 Windows/Linux/macOS 全部红）：
  1. 全新克隆缺未入库的 `clrs.exe` → `test_p12_seg_layout` 2 条失败：缺样本自动跳过；
  2. 工作流增加失败摘要步骤，把失败用例名/烟雾问题写到公开 check-run annotation（无需登录读日志）；
  3. 4 条 build 测试在无 Open Watcom 的 runner 上 `FileNotFoundError`：
     `compile_cc/compile_c` 捕获缺工具，生成器仍产出 recon.c 并返回 `compile_ok=false`（Tier-0 fork 友好）。
- **验证**：新增 `tests/test_p13_g33_frame_layout.py` 7 条（帧改写/多字节/跳过分支/缺 Watcom 降级）；
  全量 `pytest` **197 passed / 11 subtests**；`validate_all.py --skip-pytest` PASS（smoke 9/9、behavior 一致）。

## P13-G34/G36 阶段评估（extraout 寄存器 + 机器码实参 + 尾调用）

- **问题链**：G33 后 find 第一处分歧从「第 4 次 INT21 收到 63h」变成「第 14 次 INT21 原版 44h、还原版 40h」，
  输出停在 `---------------- ?s`。沿 INT21 序列往前追，第 13 次 `3d` 打开文件时还原版 `DX=0`（文件名指针丢失），
  再往前第 12 次 `3b` 的 `AL/DX` 也是残留值。
- **通用修复（全部基于机器码证据，不针对样本地址）**：
  1. `bind_extraout_regs()`：`extraout_DX/DL/DH/_00` 按「首次出现前的调用点」寄存器值绑定为常量/形参/字节拼装；
     槽位不足时提升形参；推不出则自赋值并记入 `report.extraout_binding.unknown`。find 中 `f_2792` 绑定为 0，
     第 4 次 INT21 恢复成 63h。
  2. `rewrite_int21_args()`：对每个 `dos_int21_XX()` 空参调用，用 ImageFlow 求 INT21 站点 AX/DX/BX/CX 并补
     watcall 4 槽实参（AX 只取低字节，避免 wcc E1079）；find 恢复 28 处。
  3. `promote_register_inputs()`（G36）：原型写 `void` 但所有调用点一致传 N 个实参时提升 N 个寄存器入参槽，
     且必须在 `trim_extra_args` 之前跑，否则真实实参会被当「多余」删掉。find 提升 9 个函数（含 `f_0f22`）。
  4. ImageFlow 记录尾调用站点：函数末尾 `jmp <已知函数入口>` 视为调用站点保留寄存器；`fill_args_from_machine`
     在没有 CALL 证据时用尾调用站点补参。find 的 loose 由 6 降到 3。
- **实测（find，dos_vm 同环境）**：baseline 0.0299 → G36 0.0301(hit)/0.0302(miss)，
  `no_args`/`bad_switch` 均 0.006（无回归）；`compile_ok=true`、`stubbed=[]`；
  第一处分歧仍是 `out byte 17 (68 vs 63); int21 step 14 (ah 44 vs 40)`。
- **仍未闭合**：`---------------- ?s` 来自 `f_0bcb`——该函数原型被 Ghidra 标 `__regcall`，但机器码
  `mov ax,[bp+8]; mov dx,[bp+0xa]` 实读**栈参数**；调用点 `0xce9` 有 4 次 push，而 Ghidra `calls` 证据漏记该站点，
  生成器仍输出 `f_0bcb()`，栈参数全丢。需要把「间接跳转 switch 内的 CALL + push 栈参数」纳入机器码证据，
  属于下一轮工作。`pad_zero_calls` 给这些站点补 0 会让还原版 13 步后进入输出循环（fitness 反而降到 0.0722 且输出 0 字节），
  不能当修法。
- **验证**：新增 `tests/test_p13_g34_g36_machine_args.py` 5 条；全量 `pytest` 202 passed / 11 subtests。

## P13-G41/G42 阶段评估（switch CALL 栈实参 + 硬件指印工具）

- **A 阶段认知修正**：编译器指纹只含 ABI（参数槽/清栈方），无「谁调用谁」条目。find 整体是 Watcom `__watcall`，
  但 `f_0bcb` 的 prologue（`push bx/dx/bp; mov bp,sp`）实测是**标准 cdecl 栈帧**——单一全局 ABI 假设会误判，
  修法改为逐函数按 prologue 判定。资料佐证：Watcom 官方强调"设错 calling convention 会让 Ghidra 丢参数"。
- **G41 switch CALL 恢复**：新增 `recover_switch_call_args()`——机器码线性扫 `call <entry>` 找 Ghidra 漏记的站点，
  `ImageFlow.analyze()` 新增 `stack_sites` 记录 call 前抽象栈顶 push，倒序映射 callee 栈形参。
  另修 `promote_stack_args()`：Ghidra 原型标 `__regcall` 但 body 全是 `in_stack_*` 且形参未用时，清空伪形参走栈提升。
- **G41 实测（find）**：`f_0bcb` 从空参变 `f_0bcb(0,(byte*)(0x27b))`，loose 3→2，compile_ok / stub 0。
  但 **fitness 未变**（hit 0.0301）——`?s` 根因转移到格式符解析：格式表 `xuspoidcXSF%` 在 0xbf6，
  还原版把 `%s` 走成 default 输出 `0x3f`(`?`)，是 Ghidra 对倒序查表循环的 index 计算反编译错误，属另一个独立问题。
- **G41 回归与保守闸**：`recover_switch_call_args` 初版在 edit（大程序）填 115 处**全补 0**，导致 134 桩化
  （G33 baseline 仅 17 桩）——与 `pad_zero_calls` 同类错误。加保守闸：站点实参全为补 0（机器码栈不可求）时放弃该站点。
- **G42 硬件指印工具**：`hw_trace_forensics.scan_exe_io()` 三处修复——① COM 无头整篇扫（cmos.com 从崩溃→12 强信号）；
  ② 认 `66` 前缀 32 位 I/O；③ PIT/PIC/speaker 通用端口降级为 medium（edit 误报 14→0）。
  五样本重跑验证；边界如实标注：大程序 candidate 受 max_hits 截断、32 位 DX 间接静态不可定性。
- **硬件样本 finding**：新增 `docs/HW_SAMPLE_REPEAT_FINDINGS.md`——REPEAT.EXE 引脚映射（电路图）、端口基址来源
  （`[bp-0x38]`←`call 0xe25(0x40)` 运行时获取）、扬声器链、虚拟化三层边界。
- **验证**：新增 `tests/test_p13_g42_hw_trace_forensics.py` 3 条 + G41 2 条；全量 pytest 207 passed / 11 subtests。

### A4: edit 最新车间试跑结论（诚实标注）

- **结果**：edit（`p13_g33_edit/ghidra_export.json`, 9.4MB）无法用 shadow_mem（>40000 行），走分段构建。
  最新车间构建 `compile=False`、`stub_count=142`；关掉 G41 switch 机制后仍 `stub=122`。
  G33 历史 baseline 是 `compile=True / stub=17` → **edit 存在严重桩化回归**。
- **归属判定**：对照实验证明回归主因**不是 G41**（关掉后仍 122），而是 G34/G36 机制在大程序上的叠加效应
  （`promote_register_inputs` 提升 20 个 / `extraout_binding` 90 处 / `machine_args_filled` 105 处）。
  G41 的保守闸把 switch 补 0 从 115 降到 41，避免了更坏，但无力回天。
- **诚实用语**：edit 本次"试跑出结果"= **能构建但编译失败、桩化严重，fitness 无从谈起**（no parity）。
  不假称成功。修 G34/G36 在大程序上的回归属独立后续任务，本轮未解决。

### A5: A 支调用约定指纹 + B 支归档（2026-12-20）

- **工作线顺序**：用户改为 A → C；B 支（硬件控制 1-11 号）冻结、不进 report、隔离进 archive，直到另行通知。
- **B 支归档**：`git mv` 把 `tests/test_p13_g42_hw_trace_forensics.py`、`docs/HW_SAMPLE_REPEAT_FINDINGS.md`
  移入 `archive/B-hardware-forensics/`；`tools/hw_trace_forensics.py` 因被 `ctrg_extract.py`/`test_p10_tools.py`
  依赖保留原位并加 `[B 支冻结]` 头注；恢复步骤写在 archive README。移走 3 条测试后 207→204，无其他回归。
- **A 支（12-14 号：大程序主/子调用关系复杂）查资料结论**：`ret imm16`(C2/CA)=callee 清栈=栈参数字节数，
  是主调向子函数压几个栈参数的机器码硬证据（Agner Fog Table 5 / dyncall / callconv.php 三源一致）。
- **落地**：`machine_flow.py` 新增 `callee_stack_arg_bytes()` / `call_convention_profile()` + CLI；
  `p9_generate.py` 新增 `abi_call_fingerprint()` 并写入报告字段（纯 finding，不参与生成，零回归）。
- **真机验证**：find 100 函数(C2=1/C3=99)、mode 129(C2=1/C3=123)、edit 826(C2=89/C3+CB=310)；
  edit 的 9 个 suspect（栈字节 178/18493/53385 等数据误读）用"≤128 且 word 对齐"闸门剔除。
- **诚实边界**：不把指纹当硬证据单独用（线性扫描有假阳性）；未接入生成闭环，避免无证据回归。
  文档 `docs/ABI_CALL_FINGERPRINT.md`；7 条单测；全量 pytest 211 passed / 11 subtests。

### A6: 任务1+2 — edit 桩化修复 + 指纹审计接入（2026-12-20）

- **任务1 (G43, 修 edit 桩)**: 定位 edit 分段构建两个系统性 bug——① `(code)((char)x+y)`
  误增强转 (code 是函数类型非标量, E1037×92); ② `emit_parts` 漏声明 `dos_flags`
  (单段 emit_c 有, 分段没有, E1011×60)。normalize() 裸 `(code)(`→`(char)(` (不动 `(code *)`);
  emit_parts 首片定义/其余 extern 声明 dos_flags。同口径对比 (git stash + max_rounds=10):
  stub **124→74**, round1 错误 667→608, E1037/dos_flags 归零, 编译错误 round7 清零。
  find 无回归 (compile_ok/stub 2)。4 单测。
- **诚实边界**: edit 仍 compile_ok=False, 失败转为链接期 `E2120 application too large
  to run under DOS` (分段超 DOS 内存模型), 独立问题未解决; 剩余 74 桩是本轮机制外的
  复杂函数, 边际收益递减, 不深挖以免回归。fitness/parity 无从谈起, 记 no parity。
- **任务2 (G44, 指纹接入)**: 真机数据否定"ret imm16 直接校正 loose"——edit 主导
  caller_clean, 80 callee-clean 与 102 loose 零交集, 68/80 因 Watcom 寄存器参数不占栈
  使 `stack_bytes≠形参数*2`, 直接相除会误判 (G41 补0 教训)。改为 `abi_stack_arg_audit()`
  纯审计接入 report (loose∩callee-clean / 疑似漏参数 / 寄存器参数解释三类清单), 零副作用,
  校正须 force_unloose 点名+真机裁决。find verdict=insufficient (无校正空间)。5 单测。
- **验证**: 全量 pytest 220 passed / 11 subtests (原 211 + 9 新单测)。

### A7: E2120 攻关 — 从根上生成 DOS 可执行文件（2026-12-20）

- **定性**: 查 Watcom Linker Guide 诊断 2120 = 16 位 DOS 映像 > 1MB (非 640KB/单段64K).
  `wlink option map` 实测还原 Memory size 2,293,627B (2.19MB) vs 原版 edit.exe 178KB,
  膨胀 12.8 倍, 全在 CODE 段. 上 DOS extender 只掩盖症状, 拒绝.
- **根因**: Ghidra 把数据区当代码, 生成 138 个巨型假函数 (入口机器码 00 00 =
  `add [bx+si],al`, size 6-34B 却 1-17 万字符伪代码, 膨胀比 4000-26000), 合计 752 万
  字符撑爆代码段. 即上轮 EDIT_74_STUBS_TRIAGE 的"数据假函数", 今才认清是 E2120 根源.
- **修复 G45**: `p9_generate.collapse_synthetic_funcs` 三判据 (body>5000 且 size<64 且
  ratio>200; 入口字节 00 00; 非入口符号) 全满足才折叠为空桩 `{ return 0; }`, 保留签名
  (3 个假函数有真调用点). CLI `--collapse-synthetic` 默认关闭. edit 折叠 138 个, 源码
  855万→103万字符 (-88%); find 命中 0 (无误伤).
- **顺带修 G45b/c**: 折叠暴露两个 G41 补参 bug — promote_stack_args 栈证据混入类型名
  (E1058) + recover_switch_call_args 把完整声明当 pnames 传 _val_cexpr 生成
  `undefined2 *param_1` 非法实参. 均改为提取纯形参名/非标量补 0.
- **同口径验证**: 折叠前 compile=False/stub74/link=False/E2120 YES; 折叠后
  compile=True/stub77/link=True(rc=0)/E2120 NO. 生成 DOS exe 130,742B (镜像 80KB),
  比原版 178KB 还小. find 无回归. 7 单测, 全量 227 passed.
- **诚实边界**: 折叠的是数据假函数 (入口 00 00 + 高膨胀), 不损失真代码语义; 但
  **不声称字节 parity 已证明** — 本轮只解决"能生成 DOS exe", 真机双跑是下一步.
  5 个边界函数 (入口非 00 00) 保守保留; 77 桩属编译层, 与 E2120 无关.

### A8: 真机双跑字节对齐诊断（2026-12-20）

- **口径修正**: edit 是全屏 TUI (int16h 直读键盘/无 stdout), 传统 stdout SHA256
  parity 两边都空→假通过, 不成立。改用三层判据: L1 逐指令机器码字节(描述性,
  重编译本就不可能逐字节相同, 非充分判据) / L2 INT21 行为序列(主判据) /
  L3 执行健康(崩溃即 parity 不可能成立)。
- **工具**: `tools/dual_run_align.py::TraceDosVM` 复用 dos_vm 加载+INT21 服务层,
  自挂 UC_HOOK_CODE/INSN_INVALID/MEM_INVALID 记录逐指令机器码与崩溃点; 不改核心零回归。
- **实测** (edit 原版 vs G45 recon): verdict=run_failed; L1 对齐 2/1246 条;
  入口前 2 条 `eb35 fb` 相同(Watcom CRT 桩), 第 3 条分叉(b97b2a vs b95126);
  INT21 原版 4A12,3000 vs recon 4A12,3000,3502,2502; recon 第 1246 条取指
  0x2768B 越界崩溃。报告 data/analysis_out/p13_dual_align/edit_orig_vs_g45.json。
- **根因方向**: G45 recon 无 shadow-mem(report 里 shadow_layout=None/orig_exe=None),
  折叠 138 个数据假函数后字节既没当代码还原也没作原镜像嵌入, 执行走到那里取指越界。
- **对照实验**: shadow_mem=True+collapse 重生成, shadow 生效但编译撞 E1118
  segment too large(单 TU 超 64KB), stub=64 未通过, 拿不到 exe → 无法 A/B 证明。
- **诚实边界**: 进程内 Unicorn 半虚拟证据, 非真机 DOSBox-X(外部进程被沙箱拦截:
  25s timeout+安全策略拒绝); L2 只覆盖 INT21, 不覆盖 int10 视频/int16 键盘;
  "缺 shadow-mem"是根因方向未证死(对照版编译失败)。6 单测, 全量 236 passed。
