# 版本运行台账（VERSION_RUNLOG）

> 目的：记录每版程序**能不能跑**、跑多远、踩了什么坑、对应哪个 gap。
> recon C / new.exe 是内部中间产物，不入库；本台账和样本 exe、finding 才是交付资产。
> 所有检查点均为本地提交，未推送。

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| `04d4b91` | P13-step1 (G23b) 修 4 类伪代码语法 | 5 样本函数体编译存活率 90–96% → 99–100% | Ghidra `undefined`/`CONCAT` 等惯用法需先净化再翻译 |
| `acbfe22` | P13-step2 (G20) 机器码级 INT21 语义恢复 | 5 样本导出 0 失败；`dos_int21` 增补 attributed/uncovered | 函数归属与终止 INT21 重叠导致误切，转 G30 |
| `e380957` | P13-step3 (G30) 修函数误切/伪代码丢块 | 5 样本 Ghidra 导出 0 失败；UNC 覆盖缺口显式标记 | 仍有 Watcom 跳表 “Too many branches”，转 G21 |
| `65096b5` | P13-step4 (G23) 影子 DGROUP + 无 CRT 启动桩 | find shadow recon 运行 68,802 条指令后崩溃；其余 4 样本 300k 预算内无低区写 | 崩溃根因是段 0 large-model far 指针破坏；INT21 占位仍空转，转 G20/G21 |
| `617d8de` | P13-step5 (G21) Watcom 跳表/字符 switch | 5 样本 7 处 `switch_recovery` 全 ok；find recon 推进到 196,167 条指令；新崩溃在 `f_0b01` 寄存器参数语义 | 越过跳表点；根因归 `mark_loose` ABI 丢失（P2/G20） |
| P0 检查点 | 仓库可运行 + 跨平台冒烟 | `pytest` 基线 114 passed；`tools/smoke_all.py` 9/9 样本通过（无 CPU 错、无低区写） | 补 Quickstart/requirements/许可证声明；跨平台路径修复；进入 P1 |
| P1 检查点 | QAS-H 用户定向双跑 | 全量 128 passed；前端 build 通过；双跑 stub 测试覆盖 | 本机 DOSBox-X 实跑受沙箱限制，记录为 gap |
| P2 检查点 | G20 ABI / G22 / G25 / mode 符号 | 全量 131 passed；find 1,000,000 指令无错误；5 样本 300k 无错误；edit new.exe 30KB；mode stub 0 | INT21 仍占位、recon 0 次中断；行为等价留待下一轮 |

## 冒烟样本的当日实测（30,000 指令预算）

| 样本 | done | 指令数 | 低区写 |
|---|---|---:|---:|
| `samples/oss/edit/bin/edit.exe` | `int21_63` | 6,479 | 0 |
| `samples/oss/edit/bin_extract/bin/edit.exe` | `limit` | 30,000 | 0 |
| `samples/oss/edlin/bin/edlin.exe` | `int21_63` | 18,332 | 0 |
| `samples/oss/find/bin/find.exe` | `int21_63` | 11,158 | 0 |
| `samples/oss/find/src/src/find.exe` | `int21_63` | 11,158 | 0 |
| `samples/oss/mem/bin/mem.exe` | `limit` | 30,000 | 0 |
| `samples/oss/mode/bin/mode.exe` | `int21_02` | 1,447 | 0 |
| `samples/oss/mouse/src/com2exe.exe` | `int21_02` | 10 | 0 |
| `samples/oss/xcopy/bin/xcopy.exe` | `limit` | 30,000 | 0 |

`done=int21_xx` 表示停在尚未实现的 DOS 服务；`done=limit` 表示预算内无异常。
这只是 clone/fork 的 Tier-0 门槛，不等于行为 parity。

## P2 追加检查点（本地，未推送）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P2-G27 | 真实 INT21 thunk 恢复 | find recon `ah_set 31/40`；emu_probe 首次中断 `AX=0x4A4F`（AH=4A 与原 exe 一致）、`low_writes=0`；`--dos-services` 200k 指令/65 次中断无错误；全量 135 passed；smoke 9/9 | Ghidra 折叠 AH，只能按 `int21_static` 次序映射；9 处无 AH；深跑出现 DS=2 段污染，下一步修 `unaff_DS` |

| P2-G27b | 同阶段迭代：消除函数指针跳飞 + 跳板别名 | find `ah_set 35/40, unmapped 0`；500k 指令 `error=None / low_writes=0 / DS=0x822`；65 次真实 INT21 | 剩余 5 处静态 AH=None；recon 反复 AH=01 读入，无输出/退出，下一步处理寄存器 ABI 与流模型 |

| P2-G22b | 字符串 xref 扩到 LEA/指针表 | mem 4 串(+2 表)、mode 5 串(+4)、xcopy 5 串(+2)；find 仍 3 串；新增 1 条单测 | LEA 在样本中未命中；表间接证据用 kind 标注，避免当作直接引用 |

| P1-emu | DOSBox-X 缺失时探针降级 | 全量 137 passed（新增 2 条 P1 降级路径单测）；smoke 9/9 | 端到端 run_probe 仍被沙箱策略拦截（SIGTERM），只以 mock 单测覆盖；不等价 DOSBox-X parity |

| P2-G27c | AH 显式覆盖（findfirst/findnext） | find recon `ah_set 37/40`；1M 指令 `error=None / low_writes=0 / DS=0x822`；AH=4E 55 次 + 30 10 次；全量 138 passed | AH=4E 返回“无匹配”后仍循环，寄存器 ABI/AX:DX 残留；推断值放在可审计 JSON，默认不启用 |

## P1 追加检查点（本地，未推送）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P1-dosvm | 进程内 DOS 虚拟机实现无外部进程的双跑 | `tests/test_p1b_dos_vm.py` 8 条 + `test_p1_probe_qash.py` 8 条；全量 147 passed；smoke 9/9；find 四场景与 edlin 一场景对 DOSBox-X 证据字节/SHA256/退出码 5/5 全等；find 原 exe 对自身 `engine=dos_vm parity=True`；对当前 recon `parity=False`（orig exit0/57B vs recon limit/26B）；外部 DOSBox-X dummy SDL 无头试跑 1 次 hit 输出一致但沙箱仍拦截外部进程 | VM 无 TUI BIOS/端口与真实时钟；mem/mode 被 int12/int2f 截停、xcopy 未校准；下一步修 find recon 启动/返回值语义使双跑转 True，并在非受限环境以 `--engine dosbox-x` 复跑 |

## P13-G28 检查点（编译器指纹 + 机器码证据恢复，本地未推送）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-G28 | 建立编译器指纹规则库 + 自动识别 | `configs/compiler_fingerprints.json`（12 类编译器，规则源自 Detect It Easy `.sg` / ReverseEngineering.wiki / Watcom ABI 实战）；`tools/compiler_fingerprint.py` 按入口字节/横幅/结构证据打分，两类独立证据才判高置信；6 个 OSS 样本全部 high 识别为 Watcom 16 位，手写汇编 hello/multiseg 正确判 unknown；`tests/test_p13_g28_fingerprint.py` 12 条 | 修正 `entry_offset` 误读 MZ 头（原把 `e_lfarlc` 当 `e_cs`）的 bug；单一字符串只算 medium，不强加 ABI |
| P13-G28a | 识别结果接入生成流程，去掉硬编码 cspec | `backend/ghidra_runner.py` 改为先识别再决定是否 `ensure_watcom_regcall`，非 Watcom/证据不足跳过；指纹结论与逐条命中证据写入导出 JSON 与 report；重跑 Ghidra 自动触发 Watcom 校准 | 老导出无指纹字段时 report 标 `not_available`，不阻断 |
| P13-G28b | 机器码证据恢复被 Ghidra 折叠的实参 | ExportFunctions.java 为每个函数导出 CALL 前寄存器写入 + 连续 PUSH 栈参；生成器 `recover_args_from_machine`（寄存器槽映射）与 `promote_stack_args`（栈参数提升为形参 + 类型推断）按指纹 ABI 恢复；find recon `machine_recovered=4 / stack_recovered=14`，`f_0aea` 从 `long f_0aea()` 恢复为带参并补出 `f_0aea(param_2)`，loose 24→22；全量 pytest 158→159 passed | **未闭合 gap**：find recon 四场景仍 0 输出、parity=False。f_0bab（cdecl 变参 printf 包装）虽补出 `(byte*)0x87` 实参，但因其 body 有 `E1151/E1176` 被桩化；更深处是多个既有参数不匹配累积，非单条修复可解 |

**本阶段结论（大白话）**：用户要的"先认出是谁编译的、再按真实机器码对照、减少降级"已经落地成程序能力——编译器指纹有了一本书（12 类）、识别有据可查（每条命中给出字节位置和原文）、不再默认所有 exe 都是 Watcom。find 少丢了 18 处参数，但还没到"输出正确"；差的那一截是变参函数栈上传参的完整语义恢复，留作下一步。

## P13-G30 检查点（本地，未推送）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-G30 | 零实参调用补齐（受 ARL 旋钮约束） | `pad_missing_args(..., allow_zero_arg=force_unloose)`；`force_unloose:f_1b92` 时 `f_1b92()` → `f_1b92(0,0)` 并避免 `f(,0)` 语法错；无旋钮基线保持 0.1625；全量 175 passed | 全局盲补曾让基线变死循环，已限定白名单；ARL 复跑仍 no_gradient |
| P13-G30a | find 零输出断链定位 | 指令/INT21 轨迹确认 CRT init 链通；`f_1b92` loose → `argc=0` → no-string 分支；恢复后 `f_17eb` 死循环；`f_0ace` 寄存器帧写被 wcc 当死代码删除 | 下一步从机器码恢复帧内字节偏移并生成显式帧结构；不是继续猜函数特例 |

**大白话**：这轮把 find 为什么"什么都不打印"往前查了一大截：启动流程其实跑到了，问题是命令行参数个数在半路变成了 0，程序以为用户没给搜索词；把参数恢复后又在另一个函数里绕圈。还发现一个更底层的原因：老程序把中断参数直接写在内存帧的固定位置，翻译成 C 后被编译器当成没用的赋值删掉了。修复这个要恢复"帧里第几个字节是什么"，是下一步的主攻点。

## P13-G31 检查点（发布分支 + 一键验证 + 跨系统矩阵，已推送分支）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-G31 | 分支发布与验证完善 | `tools/validate_all.py` 一键 pytest+smoke+DOS-VM 行为基线+工具探测；CI 3 OS × 3 Python；`docs/VALIDATION.md`；本地 Win11 ARM64 py3.13：180 passed / 11 subtests、smoke 9/9、find hit 57B sha256 `f0e90f3a…`；推送 `feat/p13-semantic-recovery` 未合并 main | Linux/macOS 由 Actions 首次实跑；下一步：ARL 多操作种类 + first-divergence 细尺 + find/edit 试跑 |

**大白话**：这次把当前成果放上 GitHub 的一个独立分支，别人可以照着说明 clone、fork、跑一键验证；同时给循环“多几只手”、把打分尺子“刻细”是接下来的活。

## P13-G32 检查点（多几只手 + 细尺 + find/edit 试跑）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-G32a | 循环新增修复动作 | `build(hints)` 新增 `pad_zero_calls` / `zero_init_locals` / `volatile_locals` / 结构类 `prune` / `drop_data_funcs` / `entry_from_jmp` / `main_entry` / `prune_root`；report 增 `frame_functions` 与 `applied_hints` 新键；`tests/test_p13_g32_arl_ext.py` 10 条 | 全量 189 passed / 11 subtests；`validate_all --skip-pytest` PASS |
| P13-G32b | 细尺：第一处差异 | `first_diff`（输出字节位置/字节值/长度差）+ `trace_signature`/`first_seq_diff`/`trace_similarity`（INT21 AH 序列公共前缀，带轨迹时 value 含 0.30 权重）+ `divergence_text`/`diff_summary` 写入 trail；`rerun_parity.int21_seq_from_trace` 解析 DOSBox-X 日志，`_run_one` 透传 intrs | find baseline：`out diverges at byte 0 (57 vs 0); int21 diverges at step 3 (ah 63 vs 00; 54 vs 4 calls)`；第 4 次 INT21 来自 `dos_frame_int21_`（cs:ip 0xb63:0x12b，帧 AX=0） |
| P13-G32c | find 试跑（最新 ARL，dos_vm） | 3 轮 × 12 候选：verdict `no_gradient`，baseline=best=0.0983；`unloose:f_1b92` 0.0107（3 次中断后长循环）、`unloose+unstub` 未改善；volatile/zerolocals/padzero/prune/entryjmp 单步均不改变 fitness | 断点在寄存器帧字节布局，非单步动作可及；下一步做机器码帧布局模型 |
| P13-G32d | edit 试跑（最新车间） | 重导出 Ghidra（Watcom high / 826 函数 / 1070 调用证据）；`seg_layout+main_entry+prune+drop_data_funcs` 构建 compile_ok / 4 分片 / 150 函数 / 17 桩 / 45 loose / stack_recovered=33 / new.exe 27,446B；行为：原版 int10 停住 9672 指令、序列 `4a 30 4a 63 4a 4a 38`，重建版 exit0 1438 指令、序列 `4a 30 35 25 25 4c`；第一处差异 `int21 step 2 (4a vs 35; 7 vs 6 calls)`；ARL 2×6：baseline 0.6357，`no_gradient`（unstub 单函数编译失败→0） | 新增 `configs/arl_scenarios_edit.json` 与 ARL CLI 结构参数；edit 与 find 一样卡在启动段语义恢复 |

**大白话**：这轮给循环加了几种新的“修理动作”（补零实参调用、局部清零、保住寄存器帧写入、整程序裁剪/丢数据段假函数/入口跟随跳转），并把打分的尺子刻细了——不光看输出一不一样，还能说出“第一个不一样的字节在第几位、第几步中断开始分岔”。随后拿最新车间把 find 和 edit 都试跑了一遍：find 的第一次分岔点被钉死在第 3 步中断（该调 63h 却打成 0，发生在寄存器帧助手内，根子是帧内字节偏移没还原）；edit 也能编译运行，第一次分岔在第 2 步中断。两者目前都还是“没有梯度”，下一步得把“机器码帧布局”做成真正的修复动作。

## P13-G33 检查点（机器码寄存器帧布局 + CI 失败收口）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-G33a | 寄存器帧显式字节布局 | capstone 反汇编 find `0x0ace` 核对 `bp-0xd/bp-8/bp-0xe`；`apply_frame_layout` 按 `local_XX` 后缀恢复偏移（base 0x12: local_12→0 / local_11→1 / local_c→6），生成 `undefined1 frame[14]={0}`；report 增 `frame_layout`；`tests/test_p13_g33_frame_layout.py` 7 条 | 帧内写入不再被 wcc 删除；未知大小/越界/多基址保守跳过 |
| P13-G33b | find 修复前后双跑 | 修复前 0 字节 / 4 次 INT21（第4次 AH=00）/ fitness 0.0983；修复后第4次 AH=02、输出 247B、fitness 0.2734（hit 0.2374 / miss 0.0691 / no_args+bad_switch 0.3936）；ARL 2×10 仍 `no_gradient` baseline=best=0.2734 | 第一处差异变为 `int21 step 3 (ah 63 vs 02; 54 vs 200 calls)`；原版第4次是 f_29b6(AH=63) 启动初始化，疑似 f_2792 的 `extraout_DX` 输出寄存器未恢复；下一步做寄存器输出恢复/启动 init 顺序 |
| P13-G33c | CI 全红收口 | 全新克隆缺 clrs → 2 条跳过；失败摘要写 check-run annotation；`compile_cc/compile_c` 缺 wcc 不抛异常、build 返回 compile_ok=false | 本地全量 197 passed / 11 subtests；validate_all --skip-pytest PASS；修复提交后待 3 OS CI 复验 |

**大白话**：这一轮把上轮钉死的“帧里第几个字节”真的补上了：原来老程序往内存帧的固定位置塞了“服务号 2”和“字符”，翻译成 C 后被编译器当成没用的赋值删掉，所以调 DOS 时读到 0。现在按机器码里的相对位置改成一个连续的小数组，编译器不敢再删。find 从“一个字节都不输出”变成能打印横幅和用法说明，得分从 0.098 升到 0.273。下一次分岔也看清了：原版启动时先调了个 63h 的初始化，还原版漏了它，接下来去补这种“函数输出寄存器”的恢复。另外把 GitHub CI 为啥全红也查清修好了：一是全新仓库缺本地样本，二是有几处测试假设机器上装了 Watcom 编译器；现在没装工具也能跑完验证。

## P13-G34/G36 检查点（机器码实参恢复 + 尾调用 + 寄存器输入提升，未达 parity）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-G34a | extraout 寄存器绑定 | `bind_extraout_regs` 绑定 18 处 / 提升 1 个形参 / 2 处记 unknown；find 第 4 次 INT21 恢复 63h | `f_2919` 的 `extraout_DX` 仍不可判定（self/0） |
| P13-G34b | INT21 实参恢复 | `rewrite_int21_args` 恢复 28 处；AX 低字节强转修复 wcc E1079；`f_1c8a` 的 3d 调用正确传入 `param_1` 文件名指针 | `f_0f22` 因 0 形参无法表达槽参数，交给 G36 |
| P13-G36a | 寄存器输入提升 | `promote_register_inputs` 提升 9 个函数；必须早于 `trim_extra_args`；report 增 `register_inputs` | `f_0f22` 的 3b 调用生成 `dos_int21_3b((mach_in_1&0xff),mach_in_1)` |
| P13-G36b | 尾调用站点 | `ImageFlow.known_entries` + `tails`；`fill_args_from_machine` 用尾调用站点补参；loose 6→3 | `f_0bcb`/`f_1de3`/`f_2258` 仍 loose |
| P13-G36c | find 双跑 | hit 0.0301 / miss 0.0302（baseline 0.0299/0.0301）；no_args/bad_switch 0.006 无回归；compile_ok / stubbed=[]；202 passed | 第一处分歧 `out byte 17 (68 vs 63); int21 step 14 (ah 44 vs 40)`；`?s` 根因是 `f_0bcb` 栈参数丢失 |

**大白话**：这轮又给车间加了两只手：一是把“调用之后留在寄存器里的值”按机器码绑回 C 变量（find 启动时的 63h 初始化因此回来了）；
二是把“明明传了参数却被写成 `void` 的函数”按调用点证据恢复成形参，还认出了函数末尾的“尾跳”其实是一次调用。
尺子上的第一处分歧往前推到了第 14 步中断，输出从横幅走到了 `---------------- ?s`。剩下的 `?s` 不是瞎猜：
老程序有个函数用的是**栈上参数**，而 Ghidra 把那次调用漏记了，我们的生成器就按空参调用发出去，格式解析因此拿不到字符串。
下一轮要让车间也能看见“switch 跳转表里藏着的 CALL 和它压栈的参数”。得分只涨了一点点（0.0299→0.0301），没有假称已对齐。

## P13-G41/G42 检查点（switch CALL 栈实参 + 硬件指印，find ?s 未闭合）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-G41a | 认知修正 | 编译器指纹库无"谁调用谁"条目；f_0bcb prologue 实测 cdecl 栈帧而非 Watcom register call | 逐函数按 prologue 判定，不靠全局 ABI |
| P13-G41b | switch CALL 恢复 | `recover_switch_call_args` + `stack_sites`；find f_0bcb 补 `0,0x27b`，loose 3→2，compile/stub 0 | fitness 未变 0.0301；`?s` 根因转移到格式符 index 反编译错误 |
| P13-G41c | 回归保守闸 | 初版 edit 填 115 处全 0→134 桩化（G33 baseline 17）；加闸跳过无证据站点 | 待 edit 重跑确认桩化回落 |
| P13-G42 | 硬件指印工具 | COM 支持/32位前缀/通用端口降级三修；cmos.com 12 强信号、edit 误报 14→0；3+2 单测、207 passed | 32 位 DX 间接与大程序截断写入 boundary |
| P13-HW | 硬件样本 finding | REPEAT.EXE 电路图引脚映射 + 端口基址运行时获取 + 三层虚拟化边界，归档 HW_SAMPLE_REPEAT_FINDINGS.md | dos_vm 无端口拦截，虚拟并口 parity 未实现(no_gradient) |

**大白话**：这轮先纠正了一个想法——光看编译器认不出"谁调用谁"，得看每个函数开头怎么摆栈。
find 里那个丢参数的函数据此补上了真参数，可得分没动：`?s` 的毛病换了个地方，在格式符解析那张表上，是反编译器把查表方向算错了，另算一个问题。
同时把认硬件的工具修好了：老式 COM 程序不再崩、新式 32 位指令能认、读时钟不再被当硬件证据（编辑器误报从 14 降到 0）。
还把 REPEAT 的电路引脚、端口从哪来都记成了文档。硬件真机验证这块如实说：现有模拟器不看端口，得先给它加这能力，本次没做到能跑。

| P13-G41d | edit 试跑(no parity) | 最新车间分段构建 edit：compile=False/stub=142；关 G41 后仍 122；G33 baseline 17 | edit 回归主因是 G34/G36 大程序叠加效应，非 G41；fitness 无从谈起，如实记 no parity |

**大白话**：edit 用最新车间跑出来的结果不好——编译不过、一百多个函数被换成空壳。查了一下，不是这轮新加的毛病造成的，
是前几轮的机制在大程序上叠出来的（这些机制在 find 上好用，换个大程序就不行）。这轮没修它，如实记下来。

## P13-A / 工作线整理（2026-12-20）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| P13-A | 调用约定机器码指纹 | 查资料(Agner Fog Table5/dyncall)：`ret imm16`(C2)=callee 清栈=子函数栈参数字节数。落地 `machine_flow.call_convention_profile` + CLI + 报告字段 `abi_call_fingerprint`；7 单测、find/edit/mode 真机跑通；全量 211 passed | 大程序主/子关系添一只旁证手；暂未接入生成闭环(避免无证据回归) |
| 工作线-B | 硬件支归档 | 用户指令"B 支不推进不进 report，隔离进 archive"：G42 测试+REPEAT finding 用 git mv 移入 `archive/B-hardware-forensics/`；共享工具 `hw_trace_forensics.py` 保留原位并标注冻结(被 ctrg_extract/test_p10 依赖)；全量 204→211 passed 无回归 | 恢复方法见 archive README；冻结期内不改 B 支 |

**大白话**：按新顺序先整理工作线。B 支（认硬件那摊）按用户要求封存了，专属文档和测试搬进 archive，
公共工具因为别人还要用就留在原地、只贴了"冻结"标签——没删代码，随时能恢复。
A 支（大程序里主函数怎么调一堆子函数）查了资料，找到一个硬指纹：函数结尾的 `ret 数字` 里的数字，
就是被调函数帮主调清掉的栈字节数，直接等于这个子函数有几个栈参数。做成了一把可运行的尺子，
在 find/edit/mode 上都跑通了，还写了报告字段和 7 条测试。edit 里 9 个明显是噪声的数字（动辄上万字节）
被合理性闸门剔掉了，没当真。这轮只加证据、没动生成逻辑，所以不会把已有的还原结果改坏。

## P13-G43/G44 — 任务1+2（2026-12-20）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G43 | edit 分段桩化修复 | `(code)(`→`(char)(` (E1037×92) + emit_parts 补 dos_flags (E1011×60); 同口径 stub 124→74, round1 667→608, E1037/dos_flags=0; find 无回归; 4 单测 | edit 仍 False, 失败转为链接 E2120 (超 DOS 内存), 独立边界; 剩 74 桩不深挖 |
| G44 | ret imm16 审计接入 | 真机否定直接校正 loose (零交集 + 68/80 寄存器参数不占栈); abi_stack_arg_audit 纯审计字段, 零副作用; find verdict=insufficient; 5 单测 | 校正须 force_unloose + 真机双跑裁决; 全量 220 passed |

大白话: 修 edit 找到两个真 bug——Ghidra 把字节写入错写成 `(code)` 强转 (code 是函数类型,
编译不认), 还有分段构建时漏声明了一个全局标志变量。两处都是通用修法, 同口径对比桩数
从 124 降到 74, 编译错误清零。但 edit 最后还是没编成——现在的坎是链接时程序太大,
DOS 装不下, 这是另一码事, 没动。任务2 原本想用 ret imm16 直接校正参数, 查数据发现
行不通 (证据和 loose 函数完全不搭, 硬做会误判), 就改成只把证据整理成审计清单写进
报告, 不自动改参数——要改也得闭环点名并用真机双跑裁决。全量测试 220 全过。

## P13-G45 — E2120 攻关：根治 DOS 映像膨胀（2026-12-20）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G45 | 数据假函数折叠 | wlink map 实测 2.19MB vs 原版 178KB; 根因 138 个入口 00 00 的巨型假函数 (752万字符); collapse_synthetic_funcs 三判据折叠为空桩; 源码-88%; 同口径 compile False→True, link False→True, exe 130KB | 真机双跑 parity 未验证 (下一步); 5 边界函数保守保留 |
| G45b/c | G41 补参 bug | 折叠暴露: 栈证据混入类型名 E1058 + 完整声明当 pnames 生成 `undefined2 *param_1`; 改为提取纯形参名/非标量补 0 | round1 错误 1031→414, 编译清零 |

大白话: E2120 不是"程序真的太大", 是 Ghidra 把数据当代码反编译, 造出 138 个巨型假函数
(每个入口都是数据字节 00 00, 却生成十几万字符伪代码), 把代码撑到 2.19MB——原版才 178KB。
上 DOS extender 是掩盖问题, 编出来还是垃圾, 没做。改用机器码证据 (入口 00 00 + 膨胀比>200)
把这些假函数折成空桩, 源码砍掉 88%, 生成的 exe 只有 127KB。中间还顺手修了两个被大函数体
掩盖的补参 bug。同口径对比: 折叠前链接失败报 E2120, 折叠后链接成功、生成 DOS exe。
诚实话: 这只证明"能生成 exe", 原版和还原版字节对字节一样(真机双跑)还没验证, 是下一步。

## P13-G46 — 真机双跑字节对齐诊断（2026-12-20）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G46 | 逐指令字节对齐工具 | dual_run_align.py (TraceDosVM + UC_HOOK_CODE/INSN_INVALID/MEM_INVALID); edit 原版 vs G45 recon: verdict=run_failed, 对齐 2/1246 条, L1 字节 diverged/L2 INT21 diverged/L3 recon_crashed; recon 1246 条取指 0x2768B 越界 | 根因方向: G45 无 shadow-mem, 折叠数据未按原镜像嵌入; 6 单测, 全量 236 passed |
| G46-对照 | shadow-mem A/B | shadow_mem=True+collapse 重生成: shadow 生效但编译撞 E1118 segment too large, 单 TU 超 64KB, stub=64 未通过, 拿不到 exe | "开 shadow-mem 就能对齐"不成立; 需先修 shadow+分片兼容 |

大白话: 真机双跑做起来了, 但 recon 一跑就崩。edit 是全屏编辑器, 没有 stdout 可比对,
所以改用更底层办法: 两个 exe 在 8086 模拟器里一条指令一条指令对齐。入口前两条机器码
完全一样, 第 3 条就开始不一样, 到 1246 条 recon 跳进数据区取指越界崩了。传统"输出
字节一样"的 parity 在这连判都没法判——程序根本没跑完。试了开 shadow-mem 想让数据
按原样嵌进去, 结果编译又超段了, 拿不到 exe 对照。诚实话: 这是进程内模拟器证据,
不是真机 DOSBox-X(被沙箱拦了); 崩溃是硬事实, 但"缺 shadow-mem"只是根因方向还没证死。
文档 docs/DUAL_RUN_BYTE_ALIGN.md。

## P13-G47 — 影子 DGROUP × 分片编译（shadow-mem 兼容 edit 大样本，2026-12-20）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G47 | shadow-mem + 分片编译 | emit_parts 支持 shadow 别名宏/reloc/零初始化; build 大样本 shadow 走分片; far-code 启动桩 (para BEGDATA SHADOW→DGROUP:0000, far entry_, _big_code_); link_shadow_objs 自动补桩 (clibm); edit: compile_ok=True 19 片 stub=76 asm/link ok exe 129,154B | shadow 版 exe 可用; 4 单测, 全量 240 passed |
| G47-A/B | shadow 对照双跑 | 5000→30000 指令: G45 无 shadow 第 1246 条取指 0x2768B 崩; G47 shadow 不崩, 13590 条启动(BSS清零)→entry_, 带 real_int21 发 INT21 [4AA8,3000] vs orig [4A12,3000,...], 30000 条上限仍 both_running | 根因方向获支持; 新障碍: DS=PSP 语义/Ghidra far 回调指针 2 字节截断 (36382 条跳 0:2B60) |

大白话: 上次卡在"开 shadow 就编译超段、拿不到 exe"。这次让 shadow 大样本走分片,
但模型从 large 换成 medium(far code + near data): large 会把数据指针也变 far, 启动代码
直接跑飞; medium 代码分多段能装下, 数据还是 2 字节 near, 和影子 DGROUP 偏移对得上。
又踩了两个 wlink 坑: clib 的 _NULL 会抢 DGROUP 头部, 代码段非对齐结尾会让 DGROUP 有 4
字节组偏移 —— 用 para + BEGDATA + 首目标文件放 SHADOW, map 实测落 DGROUP:0000。
A/B 结果: 无 shadow 版 1246 条就崩; shadow 版 30000 条不崩, 进到 entry_ 并真的发出
INT21(4A/30, AH 与原版一致), 原根因方向被证实。诚实话: 还没对齐 —— recon 入口 DS 被
设成 DGROUP 而原版用 PSP(4AA8 vs 4A12), 以及退出回调 far 指针被 Ghidra 当 2 字节 int 再
转 far 指针导致跳到 0000:2B60 执行全 0; 这是 recon C 近似边界, 不是 shadow 问题。
文档 docs/G47_SHADOW_CHUNKED.md。

## P13-G49 — 混合寄存器+栈参数恢复（f_317f/f_3069，2026-12-21）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G49-param | 混合栈参数恢复 | promote_mixed_stack_args: 机器码压栈证据符号执行, 提升 f_3069(+3)/f_317f(+4)/f_30d7(+1) 尾随形参并补 4 个调用点实参; f_317f 实参如 `param_6=(*(u16*)0x770f)`, 段常量渲染 dgroup_seg | 位置 bug: callee body 重写后 `sp["rp"]` 失效, 实参插错调用 → 已修 (先插实参后重写 body) |
| G49-decl | 栈变量声明解析 | `_MIXED_DECL_RE` 旧贪婪匹配把 `int aiStack_14[2]` 拆成类型 `int aiStack`/名 `_14`, bp_map 负偏移全丢 → `lea dx,[bp-0x12]` 解析成 None | 类型 token 收紧, 栈变量名整体匹配; 4 单测 |
| G49-global | 影子全局宽度 + uRam 别名 | 机器码 `_machine_dgroup_widths`: `mov bx,word ptr[0x7711]` → g_7711/7713 word (原误判 long); uRam0003b1f4 线性地址别名到 SHADOW:0x8c64 (原是独立 unsigned char); 相邻写 long 判据用"高字无独立 DAT 名"区分 0x8c38(long) vs 0x7711/7713(两个 word) | 段常量 0x2259(run_seg) 与 0x3259(ghidra 坐标) 都绑 dgroup_seg, 重写 63→67 |
| G49-A/B | 重建 + 双跑 | 重建 compile_ok=True 21 片 stub=88(原 89); f_317f 不再被桩化 (E1176 由 cast_pointer_args 闭合); A/B: recon INT21 从 [4A12,3000,4800] 变为 [4A12,3000] —— 错误的 4800 分支消失, f_4211 拿到合理分配长度 ax=0x000a | 仍未对齐: recon 在第 3 条 INT21 前卡住 (f_60e0 后无新函数/无中断, 到 insn_limit); 原版此时已发 4A12/6300/4A7B; 更深一层 gap |

大白话: 上轮找到根因是 f_317f/f_3069 这类函数"参数只认了一半"——Ghidra 只写了 CPU 寄存器里的
前 4 个参数, 塞在内存栈上的后几个参数变成没初始化的变量, 算出来的长度/指针是垃圾,
最后走了错误的 4800 分支。这轮从原程序机器码里把压栈的实参一个个读出来补回去。中间踩了
三个坑: 一是补参把实参插到了错误的函数调用上 (函数体被改写后行号变了); 二是解析栈变量声明
时正则太贪心, 把 `aiStack_14` 拆成两半, 地址映射全丢; 三是全局变量宽度判错 (g_7711 被当成
4 字节, 实际读的是 2 字节)。三个都修了。结果: f_317f 不再被编译器降级成空桩, 错误的 4800
分支消失了, 分配函数终于拿到合理长度。诚实话: 还没对齐——recon 到第三个系统服务调用之前
就卡住不动了, 原版这时已经往下跑了好几步。这是比"漏参数"更深一层的语义问题, 留下一轮。
证据等级: 进程内 Unicorn 半虚拟, 非真机 DOSBox-X。4 个单测 + 全量测试通过。

## P13-G50 — 桩化根因清理：前缀 CALL / 栈变量指针类型（2026-12-21）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G50-prefix | 带指令前缀的 CALL 识别 | `machine_flow._norm_mnemonic` 剥离 notrack/rep/lock/bnd 前缀; f_4225 内 `3e e8`(notrack call f_42f0) 从"漏判站点"变为可识别, regs_at_call 不再返回 None | fill_args_from_machine 补上该调用点 3 参 → f_42f0 不再被 mark_loose 降级 (少数坏调用点拖累全局) |
| G50-type | 栈变量指针类型修正 | `fix_stack_var_pointer_types`: 被 `*var` 解引用的标量栈变量升级为指针声明; f_f39e 的 `uStack0004`(Ghidra 误标 undefined1)→`undefined1 *`, 消除 E1029 | f_f39e 从空桩恢复为完整函数 (内存分配/系统服务分发核心); 桩数 87→82 |
| G50-A/B | 重建 + 双跑 | compile_ok, 21 片, stub=82; f_f39e/f_42f0 均不再桩化; A/B recon INT21 仍 [4A12,3000] | 进步但未对齐: f_f39e 已真实执行 (进 f_9ede/f_012f/f_2275), 但仍卡在第 3 条 INT21 前 |

大白话: 上一轮卡住的直接原因又往下挖了两层。第一层: 有段机器码是 `notrack call`
(带 0x3e 前缀), 我们的分析器没认出它是"调用", 导致那处调用的参数没补上, 一个坏调用
点把整个 f_42f0 函数拖累成"无参数版", 真正需要的参数全丢了。第二层: f_f39e 这个
内存分配的核心函数, 因为一个变量被 Ghidra 标错了类型 (标成数字, 其实是指针), 编译
不过被降级成空桩——分配直接失效。两个都按通用规则修了: 前缀指令去前缀再判断;
被当指针用的变量就升级成指针声明。结果: 桩数从 87 降到 82, 这两个函数都活过来了,
f_f39e 真的开始执行分配逻辑了。

诚实话: 还是没对齐。追到根上是 `in_ZF` 这个"入口标志位"的问题——Ghidra 把"调用者
上一条指令设置的 ZF"写成 `in_ZF`, 我们统一绑到 `dos_flags`(只在 INT21 后捕获),
但这里需要的是 f_4211 里 call f_1680 之后设的 ZF, 值不对, f_1586 就走了错分支
(去清视频内存而不是分配内存)。这是跨函数标志位传递的独立大工程, 不硬编码、留下一轮。
证据等级: 进程内 Unicorn 半虚拟, 非真机 DOSBox-X。4 个新单测 + 全量测试。

## P13-G51 / G51b — 跨 CALL 标志捕获 + far 指针段常量重写（2026-12-21）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G51-flag | 普通 CALL 边界捕获 FLAGS | `capture_live_flags_at_calls`: 对「未被函数体赋值的 `in_*`」函数的所有直接调用点插入 `(capture_flags_(), f(...))`; asm 助手只读 FLAGS 到 `dos_flags`, push/pop/mov 不改寄存器和 FLAGS; 14 个标志敏感函数、31 个调用点 | 编译通过、桩数维持 82; 但双跑 INT21 仍 `[4A12,3000]`, 说明此路径上 ZF 不是唯一 gap |
| G51b-farptr | 代码段常量写入 DGROUP | `collect_code_segment_reps` + `relocate_code_segment_stores`: 把「写内存的代码段常量」改为 `code_seg_XXXX()`（由 far 函数指针取运行时段）; 局部/实参同值常量不动; 32 处重写 | 修掉一类真实隐患: entry_ 原样写 `0x29c4` 会覆盖启动桩已重定位的 far 指针段; 但本样本主卡点不在这些槽 |
| G51-A/B | 重建 + 双跑 | compile_ok、21 片、stub=82、link_ok; 120000 条内 recon 无崩溃但 INT21 仍只有 `[4A12,3000]`; 热点从 `0101:7220` 全 0 区推进到 `f_4211→f_1680→f_f39e→f_1586→f_5e7b` 循环 | 新证据: recon 的 f_1586 首条 `jne` 仍取「清视频内存」分支; 手工把 dos_flags ZF 显式改成 `uVar5==0` 后分支未变 ⇒ 上游 f_1680/f_f39e 返回值/状态仍不同, 不是单纯标志绑定问题 |

大白话: 这轮按上轮定位去补「调用后标志位」。做法是在调用那些「入口标志仍活着」的函数前，
加一个只读 FLAGS 的小助手；另外发现生成代码会把 Ghidra 的代码段号原样写进 DGROUP 的远指针槽，
把启动桩刚重定位好的段值又改回去，也一起改成运行时取段号。两个都是通用规则，不写死样本。
结果：代码能编译、桩数没变差、跑得更深了，但系统服务序列还是只有两条。

诚实话: 没补通。进一步实验表明，就算把 ZF 直接按 `f_1680` 的返回值设对，f_1586 仍然走同一个
错误分支——说明根因比「标志位过期」更深一层：f_1680 / f_f39e 这条分配链在 recon 里的返回状态
与原版不同。手工改的那处只是验证假说的临时补丁，没有提交、没有并入生成器。全量测试 251 passed。
证据等级: 进程内 Unicorn 半虚拟，非真机 DOSBox-X。

## P13-G52 / G53 — 分配链语义恢复：INT21 符号实参、路径敏感数据流与桩化根因（2026-12-22）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G52-callref | 直接函数名指向错误实体 | `resolve_call_name_refs`: 对 Ghidra 直接写的 `FUN_xxxx_yyyy` 调用按机器码 CALL 目标低 16 位±0x10000 纠错; 45 函数有重命名; f_4211 正确调 `f_7790(param_1,iVar2)` 与 `f_7696()` | 6 个单测; 消除 f_7790 被幽灵函数少参调用拖成 loose |
| G53a-global | 全局宽度误判收紧 | `_ptr_globals_by_assignment`: 仅「被指针中转赋值」不足以判 ptr; 无指针消费用法 (`g[`, `*g`, `g->`, `(T*)g`) 且有 >0xff 整数字面量赋值时降为 word; g_76f6 变 `unsigned short` | f_8885 (INT21 4A 分配核心) 不再 E1010 桩化; g_771c/g_76ec 仍 ptr |
| G53b-runtime | 段寄存器与 INT21 边界/返回 | `bind_runtime_segments` 把未赋值 `unaff_SS/ES` 绑 `dgroup_seg`(289 处); `rewrite_int21_args` 纳入 `a == hi` 边界站点; `emit_shadow_asm` medium 模型 thunk 改 `retf` | 修掉 f_8885 调 `dos_int21_4a` 后 near ret 残留 CS 跳飞; recon 不再 40184 条 `cpu_error` |
| G53c-loose / G41 | 可达性与形参名提取 | `mark_loose` 只统计 `orig=="entry"` 静态可达调用点 (loose_params 59→15); `promote_stack_args` G41 判据用 `\b(param_\d+)\b` 取形参名, 不再把 `char *param_1` 当成 `*param_1` 未使用 | 9 个被 E1151 连锁桩化的函数恢复; 桩数 85→69 |
| G53d-newline | 生成物换行符规范化 | `_norm_newlines` + `write_bytes`: Ghidra 伪代码 CRLF 在 Windows `write_text` 下变 `CRCRLF`, 磁盘行号与 `function_ranges(text)` 错位约 1964 行, 编译错误归责到无关函数 | 编译错误行号与函数映射一致 (单测覆盖) |
| G53e-flow | ImageFlow 符号内存 + 有限路径敏感 | 段模式 DGROUP 绝对位移读取 → `("g",disp,size)`; SS=dgroup_seg; slot/shr/lin 结构化项与 `_term_cexpr` 渲染; 每地址最多 4 个不同状态再合并, 站点按信息量选最优; entry 2B jmp 跳板跟随到真实启动函数 | f_8885 的 4A 实参恢复为 `AX=*(u16*)0x76ee & 0xff`, `BX=((param_1+15)>>4)+dgroup_seg-*(u16*)0x76ee`, `CX=dgroup_seg`; entry 首条 4A 实参 `AX=psp_seg & 0xff` |
| G53-A/B | 重建 + 双跑 | compile_ok, 21 片, stub=69(原 82/85), link_ok; 进程内 Unicorn 200000 条无崩溃; INT21 序列: ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,4826,4AEA,3000,4AEA]` | 前 3 条系统服务完全一致; #3 时 g_76ec/g_76ee/g_76f6/g_771c 堆状态一致; 第 4 条仍分叉 (orig 6300 vs recon 4826) |

大白话: 这轮专门追「为什么 recon 在内存分配这一步跟原版不一样」。一层层挖下来有五个通用问题：
1) 全局变量 `g_76f6` 被误认为指针，导致比较语句编译不过，分配函数整个被降级成空桩；
2) 影子程序是 far 代码（medium 模型），汇编小助手却用近返回 `ret`，每次调用在栈上多留 2 字节，函数返回直接跳飞；
3) Ghidra 的伪代码带 CRLF，Windows 写盘又转了一次，磁盘行号比内存多近两千行，编译器报错被算到不相干函数头上，连累 9 个好函数变空桩；
4) 提取形参名时把 `char *param_1` 读成 `*param_1`，误判「形参没用过」把 4 个参数的 `f_1377` 原型清空，9 个调用点全部参数个数不符；
5) 机器流分析把内存读取和分支汇合都当成「不知道」，于是 INT21 4A 的 AL/BX 实参只能补 0，分配长度算错。
五个都按通用规则修了（不写死样本函数名/偏移）。结果：桩数从 82/85 降到 69，recon 不再崩溃，前三条系统服务调用
与原版逐字节一致（`4A12, 3000, 4A12`），分配后的堆变量 `g_76ec`（0xAD70→0xCD70）、`g_771c/g_771e`（0xAD70）
也对上了。

诚实话: 第 4 条系统服务仍不一致——原版发 `6300`、recon 发 `4826`。状态对比显示分叉点在 `g_7720`
（最大空闲块提示）：原版是 0，recon 是 0xffff，导致 `f_4211` 后续走 `f_5f49` 的 48 分配而不是原版的
`4c3f→9140→0555→6300` 路径。这是下一轮要追的堆空闲链语义差。
证据等级: 进程内 Unicorn 半虚拟，非真机 DOSBox-X。8 个 G53 单测 + 全量 265 passed / 11 subtests。

## P13-G54 — 第 4 条中断分叉定位与「重启死循环」根因/预防（2026-12-22）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G54a | `push cs; call near` 伪实参 | `pushcs_call_targets` 扫原镜像 `0x0E E8` 目标低 16 位; `strip_push_cs_call_args` 在 `func_0x` 名字替换**之前**剥掉首参 CS 常量 (82 处) | Ghidra 把 medium 模型远调用的返回段压栈当成函数实参; 以前 `trim_extra_args` 保留 CS、丢真参, 例 `f_7790` 给 `f_452d` 传 `0x29c4` 而原版传堆块指针 `0xad88` |
| G54b | 死循环根因: 未初始化 `in_stack_*` 指针 | `guard_unresolved_in_stack_pointers` 保守桩化 20 个仍含指针型 `in_stack_*` 的函数 (实测 18 个) | 阻断「野指针写坏栈帧 → `retf` 弹出 DGROUP 段 → 数据段当代码执行 → 段 0 → 撞进 `_cstart` 重启程序」的无限重启链 |
| G54c | 跑飞早期守卫 | `tools/dual_run_align.py` `TraceDosVM.guard_runaway`: 识别 `startup_rerun` / `ivt_data_exec` / `data_segment_exec`, 在 n=36025 精确停止并记录 CS:IP/DS/ES/SS | 不再白烧 200000 条指令; 6 个 G54 单测 (含合成 MZ 跑飞用例) |
| G54-A/B | 重建 + 双跑 | compile_ok, 21 片, link_ok; stub 69→84 (含 20 个主动保守桩化); `pushcs_args_stripped=82`; 进程内 Unicorn `runaway=None`, recon `exit0` @35945 条; INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,4826,0001]` | 死循环已消除、无崩溃; 第 4 条系统服务仍分叉 (orig 6300 vs recon 4826), #3→#4 路径在 `f_452d` 实参处即已偏离 |

大白话: 这轮先回答「死循环到底是什么」。它不是程序里写了个 `while(1)`，而是**栈被打坏后的地址跑飞**：
`f_0000` 这类函数里有 Ghidra 留下的未初始化栈参指针 `in_stack_00000004/8`（本来是调用者 `push bx/cx` 保存的寄存器，被误认成参数），
recon 往野指针里写结果，把栈上的远返回地址覆盖成 DGROUP 段值；`retf` 一返回就跳到 `20ea:0000` 把数据当代码执行，
再掉到 `0000:0020` 沿段 0 一路跑约 1.6 万条指令，撞进 C 启动代码 `_cstart`，**整个程序从头重启**，如此无限循环。
沙盒实验证实：只把 `f_0000` 置空（`return 0`），recon 立刻在 35938 条干净退出，跑飞消失。

于是做了三件事（都是通用规则，不写死样本）：
1) 剥掉 Ghidra 把 `push cs; call near` 误算进实参列表的 CS 段常量（82 处，必须在函数名替换前做）；
2) 对证据不足、仍含指针型 `in_stack_*` 的函数一律保守桩化（20 个），不再允许野指针写打坏栈；
3) 双跑器加跑飞守卫，一旦发现「启动重入 / 执行段 0 / 把数据段当代码」立即停下并报出精确指令位置。

诚实话: 跑飞/无限重启已预防，但第 4 条系统服务仍未对齐。根因比上轮猜的 `g_7720` 更早：进 `f_452d` 时堆变量两边完全一致，
原版 `AX=0xad88`（堆块指针），recon 传 `0x29c4`（段常量）；Ghidra 对 `lea ax,[di+2]; push cs; call 452d` 把 CS 当成实参、
完全丢了 AX 的真实值，还需把「机器码 AX + Ghidra 局部变量」关联起来恢复。桩数因主动保守桩化从 69 升到 84。
证据等级: 进程内 Unicorn 半虚拟，非真机 DOSBox-X；全量 271 passed + 11 subtests。

## P13-G55/G56/G59 — 恢复 func_0x 丢失寄存器实参、跨段命名冲突与链式栈参恢复（2026-12-23）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G55a | Ghidra CALL 寄存器快照导出 | `ExportFunctions.java` 新增 `reg_high_at_calls`（每个 CALL 地址 → 机器寄存器名 → HighVariable C 名），新导出 `/d/tmp/g55_ghidra/ghidra_export.json`（897 函数） | 确证 `3000:1492 CALL` 只带 `(const 0x29c4)` 与 `(stack ...)`，`0x148b lea ax,[di+2]` 的 pcode 被删，DI 对应 `puVar4` |
| G55b | 机器码 + pcode 两层证据恢复实参 | `p9_generate.py` 新增 `_rc_eval_block`/`_rc_recover_site`/`recover_func0x_reg_args`/`apply_func0x_reg_args`（基本块符号求值 + 寄存器名归一化 + `notrack call` 识别）；`func0x_reg_args.sites=7`，`applied` 覆盖 7 个函数 | `f_7790 → f_452d` 恢复为 `f_452d((int *)(((char *)(puVar4) + (2))))`；不硬编码样本/地址 |
| G56a | 跨段同名函数命名消解 | `symbol_map` 对同后缀冲突成员统一用 `f_<seg>_<off>`；修复 4 处按短名 `f_xxxx` 反查的解析 | `FUN_1000_0000`（真正启动主函数）与 `FUN_29c4_0000` 不再互相顶掉；此前启动主函数被小辅助函数覆盖 |
| G56b | 混合栈参支持远调用 | `promote_mixed_stack_args` 识别 `lcall seg:off`，保留被调函数序言 push 的寄存器，忽略无引用死函数的坏调用点 | 远调用栈参证据不再丢失 |
| G59a | `ret imm16` 恢复漏标栈参 | `_ret_info` + `_reads_stack_args` 为「只转发栈参、Ghidra 连 `in_stack_*` 都不生成」的函数合成漏标形参；`push cs` 伪实参剥离、`push ss` 绑定 DGROUP | 打通 `f_46e6 → f_00a1 → f_29c4_0000` 链式恢复，无 unresolved/skipped 缺口 |
| G59b | 重叠入口碎片证据回退 + 漏标栈缓冲 | `_linear_fallback_events` 用已知函数入口作反汇编锚点、线性回退扫描补全符号执行不可达的机器调用；`_bp_addr` 为 `[bp-d]` 合成局部缓冲声明；形参/调用尾逗号统一清洗（E1127） | `mixed_promoted=209`（含 `f_1000_0000`/`f_29c4_0000`/`f_00a1`），`compile_ok=True`，stub=66，`in_stack_guard=18`，`func0x_sites=7` |
| G59-A/B | 重建 + 双跑 | 21 片 `-mm` 编译/链接通过；进程内 Unicorn 200000 条无崩溃；INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A61,3000,4A61,3000,...]` | 前 2 条一致；第 3 条由 G58 的 `2524/3523`（跑飞）变为 `4A61`（内存分配参数错），仍落后于 G54h 的 `[4A12,3000,4A12,4826]`。下一步追第 3 条 `4A61` 的分配实参分叉（含 `f_29c4_0000` 内部 far pointer 语义） |

大白话: 这轮修的是「Ghidra 把实参弄丢」这件事的三个层次。第一层，Ghidra 对 `push cs; call near` 会把 CS 当成函数实参、丢掉 AX 里的真实参数；我们直接拿原版机器码把调用前的寄存器算一遍，再从 Ghidra 的寄存器快照查出它对应 C 里的哪个变量，恢复了 7 处调用（包括最关键那处堆块指针 +2）。第二层，两个不同代码段里偏移相同的函数都被叫 `f_0000`，后编译的把启动主函数顶掉了；改成带段名后启动流程才真正跑起来。第三层，有些函数 Ghidra 连「栈参数」和「局部栈缓冲」都不生成，导致一串转发调用全断；我们按机器码的 `ret imm16`、压栈段寄存器和 `[bp-d]` 把这些漏标项补回来，形成完整证据链，编译通过、不再跑飞。

诚实话: 第 3 条系统服务仍不一致（原版 `4A12`、recon `4A61`，AL=0x61 说明分配参数错乱），且前 2 条 BX 已有偏差（原版 11584、recon 8998）。这不是「已成功逆向」，只是把启动主函数和关键实参从 Ghidra 的误报里救回来，下一步要逐指令对齐第 3 条 INT21 之前的堆/段状态。
证据等级: 进程内 Unicorn 半虚拟，非真机 DOSBox-X；新 G55/G56/G59 单测 5 个 + 全量回归通过。

## P13-G60/G61 — 回滚 G59 回归：机器证据窗口边界与间接调用 caller（2026-12-23）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| 诊断 | G59 回归定性 | 逐轮双跑: G55 `[4A12,3000,4A12,4C00]`; G56 同; G58 `[4A12,3000,2524,3523,2523]`; G59 `[4A12,3000,4A61,3000]`。原版第 3 条 INT21 前函数路径 `FUN_29c4_0135→2fb0→03ab→2f96→3264→317f→3069→4211→4225→7790→…→8885→88c0`, 与 G55 一致; G59 走 `f_1000_0000→f_29c4_0000`, 原版未走 | 更正上轮口径: `4A61` 的 `61` 是 AH=4A 后残留 AL, 不是服务号/分配号; 真偏差是 BX/CX/DX 实参。回归来自 G58/G59 的链式栈参恢复, 非 G55/G56 |
| G60a | 证据窗口边界 | `_caller_bounds`: 窗口限 Ghidra 已知函数体, 碎片最多 0x20 且截断到下一入口; `_linear_fallback_events` 只从自身入口解码; `id(e)` 局部替换只作用于当前 caller; 证据数不足不复制单一站点凑数 (原 3153-3155) | 修掉 6B 的 `FUN_1000_0000` 收下 `FUN_1000_0006` 在 `0x1004a` 调用、以及 `f_000d/f_1000_0000` 实参重复错位 |
| G60b | 导出元数据补齐 | `/d/tmp/g55_ghidra/ghidra_export.json` 手工 Ghidra 导出漏掉 `compiler_fingerprint`; 按 `backend/ghidra_runner.py` 同流程重算写入 (`Watcom C/C++ (16-bit DOS)`, `cspec_watcom=True`) | 消除 `abi_decision=None` 的元数据缺失; 注意 G55_base 已证此缺失不改变前 4 条 INT21 |
| G61 | 间接调用 caller 不再被跳过 | 撤掉 G59 `all_refs` 粗粒度跳过: `f_3264` 经 `CALL_FAR_PTR` 间接调用、静态无引用者, 却是 `f_317f` 唯一调用者; 跳过导致 `f_317f` `no complete call-site evidence`, 4 个栈参被抹、`f_3264` 少 4 实参、`f_317f` 降级成 3 行空桩 | `f_317f` 恢复 8 参完整函数 (param_5..param_8), `f_3264` 8 实参回补; 3 个新单测 (窗口不串段/不复制站点/间接调用 caller) |
| G61-A/B | 重建 + 双跑 | compile_ok=True, 21 片, stub=89, `mixed_promoted=230`, `calls=662`, `func0x_sites=7`; INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,2524,3523,2523,4A8F,3000]` | 前 3 条系统服务恢复对齐, 第 3 条 DX=52592(0xCD70) 完全一致; 第 4 条从 G55 的提前 `4C00` 推进到 `2524`, 仍未与原版 `6300` 一致 |
| G61-state | 第一处状态分叉定位 | 第 3 条 INT21 瞬间 DGROUP 字对比: `g_76ec=0xAD70`, `g_76ee=0x0812`, `g_76f6=0xAD70`, `g_770d=0x8D70`, `g_7711=0x8D71`, `g_771c/771e/7720=0` 全一致; 仅 `g_770f`/`g_7713` 不同 (orig 0x2A7B vs recon 0x1F8F, 差 0xAF4=2796), 且 DS/SS/CX/DX 取同值。回溯到第 1 条 INT21 (AH=4A): BX orig 0x2D40(11584) vs recon 0x2254(8788), 差同为 0xAF4 节 | 单一根因链: 启动首次 `4A` 请求的块大小差 0xAF4 节 → 传播到 DS/SS/ES/CX/DX 与 `g_770f/g_7713`。下一步查 `entry` 首条 4A 的 BX 计算依据 (Watcom CRT 映像大小/堆布局), 不再堆栈参补丁 |

大白话: 这轮先做了件反直觉但关键的事——回头查「前 3 条系统服务明明在 G53/G54/G55 是对的, 怎么 G59 反而错了」。逐轮双跑加原版函数路径对齐, 证明 G59 新增的链式栈参恢复把程序带上了原版根本没走的路。根因抓到一条完整链: `f_3264` 是经函数指针间接调用的, 静态调用图里看不出谁引用它; G59 一条「没人引用的函数就别分析」的省事规则把它跳过了, 于是 `f_317f` 唯一的调用点证据没了, 4 个栈参被抹掉、函数被编译器降成空桩, 分配链当场断掉。顺手还修了证据窗口跨进相邻函数、证据不够就复制一条站点凑数这两个毛病, 并补回手工导出时漏掉的编译器指纹。修完后前 3 条系统服务恢复成 `4A12,3000,4A12`, 且第 3 条的 DX 与原版一字不差。

诚实话: 还没成功逆向 edit。把第 3 条 INT21 瞬间的寄存器和 DGROUP 堆字逐个比了一遍, 十几关键堆变量全一致, 只有 `g_770f`/`g_7713` 差 0xAF4, 而 DS/SS/CX/DX 正好取这两个值; 再往前追, 这条差值从第 1 条 INT21 (请求内存块大小 BX) 就存在了 (原版 0x2D40 节 vs recon 0x2254 节)。所以真正要修的是启动第一次内存分配的大小计算, 不是继续追栈参。证据等级: 进程内 Unicorn 半虚拟, 非真机 DOSBox-X; 新增 3 单测, 全量回归通过。

## P13-G62/G63 — 重叠入口碎片与共享尾部证据窗口修正（2026-12-24）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G62a | `unaff_BP` 碎片不作函数边界 | `promote_mixed_stack_args` 新增 `frag_entries`（伪代码含 `unaff_BP` 的入口），`_caller_bounds` 窗口延续到下一真实入口（上限 0x100） | 修复 `FUN_1000_0000 @0x10000 size=6` 的 `lcall 0x1004a` 被 `FUN_1000_0006` 截断，导致 `f_29c4_0000` 栈指针证据失联、被 `guard_unresolved_in_stack_pointers` 桩化，进而拖累 `f_0000` 路径 |
| G62b | 初版重建暴露新回归 | G62 重建 `stub=90`, `mixed_promoted=235`, `calls=678`; `f_29c4_0000` 恢复，但 `f_0006`/`f_00a1` 新桩 | 定位到 4 个通用缺陷：`_caller_bounds` 第二返回值误返回结束偏移而非窗口长度（短函数窗口膨胀数万字节）、`f_1000_5f39` 短碎片 `jmp` 到非入口共享尾部的 `lcall` 未跟踪、`_bp_addr` 合成局部声明误用「名字是否出现」判断而漏声明、`f_00a1` 注入未声明 `in_stack_00000004`（E1011） |
| G63a | 通用规则修正 | `_caller_bounds` 返回窗口长度 + 无终止指令的前缀碎片窗口延续；`_analyze_caller` 沿显式跳转目标补解码共享尾块（不线性盲扫，按下一入口与 0x100 截断）；合成局部声明改查声明行；`accepted` 拒绝渲染出调用者未声明 `in_stack_*` 的实参提升；`unresolved` 补 `caller` 字段 | 不写死样本函数名/偏移；G60 的「不串邻函数/不复制站点凑数」规则保持 |
| G63-A/B | 重建 + 双跑 | `compile_ok=True`, 21 片, link_ok, `stub=84`（G61 为 89）, `mixed_promoted=221`, `calls=586`, `guard_count=16`, `func0x_sites=7`; `f_0000`/`f_0006`/`f_00a1`/`f_29c4_0000`/`f_1000_0000` 均非桩。INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,4AF6,3000,4AF6,4AF6,3000,...]`，recon 200000 条无崩溃 | 前 3 条系统服务继续对齐，第 3 条 DX=0xCD70 一致、BX 9403 vs orig 12096；第 4 条由 G61 的 `2524` 变为 `4AF6`，仍未与原版 `6300` 一致，且不再是提前 `4C00` 退出 |
| G63-test | 单测回归 | 新增 4 个 G62/G63 单测（碎片入口不截断、共享尾 jmp 证据、前缀碎片窗口、合成局部声明、未声明 in_stack 不注入）；全量 `287 passed, 11 subtests passed` | 生成器改动与单测同批提交 |

大白话: 这轮要修的是「启动主函数 `f_0000` 为什么被编译器降级成空桩」。顺藤摸瓜发现不是它自己写错，而是它调用的 `f_29c4_0000` 因为一个 Ghidra 切出来的「假函数入口」把机器证据窗口截断了：栈指针参数没人能证明，生成器按安全规则把它整个换成 `return 0`，主路径的内存分配跟着跑偏。修法都是通用规则：假入口不当边界、短碎片靠 `jmp` 跳到共享尾部的调用继续跟踪、从机器码补出的局部缓冲必须真插声明、实参若引用调用者自己都没声明的占位变量就宁可不提升。重建后桩数从 89 降到 84，关键函数全部活过来，前 3 条系统服务继续和原版一字不差。

诚实话: 第 4 条系统服务仍没对齐（原版 `6300`、recon `4AF6`，G61 是 `2524`），第 1 条 `4A` 的 BX 也仍差（原版 11584、recon 8891）。本轮解决的是「桩化导致主路径断裂」，不是启动首次内存分配大小差的根因；后续仍应回到 `entry` 首条 `4A` 的 BX 计算链（Watcom CRT 映像大小/堆布局），不要继续堆栈参补丁。证据等级: 进程内 Unicorn 半虚拟, 非真机 DOSBox-X; 新增 4 单测, 全量 287 passed + 11 subtests。

## P13-G64 — 影子 DGROUP 段布局对齐：启动首次 4A 的 BX 逐字节对齐（2026-12-24）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G64a | 首次 4A 的 BX 差异链定位 | 追踪 orig 启动前 42 条指令: `mov cx,0x2a7b; mov es,cx` → `BX=0xad70>>4=0xad7`; `add bx,ax` (AX=ES=0x2a7b) → `0x3552`; `sub bx,ax` (AX=ES:[0x76ee]=DS=0x812) → `0x2d40=11584`。`0x2a7b = load_seg 0x822 + dseg_para 0x2259`, 而 `dseg_para` 正是 Ghidra memory_blocks 还原的 `shadow_lay["dseg_off"]>>4` (0x22590>>4) | BX = `(0xad70>>4) + ES - PSP`, 其中 ES-PSP 反映原版映像代码段大小; G63 recon 的链接器把 DGROUP 放在 `17d4:0000`, 故 `dgroup_seg=0x1ff6`、BX=8891, 与 orig 差 0xA85=2693 节 |
| G64b | 通用段布局对齐规则 | `emit_shadow_asm(..., pad_code_bytes)` 在段表最前插入 `PAD_DGROUP` 纯 CODE 填充段; `dgroup_pad_bytes` + `link_shadow_aligned_dgroup` 从 `shadow_lay["dseg_off"]>>4` 取目标段, 读 wlink map 的 `SHADOW` 段地址并按实测斜率迭代收敛 (最多 4 次), 只重汇编启动桩+重链接, 不改任何 C 源码/INT21 实参/样本常量 | 不硬编码 `0x2259`/`0x2a7b`/`11584`; 同时兼容 wlink 把 BEGDATA 排在 CODE 前或后的布局 |
| G64-A/B | 重建 + 双跑 | `compile_ok=True`, stub=84, `mixed_promoted=221`, `calls=586`, `guard_count=16`, `func0x_sites=7`; `shadow.map`: `DGROUP 2259:0000` (目标 0x2259, PAD 0xA850=43088 字节)。INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,4A7B,3000,4A7B,4A7B,3000,...]` | 前 3 条 4A 的 AX/BX/CX/DX **逐字节一致**: #1 BX=11584/DX=2775, #2 BX=11584/DX=10875, #3 BX=12096/CX=10875/DX=52592; 第 4 条由 G63 的 `4AF6` 推进到 `4A7B` (恰是 orig 第 5 条), 仍缺 orig 第 4 条 `6300` |
| G64-test | 单测回归 | 新增 3 个 G64 单测 (`dgroup_pad_bytes` 单调性、PAD 段生成、真实 wasm+wlink 最小影子对齐收敛); 全量 `290 passed, 11 subtests passed` | 生成器与单测同批提交 |

大白话: 这轮把「首次分配内存为什么少要了 2693 节」查到了底。原版启动时先把 DGROUP 段 `0x2a7b` 装进 ES，再用 `(栈顶 0xad70 >> 4) + ES - PSP` 算出首次 `4A` 要保留的内存节数 `11584`。这个 `ES - PSP` 其实就是原版程序映像的大小；我们重编译出的 C 更紧凑，链接器把 DGROUP 放到了更低的段 `0x17d4`，于是启动代码按同样公式算出的 BX 也跟着小了 2693 节。修法不是把 `11584` 写死，而是让影子链接器读原版 DGROUP 段偏移（`0x2259`），在段表前补一段同样大小的纯填充代码，把 recon 的 DGROUP 推回 `2259:0000`。结果：前 3 条系统服务的 AX/BX/CX/DX 全部逐字节和原版一致，第 4 条也从 `4AF6` 前进到 `4A7B`（正是原版第 5 条）。

诚实话: 第 4 条系统服务还没对齐（原版 `6300` @`0x22498`，recon 直接跳到 `4A7B`），说明 recon 在第 3 条 4A 与原版 `6300` 之间少走了一段逻辑；下一步沿 orig `0x22500 → 0x22498` 的函数路径与对应 recon 分支追这条 `6300` 调用，而不是继续调内存分配参数。证据等级: 进程内 Unicorn 半虚拟, 非真机 DOSBox-X; 新增 3 单测, 全量 290 passed + 11 subtests。

## P13-G65/G66/G67/G68 — 前缀入口、编译修复、连续局部帧与循环 extraout 恢复：第 4 条 INT21 `6300` 首次对齐（2026-12-24）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G65a | `func_0x` 寄存器保存前缀入口解析 | `resolve_func0x_refs` 新增 `_prefix_entry`: 目标 T 与紧邻导出入口 E 之间若全是 `push reg/seg`（≤12 字节）且 E 为 0 参，则 T 解析到 E；作用于 `func_0x0003248c → FUN_29c4_8850` | 不硬编码样本地址；`f_8850` 在 `f_7570`/`f_74b5` 中正确调用（2 个单测） |
| G66a | 分片路径 E1034 / RAM 伪指针 E1029 通用修复 | `promote_stack_args` 删除被提升的 `in_stack_*` 旧声明并沿用其声明类型；`_strip_param_shadow_decls` 在 `emit_c` 与 `emit_parts` 共用；`detect_pointer_globals` 从 `g_*` 扩展到所有 `extra_globals`（`puRam*`/`pcRam*`） | `f_7570`/`f_8812` 恢复 LIVE，stub 84→66（3 个单测） |
| G66b | 返回地址覆写链定位 | `f_29c4_0000 → f_2bca → f_2c01` 通过 `param_3[9]` 写 20 字节，Ghidra 只给 `local_1c..local_a` 标量组；`f_2c01_+95` 写 `0x44` 到 `0x35436`，随后 `f_62e9_+164 retf 4` 弹出 `0x0822:0x0044` 落进 PAD_DGROUP 零区并滑入 `_cstart` 重启 | 不是 stub 问题，是调用方栈帧局部空间不足/不连续 |
| G67a | 连续局部帧扩展 | `expand_local_frame_buffers` 从被调函数对指针形参下标写求所需字节数，从调用方 `&local_XX` 实参和同名局部后缀求跨度；`apply_frame_layout` 去掉 `if not callees: return` 早退并加 `extra_frames` 路径，把标量组改写成 `undefined1 frame[20] = {0};` | `f_29c4_0000` 帧重写成功，`retf 4` 正常返回 `f_00a1_+28`，不再跳零区重启（2 个单测） |
| G67b | 循环内 extraout 保留证据恢复 | `bind_extraout_regs` 在自赋值回退前查同寄存器此前已定值表达式，若其间所有可解析调用均被 `ImageFlow.preserves(callee, reg)` 证明保留该寄存器，则沿用该表达式 | `f_2fb0` 原版 `mov al,dl` 回边重载在 Ghidra 表达为 `extraout_DX_00/_01`；此前退化为 `uVar1=uVar1` 导致 6 项初始化表只派发 1 项（2 个单测） |
| G68-A/B | 重建 + 双跑 | 21 片 `-mm` 编译/链接通过，stub=66，`dgroup_align` 对齐 `2259:0000`，`frame_layout.rewritten=['f_29c4_0000']`，`f_2fb0` extraout 绑定 `param_1`。INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,6300,483D,4A00,483D,2524,3523,2523,0001]` | **前 4 条首次对齐**：#4 `6300` 的 BX=31036/DX=0 与原版一致（CX 32 vs 31046 仍有差异）；第 5 条 orig `4A7B` vs recon `483D` |
| G68-test | 单测回归 | 新增 G65 2 条、G66 3 条、G66/G67 连续帧 2 条、G67 extraout 2 条；全量 `299 passed, 11 subtests passed` | 生成器改动与单测同批提交 |

大白话: 这轮连着打通了四道坎，终于把卡了好几轮的第 4 条系统服务 `6300` 对上了。第一，Ghidra 有些 `func_0x` 调用其实跳到一组 `push` 保存寄存器的包装前缀，认出这个模式后 `f_8850` 回来了；第二，修掉分片编译里形参重复声明和 RAM 伪指针类型两条通用毛病，`f_7570`/`f_8812` 也活了，桩数降到 66；第三，追到 recon 会在 `f_29c4_0000` 里把 20 字节结构写越界、覆盖栈上的远返回地址，于是改成按被调函数的下标写推断所需大小，把零散标量局部合成一块连续字节帧，返回地址不再被踩；第四，原版初始化表有 6 项要派发，Ghidra 在循环回边用 `extraout_DX` 表达 `mov al,dl` 重载，我们的数据流分析在循环处丢了状态就退化成自赋值，导致只派发第 1 项——现在用机器码证明「其间调用都保留 DX」后沿用已定值表达式，6 项初始化表完整跑完，原版第 4 条 `6300` 随之出现。

诚实话: 只对齐了前 4 条 INT21，且第 4 条 `6300` 的 CX 仍不同（orig 31046 vs recon 32），第 5 条分叉为 orig `4A7B` vs recon `483D`：已定位到 `f_72f9 → f_4211` 的返回值，recon 返回 0 走 `f_20e0 → f_5f49 → 483D`，原版返回非 0 继续初始化链；下一步沿 `f_4211/f_38f6/thunk_FUN_29c4_86f4` 查返回值差异，不硬编码样本。证据等级: 进程内 Unicorn 半虚拟，非真机 DOSBox-X；全量 299 passed + 11 subtests。

## P13-G68~G72 — `func_0x` 入口形参回退、全局宽度回落、raw INT21 的 AH 恢复与段常量归一：第 5 条 INT21 `4A7B` 对齐（2026-12-24）

| 检查点 | 主题 | 运行/验证证据 | finding / 下一步 |
|---|---|---|---|
| G68 | `func_0x` 调用点空 regmap 的入口形参回退 | `_rc_recover_site`：求值块就是调用者入口块且调用者头为 `__regcall` 时，用前 4 个形参名按 AX/DX/BX/CX 槽位补缺；`FUN_29c4_72f9` 调用点 `0x30f3d`（target `0x2de51`）由恢复失败 `None` 变为 `['param_1','param_1']`，生成 C 为 `f_4211(param_1,param_1)` | 第 5 条 INT21 从 `483D` 变为 `2524`，`f_20e0` 误路径消失；新增 2 条单测 |
| G69/G70 | 影子全局指针误判回落 word | `_direct_ptr_use` 只认 `*g`/`g[`/`g->`/`g(`/`(T*)g` 等直接指针消费；`shadow_global_aliases.add_sym` 中 `width=="ptr"` 但机器码按 word 访问且生成 C 无直接指针消费时回落 `mw`。`g_76ec`/`g_771c` 变 `word/unsigned short`，`f_21eb` 从编译失败被桩变为 LIVE，stub 66→63 | 恢复 `f_21eb` 路径；新增 2 条单测 |
| G71 | raw INT21 thunk 丢弃 AH 的修复 | `rewrite_int21_args` 选到 `dos_int21_raw` 时，若机器流已证明 INT21 前 AX 的高字节且该 AH 的服务 thunk 已生成（`svc["ah_values"]`），把调用名改为 `dos_int21_XX` 由 thunk 设 AH；`f_21eb` 站点 `0x1fd2d` 由 `dos_int21_raw(0x0059)`（AH=0 触发 DOS 00h 退出语义）变为 `dos_int21_4a(...)` → AX=4A59。新增 3 条单测 | 第 5 条从 `0059` 变为 `4A59`（服务号 4Ah 正确） |
| G72 | 通用寄存器装载 DGROUP 段常量归一 | `machine_flow`：`seg_mode` 下 `mov reg, imm16` 且立即数 == `dseg_para`（MZ 重定位前的 DGROUP 段常量）时记作 `dgroup_seg` 符号，而不是常量；`f_21eb` 的 INT21 第一参由 `0x59` 变为 `((unsigned short)(dgroup_seg) & 0xff)`，运行时 `dgroup_seg=0x2A7B` → AL=0x7B | 第 5 条 INT21 与原版逐字节对齐 `4A7B`（BX=FFFF、DX=0CD8 一致；CX 4 vs 7904 为未比较差异）；新增 2 条单测 |
| G71/G72-A/B | 重建 + 双跑 | 21 片 `-mm` 编译/链接通过，stub=63，`dgroup_align` 对齐 `2259:0000`；INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,6300,4A7B,2524,3523,2523,3D01,4000,4000,4C0F]`；`verdict=behavior_diverged, matched_int21=5` | **前 5 条 INT21 首次全部对齐**；第 6 条 orig `4A12` @`0x22500` vs recon `2524` |
| G71/G72-test | 单测回归 | 新增 G68 2 条、G70 2 条、G71 3 条、G72 2 条；全量 `305 passed, 11 subtests passed` | 生成器与单测同批提交 |

大白话：这轮把卡住第 5 条 INT21 的几层问题一层层拆开了。第一，Ghidra 有一个 `func_0x` 调用点没记寄存器快照，导致 `f_4211` 的第二个参数被错写成第一个，recon 拿着错参数算出 0，跑去 `f_20e0` 那条错路；改成“入口块没有快照时按 `__regcall` 前 4 个形参名回退”，第 5 条从 `483D` 变成 `2524`。第二，`g_76ec` 本来是个 16 位整数，却被 Ghidra 标成 `char *`，`f_21eb` 编译不过被换成空桩；现在只有生成 C 里真的把它当指针解引用/下标/调用才维持指针型，否则以机器码按 word 访存的硬证据回落成 `unsigned short`，`f_21eb` 活了、桩数 66→63。第三，`f_21eb` 原来那句内联 `mov ah,4Ah; int 21h` 被当成未知 AH 的 raw 中断，只把低字节 AL 装进 AX，AH 被清零，等于调了 DOS 00h“退出”；现在机器流能证明 AH 时直接改调 `dos_int21_4a` 的服务 thunk。第四，`mov ax,0x2259` 里那个 `0x2259` 是 MZ 重定位前的 DGROUP 段常量，运行时还要加装载段偏移变成 `0x2A7B`；数据流把装进通用寄存器的同值立即数也归一成 `dgroup_seg` 符号后，INT21 前的 AL 就正好是 `0x7B`。结果：前 5 条系统服务第一次和原版逐字节一字不差。

诚实话：只对齐到第 5 条；第 5 条 `CX` 仍有 4 vs 原版 0x7904 的差异（本轮只比较 AX）。第 6 条 orig `4A12` @`0x22500` vs recon `2524`，已定位到 `f_21eb` 里 `uVar5 = f_7718(); f_4211((int)uVar5 + (int)((ulong)uVar5 >> 0x10) - 8, 0)`：高 16 位应是调用前 DX（f_7718 只改 AX、保留 DX，原版实测 DX=0x3290，AX=0x1F46，合计 20942），recon 因 `long` 返回 DX=0 只传 8000，导致 `f_42f0` 提前成功返回走偏；修复需要把“调用返回 32 位值高半字”绑定回调用点 DX 的机器流表达式（f_21eb 该处堆顶算术是 `(0x1000 - (g_76ec+0x10>>4))<<4 + 0x10 - (g_76ec&0xf)`，当前 ImageFlow 在 `cmp bx,0x1000; jbe` 合并点选了另一分支，符号表达式不对，需补分支/掩码精度，未在本轮落地）。证据等级：进程内 Unicorn 半虚拟，非真机 DOSBox-X。

