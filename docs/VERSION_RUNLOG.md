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
