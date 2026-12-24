# 接手文档 — DOS 反编译平台（截至 2026-12-24）

> 用途：会话过大、重开子 session 时，新接手的人先读这一份就能接上。
> 读法：第 1 节（规则）→ 第 2 节（状态）→ 第 5 节（证据边界）→ 第 6 节（下一步）。

---

## 1. 使命与不变规则（用户长期约束，不能破）

**使命**：把 DOS MZ/COM 16 位程序自动逆向成可重编译的 C，并用真机双跑证明 parity。

**硬规则**：

1. **不造假**：不硬编码样本、不伪造等价、不把"编译通过"说成"语义等价"。
2. **每步可编译、可运行、可回退**：改坏要有退路，不合并 main。
3. **训练与实战都用"真机双跑逼近"**：训练阶段额外用源码总结教训改进车间。
4. **分支**：只推 `feat/p13-semantic-recovery`；**不合并 main**；走 SSH（git-credential-manager 弹窗不可见，已弃用）。
5. **工作线顺序 A → C**；B 支（硬件控制）已冻结进 `archive/B-hardware-forensics/`，不推进、不进 report。
6. **COM/EXE 区别只讨论、不记录**。
7. **自主推进**：每步要可验证、可回退；完成后汇报证据与诚实边界。
8. **样本与 finding 是核心资产**：结论必须带证据定位（函数名/偏移/字节）。

---

## 2. 当前状态快照

| 项 | 值 |
|---|---|
| 仓库 | `/d/Users/Hezb/WorkBuddy/spaces/2026_12_12_09-17-08/dos-decompiler-platform`（Python 里用 `D:/tmp/...`，别用 `/d/tmp`） |
| 分支 | `feat/p13-semantic-recovery` |
| 最新提交 | `09d951d` @ G65–G68 主题（本地未推；G68 实际代码/单测与 G69–G72 工作树待提交） |
| 工作区 | G68–G72 改动（`tools/p9_generate.py`、`tools/machine_flow.py`、新增单测 `test_p13_g68_func0x_entry_args.py` / `test_p13_g70_global_width.py` / `test_p13_g71_int21_raw_ah.py` / `test_p13_g72_seg_imm.py`、文档）；另手工补全 `D:/tmp/g55_ghidra/ghidra_export.json` 的 `compiler_fingerprint` |
| main | `a802ff1`（未动，禁止合并） |
| 全量测试 | 305 passed + 11 subtests（G68 +2、G70 +2、G71 +3、G72 +2 均含在内） |
| 当前状态 | parity 仍 `behavior_diverged`，但**前 5 条 INT21 首次全部对齐**。G68 入口形参回退修 `f_72f9` 的 `func_0x` 调用点；G70 `_direct_ptr_use` 让 `g_76ec` 回落 word，`f_21eb` 恢复 LIVE（stub 66→63）；G71 raw INT21 从机器流补 AH（`0059→4A59`）；G72 `mov reg,dseg_para` 归一 `dgroup_seg`（`4A59→4A7B`）。G72 重建：21 片 `-mm` 编译/链接通过，stub=63，`dgroup_align` 对齐 `2259:0000`。INT21 ORIG `[4A12,3000,4A12,6300,4A7B,4A12,3800]` vs RECON `[4A12,3000,4A12,6300,4A7B,2524,3523,2523,3D01,4000,4000,4C0F]`，`matched_int21=5` |
| 当前阻塞 | 第 6 条系统服务分叉（orig `4A12` @`0x22500` vs recon `2524` @`f_2b23→dos_int21_25`）。已定位：`f_21eb` 中 `uVar5 = f_7718(); f_4211((int)uVar5 + (int)((ulong)uVar5 >> 0x10) - 8, 0)`，高 16 位应为调用前 DX（`f_7718` 只改 AX、保留 DX；原版实测 AX=0x1F46、DX=0x3290→传 20942，recon 因 `long` 返回 DX=0 只传 8000，`f_42f0` 提前返回非 0 使 `f_4211` 提前退出，走到 `2524/3D01/4C0F` 收尾路径）。下一步：给「调用返回 32 位值高半字 `(ulong)X >> 0x10`」建立从调用点 DX 的机器流绑定（G73）。注意 ImageFlow 在 `f_21eb` 的 `cmp bx,0x1000; jbe` 合并点选了未走分支，且 `and bl,0xf`/字节掩码未符号化，需要补条件剪枝或掩码符号支持才能得到正确 DX 表达式；勿回退 G62–G72 的通用规则 |

最近提交链：`fb4479e` → `3e5f7c3` → `d9ae705` → `da51596` → `0fd9694` → `4f41bb6` → `4611dc8`。

---

## 3. 路线图进度（本轮 G33 → G46）

| 轮次 | 内容 | 结果 |
|---|---|---|
| G33 | 机器码寄存器帧字节布局 | 完成，提交 185cb61 |
| G34/G36 | 恢复机器码寄存器输入、尾调用实参 | 完成，`fb4479e` |
| G41/G42 | switch CALL 栈实参；硬件指纹修正 | G42 测试/REPEAT finding 移入 `archive/B-hardware-forensics/` |
| P13-A | ABI 调用约定指纹：`ret imm16` = 栈参数字节数；Watcom 前 4 参走 AX/DX/BX/CX | 完成，`d9ae705`；B 支归档 |
| G43/G44 | edit 分片桩修复（`(code)`→`(char)`、`dos_flags` 声明）；ABI 栈参审计（只审计不自动改） | 完成，`da51596`；同口径桩 124→74 |
| 74 桩分诊 | 29 数据假函数 + 45 真代码桩；45 中 35 个连坐误伤、10 个真错 | 文档 `docs/EDIT_74_STUBS_TRIAGE.md`，`0fd9694` |
| G45 | 攻关 E2120：折叠 138 个数据假函数 | 编译/链接通过，生成 exe 130,742 B，`4f41bb6` |
| G46 | 真机双跑字节对齐诊断（edit 原版 vs G45 recon） | verdict=`run_failed`，recon 崩溃，`4611dc8` |
| G47 | shadow-mem × 分片兼容：medium(-mm) 分片 + para BEGDATA SHADOW@DGROUP:0 + far-code 启动桩 + clibm/clib 自动补桩 | 19 片 compile_ok、stub=76(real_int21)、link_ok、exe 129,154B；30000 条内不崩并发出真实 INT21 `4AA8,3000`，`88c5430` |
| G49 | 混合寄存器+栈参数恢复（机器码压栈符号执行）+ 影子全局宽度/uRam 别名 + 运行段常量绑定 | f_3069/f_317f/f_30d7 提升尾随形参并补实参；f_317f 不再桩化；recon INT21 `[4A12,3000,4800]→[4A12,3000]`（错分支消失）；stub 89→88；4 单测 |
| G50 | 前缀 CALL 识别（notrack/rep/lock）+ 栈变量指针类型修正 | `_norm_mnemonic` 剥离 x86 前缀→f_4225 的 notrack call f_42f0 补上实参、f_42f0 不被 mark_loose 降级；`fix_stack_var_pointer_types` 把被 `*var` 解引用的标量栈变量升级为指针→f_f39e 消除 E1029 不再空桩；stub 87→82；recon 仍 `[4A12,3000]`，新 gap 为 in_ZF 跨函数标志位；4 单测 |

---

## 4. 关键产物与路标（都在，重启后可继续用）

| 产物 | 路径 | 大小/说明 |
|---|---|---|
| 原版样本 | `samples/oss/edit/bin/edit.exe` | 178,356 B |
| G45 recon exe | `D:/tmp/g45_v2/build/new.exe` | 130,742 B（无 shadow，1246 条崩溃） |
| G47 shadow recon exe | `D:/tmp/g47_shadow_medium_i21/build/new.exe` | 129,538 B（shadow+medium 分片+real_int21，当前 A/B 对象） |
| G47 构建报告 | `D:/tmp/g47_shadow_medium_i21_report.json` | compile_ok=True, 19 parts, stub=76, shadow map para=5252 off=0 size=44656 |
| G47 A/B 报告 | `data/analysis_out/p13_dual_align/edit_orig_vs_g47_shadow_i21.json` | verdict=behavior_diverged, L3=both_running, int21 recon `4AA8,3000` |
| G45 构建报告 | `D:/tmp/g45_v2/report.json` | compile_ok=True, stub=77, link_ok=True, collapse=138, shadow_layout=None |
| G45 recon 源码（分片） | `D:/tmp/g45_v2/recon_p1.c` … `recon_p19.c` | 折叠后总源码约 103 万字符 |
| Ghidra 导出（重生成必需） | `D:/tmp/p13_g33_edit/ghidra_export.json` | 9.4 MB |
| shadow-mem 对照报告 | `D:/tmp/g45_shadow/report.json` | compile_ok=False，E1118 段超 64KB |
| 双跑对齐报告 | `data/analysis_out/p13_dual_align/edit_orig_vs_g45.json` | 5.7 KB，三层判据结果 |

工具：

- `tools/p9_generate.py`：生成器。关键开关 `--collapse-synthetic`（默认关）、`shadow_mem=True`、`orig_exe=`。入口 `P.build(export_json, out_c, orig_exe=..., collapse_synthetic=True, max_rounds=10)`。
- `tools/dual_run_align.py`：G46 新增。`TraceDosVM` 复用 `dos_vm` 加载 + INT21 服务层，自挂 `UC_HOOK_CODE` / `UC_HOOK_INSN_INVALID` / `UC_HOOK_MEM_INVALID`。不改核心 `dos_vm.py`。
- `tools/machine_flow.py`：`callee_stack_arg_bytes()` / `call_convention_profile()`。
- `tools/dos_vm.py`、`tools/rerun_parity.py`：原有 VM 与 parity 入口（勿动，避免回归）。
- `tools/hw_trace_forensics.py`：B 支冻结，原地保留带头注。

测试：`tests/test_p13_*.py`（含 `test_p13_dual_run_align.py` 6 条、`test_p13_g45_collapse_synthetic.py` 7 条、`test_p13_g44_abi_stack_audit.py` 5 条、`test_p13_abi_call_fingerprint.py` 7 条）。

---

## 5. 已证事实 vs 诚实边界（必须完整带过去）

**已证事实**：

1. `E2120` = 16 位 DOS 映像 > 1 MB（MZ 头 `e_cp` 16 位且加载器掩码到 11 位）。实测还原链接 Memory size 2,293,627 B vs 原版 178,356 B（膨胀 12.8×），根因是 Ghidra 把数据当代码生成 138 个巨型假函数（入口 `00 00`，膨胀比 4000–26000）。
2. G45 折叠判据（三条全满足）：伪代码体 >5000 字符且 size<64（比值>200）；orig_exe 入口前 2 字节 `00 00`；非入口符号。动作：保留签名，body 换 `{ return 0; }`。保留 5 个入口非 `00 00` 的边界函数。find 命中 0，无误伤。
3. G45 之后：compile_ok=True、stub=77、link rc=0、生成 exe 130,742 B（镜像 80,054 B），E2120 消失。
4. G46 实测（edit 原版 vs G45 recon，进程内 Unicorn）：入口前 2 条机器码相同（`eb35 fb`，Watcom CRT 桩）；第 3 条分叉（`b97b2a` vs `b95126`）；INT21 序列原版 `4A12,3000` vs recon `4A12,3000,3502,2502`；recon 第 1246 条取指线性地址 `0x2768B` 越界（size 垃圾值 4059165169）。
5. shadow-mem 对照实验（G46）：`shadow_mem=True + collapse` 单 TU 编译失败 `E1118`；G47 已修：大样本 shadow 走分片 medium(-mm) + 自定义 far-code 启动桩（SHADOW para BEGDATA 固定 DGROUP:0000），edit 生成 129KB exe，30000 条内不崩且真实发 INT21。
6. G47 A/B：根因方向获支持（无 shadow 1246 条崩 → shadow 跑到 entry_）；新障碍是 recon 语义近似：入口 DS 被启动桩设 DGROUP 而原版是 PSP（首对 INT21 4AA8 vs 4A12），以及退出回调记录 far 指针被 Ghidra 当 2 字节 int 再转 far `code *`（段=0）→ 36382 条跳 `0000:2B60` 执行全 0。
6. `ret imm16`（C2/CA）= callee 清栈 = 栈参数字节数是硬指纹；edit 80 个 callee-clean 与 102 个 loose 参数零交集（68/80 因寄存器参数不占栈而失配），所以 G44 只审计、不自动校正。

**诚实边界（说法不能越界）**：

1. G46 是**进程内 Unicorn 半虚拟证据，不是真机 DOSBox-X 验收**——外部 DOSBox-X 在本沙箱被拦截（25s 超时 + 安全策略拒绝），当时未重试。
2. 崩溃是硬事实；**「缺 shadow-mem」只是根因方向，未证死**（shadow 对照版编译失败，没有可运行的 A/B）。
3. L2 只覆盖 INT21；int10 视频 / int16 键盘不覆盖（VM 如实停在 int10，不 stub 伪造）。
4. L1 机器码逐字节对齐**不是**重编译的充分判据，只用于定位分叉点；致命的是 L3 崩溃。
5. G45 只证明「能生成 exe」，**不证明语义等价**；parity 未验证。
6. 剩余 77 桩是编译层复杂函数，与 E2120 无关。

---

## 6. 下一步（优先级队列，供新 session 直接开工）

> 状态更新（2026-12-24，G68）：前 4 条 INT21 首次对齐 `[4A12,3000,4A12,6300]`（#4 BX/DX 一致，CX 32 vs 31046）；第 5 条 orig `4A7B` vs recon `483D`，已定位 `f_72f9 → f_4211` 返回值差异。最新 gap 见下面第 0 项。
> 状态更新（2026-12-24，G64）：影子 DGROUP 段布局对齐到原版 `2259:0000`，前 3 条 INT21 的 AX/BX/CX/DX 逐字节一致；第 4 条 orig `6300` vs recon `4A7B`（原版第 5 条）。
> 状态更新（2026-12-24，G62/G63）：`f_0000`/`f_0006`/`f_00a1`/`f_29c4_0000`/`f_1000_0000` 均不再是桩，stub=84，前 3 条 INT21 继续对齐；第 4 条 orig `6300` vs recon `4AF6`。
> 状态更新（2026-12-23，G55/G56/G59）：启动主函数 `f_1000_0000` 与 `f_29c4_0000` 已分离且均不再是桩，7 处 `func_0x` 丢失寄存器实参、209 处混合栈参已按机器码证据恢复；编译/链接通过，stub=66，不再跑飞。
> 状态更新（2026-12-21）：第 1 项（entry DS=PSP）与第 2 项（far 回调指针）已由 G48 修复并验证——recon 首对 INT21 现为 `4A12,3000`（与原版一致），36382 条跳 `0000:2B60` 已消失。G49 修好混合栈参数，错误的 `4800` 分支消失。G50 修好前缀 CALL + 栈变量指针类型，桩数 87→82，f_f39e/f_42f0 恢复。

0. **G72 之后的卡点（最新，第 6 条 INT21 `4A12` vs `2524`）**：G68–G72 已让前 5 条 INT21 逐字节对齐（第 5 条 `4A7B`，AH=4A、AL=dgroup_seg 低字节；BX/DX 一致，CX 4 vs 7904 仅未比较差异）；stub=63。第 6 条 orig `4A12` @`f_8885`(0x22500) vs recon `2524`：`f_21eb` 调 `f_7718()` 后 `f_4211` 的参数应为 `AX + DX - 8`（原版实测 8006+12944-8=20942），recon 的 `f_7718`（`long` 返回）把 DX 清 0 只传 8000，`f_42f0` 提前返回非 0 导致 `f_4211` 提前返回，随后走 `f_2f96/f_2fb0/f_376e/f_1c61/entry/f_2f5e/f_1000_0000` 及 `2524/3523/2523/3D01/4000/4000/4C0F` 收尾。建议实现 G73：把 `(ulong)uVar >> 0x10`（调用返回高半字，对 16 位返回函数且 callee 保留 DX 时等于调用点 DX）绑定为机器流 DX 表达式；需先让 ImageFlow 支持 `and reg8, imm`/字节低高投影的符号跟踪，并避免 `cmp bx,0x1000; jbe` 合并点选错分支（可做常量标志剪枝/多状态保留）。不硬编码样本/地址。G59/G62/G64/G67/G70/G71/G72 回归教训见 `docs/VERSION_RUNLOG.md`。
1. **entry 寄存器语义**（G48 已修，保留记录）：G47 A/B 首对 INT21 为 `4AA8` vs 原版 `4A12`——原版入口 DS=PSP；修法：启动桩以 DS=PSP/ES=PSP 调 entry_，绑定 `unaff_DS`。G48 后 recon 首对已 `4A12,3000`。
2. **DGROUP far 回调指针重定位**（G48 已修，保留记录）：Watcom 退出记录 far 指针被 Ghidra 当 2 字节 int，seg=0 → 跳 `0000:2B60`。G48 按 4 字节 far 指针恢复并 `CALL_FAR_PTR` 调用后已消除。
2. **DGROUP far 回调指针重定位**：Watcom 退出记录（DGROUP:0x7946 起 6B：flag/prio/offset/seg）是 far 指针；Ghidra 生成 `(*(code *)*param_1)(0x29c4)` 把 16 位 int 转 far `code *`，seg=0 → 36382 条跳 `0000:2B60` 执行全 0。需按 4 字节 far 指针恢复，并把记录里的 offset/seg 重定位到 recon 对应分片符号（扩 `code_table_relocations`）。
3. **备用路线**：换有 stdout 的样本（find）做严格 stdout SHA256 parity——先确认 find 的 recon exe 是否存在/可复现。
4. TUI 相关（int10/int16 覆盖）仍是后续大工程；orig 在 9672 条停 int10，recon 30000 条未到。

---

## 7. 复现命令

```bash
# 双跑对齐诊断（edit 原版 vs G45 recon）
cd /d/Users/Hezb/WorkBuddy/spaces/2026_12_12_09-17-08/dos-decompiler-platform
python tools/dual_run_align.py samples/oss/edit/bin/edit.exe \
  D:/tmp/g45_v2/build/new.exe --max-insn 5000 \
  --json data/analysis_out/p13_dual_align/edit_orig_vs_g45.json

# 重新生成 recon（G45 口径；注意 Python 里用 D:/tmp）
python - <<'PY'
import sys
sys.path.insert(0, 'tools')
import p9_generate as P
res = P.build('D:/tmp/p13_g33_edit/ghidra_export.json', 'D:/tmp/g45_v2_new/recon.c',
              orig_exe='samples/oss/edit/bin/edit.exe',
              collapse_synthetic=True, max_rounds=10)
print(res.get('compile_ok'), res.get('stub_count'))
PY

# shadow 对照（当前会撞 E1118）
# 同上，把 shadow_mem=True 加上

# 测试
python -m pytest -q -p no:cacheprovider
```

---

## 8. 口径速查（写报告/对话时必须遵守）

- **三层判据**：L1 逐指令机器码字节（描述性，非充分判据）/ L2 INT21 行为序列（主判据）/ L3 执行健康（崩溃 ⇒ parity 不可能成立）。
- **verdict 取值**：`run_failed`（一侧崩溃）/ `byte_diverged` / `byte_aligned`；behavior 层另报。
- **ABI 指纹**：`ret imm16` → 栈参数字节数；Watcom 前 4 参走 AX/DX/BX/CX 不占栈，故不能用栈证据推断所有形参。
- **假函数折叠判据**：体>5000 且 size<64 且比值>200 且入口字节 `00 00` 且非入口符号。
- **报错码速查**：E1037（`(code)` 强转→改 `(char)`，合法 `(code *)` 不动）、E1011（`dos_flags` 未声明）、E1058（typedef 当变量，常见于把 `undefined2 *param_1` 当实参）、E1118（单 TU 超 64KB）、E2120（映像 >1MB）。

---

## 9. 踩坑清单（别再踩）

1. Windows 下 Python 不认 `/d/tmp`，必须写 `D:/tmp/...`；bash 用 `/d/...`。
2. `dual_run_align` 的 `hook_code` 里 `uc.mem_read` 会对未映射取指抛异常、绕过 mem hook——已加保护并记录取指崩溃地址。改动时别破坏这段。
3. G45 生成命令：`build(..., orig_exe=..., collapse_synthetic=True, max_rounds=10)`，**没有** `--shadow-mem`。
4. shadow 模式走单 TU；collapse 后源码 103 万字符 → E1118。要么分片，要么别指望单 TU。
5. 74 桩分诊：29 数据假函数（可折叠）、45 真代码桩（35 连坐误伤、10 真错）。G41 曾因「补 0」让 edit 桩化恶化，后来改为保守闸 + 只审计不自动改。
6. 别对 edit 用 stdout parity：TUI 无 stdout，两边空 → 假通过。
7. DOSBox-X 被沙箱拦（曾 25s timeout + 安全策略拒绝）；不要反复重试，用进程内 VM 并写明证据等级。
8. 折叠首版把 body 换成 `return 0;` 丢花括号触发 E1077；必须 `{ return 0; }`。
9. G45b/c 两个隐藏 bug：栈证据文本混入 `undefined2 *param_1` 当实参；`_val_cexpr` 的 `("s",k)` 分支返回完整声明。修法：只取纯形参名。
10. 想找历史生成命令可从会话 transcript `C:/Users/hezb/.workbuddy/projects/d-Users-Hezb-WorkBuddy-spaces-2026_12_12_09-17-08/f79a39e6-...jsonl` 的 `argumentsDisplayText` 字段抽（不要 `cat` 整份，太大）。
11. G53 CRLF 陷阱：Ghidra 伪代码自带 `\r\n`，Windows `Path.write_text` 会翻倍成 `\r\r\n`（edit 分片多出 1964 行），wcc 报错行号与 `function_ranges(text)` 错位，误桩化无关函数。生成物必须先 `_norm_newlines` 再 `write_bytes`。
12. G53 G41 形参名提取：不能用 `p.split()[-1]`（`char *param_1` → `*param_1` 匹配不到 body），必须用 `\b(param_\d+)\b`。
13. G53 medium 模型：分片影子构建是 `-mm`（far code/near data），所有 asm 助手（含 `capture_flags_`、各 `dos_int21_XX_`）必须 `retf`，用 `ret` 会每次残留 2 字节 CS 跳飞。
14. G54 死循环真相：不是 `while(1)`，是未初始化指针型 `in_stack_*` 写坏栈帧 → `retf` 弹出 DGROUP 段 → 数据段/段 0 当代码执行 → 撞进 `_cstart` 重启。预防三件套：`strip_push_cs_call_args`（必须在 `func_0x` 名字替换**前**调）、`guard_unresolved_in_stack_pointers` 保守桩化、`dual_run_align` 的 `guard_runaway` 早停并报现场。
15. G54 诊断脚本坑：原版函数符号映射不要再加 `load_seg*16`（`_trace_orig_range.py` 曾因此函数名整体错位一轮）；`push cs; call near` 目标计算里 `i` 已是镜像绝对偏移，别再加 `off`。
16. G62/G63 证据窗口坑：`_caller_bounds` 的第二返回值是**窗口长度**，不是相对 `load_base` 的结束偏移（误用会让短函数窗口膨胀数万字节）；Ghidra 的 `unaff_BP` 重叠入口碎片不是真实边界；短碎片常 `jmp` 到非入口共享尾部发 `lcall`，只按 `size` 线性截断会漏掉唯一调用点；合成局部声明必须查「是否已有声明行」，不能搜名字是否出现（阶段 4a 已把名字写进调用实参）。
17. G64 段布局坑：原版 Watcom CRT 用重定位后的 DGROUP 段立即数算首次 `4A` 的 BX（`(stack_top>>4) + dgroup_seg - psp_seg`），不能只把常量替换成运行时 `dgroup_seg` 就完事——影子代码更紧凑会把 DGROUP 放低，导致 BX 偏小、后续堆段全分叉；必须把影子 DGROUP 段对齐到 `shadow_lay["dseg_off"]>>4`。插入前置 `PAD_DGROUP` 会改变 wlink 对 BEGDATA/CODE 的排序，不能假设 DGROUP 线性后移 pad 字节，要读 map 实测斜率迭代收敛。

---

## 10. 文档与记忆索引

| 文档 | 内容 |
|---|---|
| `docs/DUAL_RUN_BYTE_ALIGN.md` | G46 三层判据、实测、根因方向、对照实验、诚实边界 |
| `docs/G47_SHADOW_CHUNKED.md` | G47 shadow×分片修复、medium 模型/para BEGDATA/clibm 踩坑、A/B 实测、下一层障碍 |
| `docs/E2120_ROOT_CAUSE.md` | E2120 定性、2.19MB 实测、折叠修复、同口径对比 |
| `docs/EDIT_74_STUBS_TRIAGE.md` | 74 桩分诊：收益与真假分类 |
| `docs/ABI_CALL_FINGERPRINT.md` | `ret imm16` 指纹与 ABI 审计口径 |
| `docs/STAGE_REVIEW.md` | 阶段评审（A8 等） |
| `docs/VERSION_RUNLOG.md` | 逐轮运行日志（G33–G46） |
| `archive/B-hardware-forensics/README.md` | B 支冻结说明 |
| `../../.workbuddy/memory/2026-12-20.md` | 当日 memory（G46 等） |

---

*生成时间：2026-12-20 17:19 GMT+8。新 session 若状态与本文件不符，先 `git log --oneline -10` 与 `git status --short` 核对，再读 `docs/VERSION_RUNLOG.md` 尾部。*
