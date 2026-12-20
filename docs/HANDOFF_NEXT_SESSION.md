# 接手文档 — DOS 反编译平台（截至 2026-12-20）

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
| 最新提交 | `4611dc8` G46 真机双跑字节对齐诊断 |
| 工作区 | 干净 |
| main | `a802ff1`（未动，禁止合并） |
| 全量测试 | 236 passed |
| 当前阻塞 | edit 的 recon 启动后第 1246 条取指越界崩溃，parity 无法成立 |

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

---

## 4. 关键产物与路标（都在，重启后可继续用）

| 产物 | 路径 | 大小/说明 |
|---|---|---|
| 原版样本 | `samples/oss/edit/bin/edit.exe` | 178,356 B |
| G45 recon exe | `D:/tmp/g45_v2/build/new.exe` | 130,742 B（当前被双跑的对象） |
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
5. shadow-mem 对照实验：`shadow_mem=True + collapse` 可生成，但编译失败于 `E1118 segment too large`（单 TU 超 64KB），拿不到 exe，无法 A/B。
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

1. **（建议首选）修 shadow-mem + 分片编译兼容**：改 `p9_generate.py` 让 shadow 模式不再走单 TU（或分片携带影子镜像），消掉 E1118，拿到 shadow 版 exe 后重跑 `tools/dual_run_align.py` 做 A/B，验证「缺 shadow-mem 是根因方向」。
2. **备用路线**：换有 stdout 的样本（find）做严格 stdout SHA256 parity——那条路 parity 定义完整，判据不含糊；先确认 find 的 recon exe 是否存在/可复现。
3. **定位崩溃**：对照原版同 PC 行为，查 recon 第 1246 条为何跳到 `0x2768B`——是折叠桩破坏控制流，还是数据假函数的真实调用点被误桩（3 个假函数确有真实调用点）。
4. 修 shadow 后若 exe 能跑，再做 TUI 相关：int10/int16 覆盖是后续大工程，先别扩。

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

---

## 10. 文档与记忆索引

| 文档 | 内容 |
|---|---|
| `docs/DUAL_RUN_BYTE_ALIGN.md` | G46 三层判据、实测、根因方向、对照实验、诚实边界 |
| `docs/E2120_ROOT_CAUSE.md` | E2120 定性、2.19MB 实测、折叠修复、同口径对比 |
| `docs/EDIT_74_STUBS_TRIAGE.md` | 74 桩分诊：收益与真假分类 |
| `docs/ABI_CALL_FINGERPRINT.md` | `ret imm16` 指纹与 ABI 审计口径 |
| `docs/STAGE_REVIEW.md` | 阶段评审（A8 等） |
| `docs/VERSION_RUNLOG.md` | 逐轮运行日志（G33–G46） |
| `archive/B-hardware-forensics/README.md` | B 支冻结说明 |
| `../../.workbuddy/memory/2026-12-20.md` | 当日 memory（G46 等） |

---

*生成时间：2026-12-20 17:19 GMT+8。新 session 若状态与本文件不符，先 `git log --oneline -10` 与 `git status --short` 核对，再读 `docs/VERSION_RUNLOG.md` 尾部。*
