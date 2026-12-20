# A 支：用编译器调用约定指纹拆解"大程序主/子调用关系"

> 日期：2026-12-20。分支 `feat/p13-semantic-recovery`。
> 对应 A 支（12-14 号问题）："大型软件主 function 与调用子 function 关系复杂，
> 能否从编译软件特点（C/C++ 或其它编译器处理主/子调用的特征指纹）查资料解决。"

## 0. 结论（先看这里）
查资料 + 真机验证后，找到一个**稳定、可机器码验证**的指纹：
`ret imm16`（机器码 C2）在返回时由**被调函数清栈**，其立即数 = 该子函数的**栈参数字节数**。
这是"主调函数向子函数压了几个栈参数"的硬证据，直接来自机器码，不依赖 Ghidra 伪代码
对形参的还原（伪代码常把寄存器参数与栈参数混淆，正是主/子关系错乱的根源之一）。

已落地为工具 `tools/machine_flow.py::call_convention_profile()` + CLI，并写入还原报告
字段 `abi_call_fingerprint`（纯 finding 旁证，不参与生成，零回归）。

## 1. 资料依据（查资料部分）
| 来源 | 关键结论 |
|---|---|
| Agner Fog, *Calling conventions for different C++ compilers and operating systems*, Table 5 (16-bit) | 16 位：Watcom `__watcall` = AX/DX/BX/CX 四寄存器传参 + callee 清栈；Borland register = AX/DX/BX + Pascal 顺序 + callee 清栈；MS fastcall = AX/DX/BX + 返回指针在 BX；cdecl = caller 清栈 |
| dyncall calling convention manual (Table 14/15) | callee 清栈的函数"在返回前解堆栈"，`ret imm16` 的立即数即栈字节数；Watcom 前四参数走寄存器、余者入栈 |
| x86.onthefive.com/callconv.php | 16-bit cdecl 由 caller 清栈（裸 `ret`）；pascal/fastcall 由 callee 清栈(`ret N`) |

推论：**裸 `ret`(C3) 与 `ret imm16`(C2) 的区分，就是"谁清栈"的机器码指纹；
`ret imm16` 的立即数就是子函数栈参数字节数。**

## 2. 真机验证（三个样本，未造假）
| 样本 | 函数数 | C2(callee清栈) | C3/CB(caller清栈) | 主导约定 | 可信 callee函数 | 假阳性(suspect) |
|---|---|---|---|---|---|---|
| find | 100 | 1 | 99 | caller_clean | 1（`FUN_1000_0340` 栈参数 4 字节） | 0 |
| mode | 129 | 1 | 124 | caller_clean | 1（栈参数 2 字节） | 0 |
| edit | 826 | 89 | 310 | caller_clean | 80 | 9 |

解读：
- 三个样本绝大多数函数是"裸 ret / 全寄存器传参"——这与 `__watcall` 前四参数走寄存器吻合：
  没有栈参数的函数自然用裸 `ret`，不需要 `ret imm16`。
- 少数带栈参数的函数才出现 `ret imm16`，其立即数给出栈参数字节数（4/2/8…）。
- edit 的 9 个 suspect（如 178、18493、53385 字节）是线性扫描把数据字节误读成 C2，
  已用"16 位栈参数 ≤128 字节且 word 对齐"闸门剔除，不当硬证据。

## 3. 对主/子调用关系的价值
1. **旁证实参个数**：Ghidra 伪代码把子函数形参搞错时，用被调函数 `ret imm16` 的字节数
   可反推"主调压了几个栈参数 word"，作为 `p9_generate` 栈实参恢复的独立旁证。
2. **校验调用约定**：把机器码推断的 dominant 约定与 `compiler_fingerprint` 的字符串结论
   交叉核对（两路独立证据才成结论，符合车间既有原则）。
3. **大程序降噪**：先按 `ret imm16` 圈定"真正带栈参数"的子函数，缩小人工核对范围。

## 4. 诚实边界
- 线性扫描可能把数据字节误当 `ret imm16` → 用 suspect 闸门 + 要求与 Ghidra 函数体 size
  交叉核对；本工具输出是 candidate/旁证，不单独当硬证据。
- `ret imm16` 只覆盖"带栈参数"的子函数；全寄存器传参的函数不会留下此指纹（靠 C3 计数
  与 ABI 前缀推断）。
- 本次只做 finding 工具 + 报告字段，未改动实参恢复/降级逻辑；是否将指纹接入生成闭环
  （例如校正 loose 参数）留待下一步真机对比循环验证后再定，避免无证据的回归。

## 5. 复现命令
```bash
# 单样本指纹
python tools/machine_flow.py samples/oss/find/bin/find.exe \
    D:/tmp/p13_export_v4/find/ghidra_export.json
# 还原报告里含 abi_call_fingerprint 字段
python tools/p9_generate.py --ghidra D:/tmp/p13_export_v4/find/ghidra_export.json \
    --out D:/tmp/a_branch_check/find_recon.c \
    --report D:/tmp/a_branch_check/find_report.json \
    --orig-exe samples/oss/find/bin/find.exe
# 单测
python -m pytest tests/test_p13_abi_call_fingerprint.py -q
```

---

## 6. 任务2: ret imm16 证据接入参数决策 (G44, 2026-12-20)

上一版留的问题"是否把指纹接进生成闭环"这轮做了——但**结论是只接审计、不自动校正**，
因为真机数据否定了"直接拿 ret imm16 校正 loose"的做法:

- edit 主导约定是 **caller_clean (cdecl)**: 80 个 callee-clean 函数与 102 个 loose 函数
  **零交集** → 对 loose 根本没有可用证据;
- 这 80 个 callee-clean 里有 68 个 `stack_bytes != ghidra 形参数*2`, 原因是 Watcom
  `__watcall` 前 4 参走 AX/DX/BX/CX **不占栈**, 栈字节数 != 参数总数*2。直接相除会
  系统性误判——和 G41"补 0"回归是同一类错误, 不能做。
- 有 16 个"0 形参但 ret imm16>0"的函数 (疑似漏栈参数), 但缺调用点双证据, 单独提升
  会重演 G41 回归, 只标不提。

落地 `p9_generate.abi_stack_arg_audit()` → report 字段 `abi_stack_arg_audit`, 三类清单:
`loose_with_stack_evidence` (可校正交集)、`missing_stack_args` (疑似漏参数)、
`register_arg_explained` (寄存器参数不占栈的正常现象)。纯审计, 零副作用; 闭环若要
校正须显式 `force_unloose` 点名 + 真机双跑裁决。find 实测 verdict=insufficient
(0 loose / 1 callee-clean), 如实反映"无校正空间"。5 条单测。

## 7. 任务1: edit 分段构建桩化回归修复 (G43)

edit 大程序走分段 `emit_parts`, 两个系统性 bug 造成大量桩化 (round1 667 错误):

- **G43a `(code)` 误增强转**: Ghidra 把字节数组写译成 `(code)((char)x+y)`, 而 PRELUDE
  里 `code` 是函数类型 `typedef long code();` (非标量), 强转触 WATCOM E1037 (92 处)。
  全程序 `(code)(` 100% 是这种字节写、0 处合法函数指针构造 (合法形态是 `(code *)`),
  故 normalize() 里裸 `(code)(` → `(char)(`; `(code *)` 不受影响, 间接调用语义不变。
- **G43b 分段漏声明 dos_flags**: `emit_c` 单段路径声明了 asm INT21 thunk 捕获 FLAGS 的
  `dos_flags`, 但 `emit_parts` 漏了 → 用它的 part 全部 E1011 未声明而桩化 (60 处)。
  按 g_* 同构修复: 首片定义、其余 extern, 链接期共享。

**同口径验证** (同机器、同导出、同 max_rounds=10, git stash 对比):
| 版本 | compile_ok | stub | round1 错误 | 轮数 |
|---|---|---|---|---|
| 基线 d9ae705 | False | 124 | 667 | 10 |
| G43 后 | False | 74 | 608 | 7 |

E1037 与 dos_flags E1011 均归零, round7 编译错误清零。find 无回归 (compile_ok / stub 2)。
4 条单测。**诚实边界**: edit 最终仍 compile_ok=False, 但失败原因已不是编译桩化,
而是链接期 `E2120: application too large to run under DOS` —— 分段后程序超出 DOS
内存模型, 属独立边界问题, 本轮未解决 (fitness / parity 无从谈起, 如实记 no parity)。
剩余 74 桩为 G41 保守机制外的复杂函数, 边际收益递减, 本轮不再深挖以免引入回归。
