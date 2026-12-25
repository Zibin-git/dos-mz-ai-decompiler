# P14 规则冻结与 IR 迁移清单

> 状态：P0-3（2026-12-25）。基线为 `feat/p13-semantic-recovery@2e49f41`（G68–G72）。
> 依据：`docs/P14_SYMPTOM_DIAGNOSIS_PLAN.md` §4 P0-3 / §6 暂缓项。

## 1. 冻结纪律

- `tools/p9_generate.py` 中**不再新增 G73+ 语义补丁规则**，不再为单个样本的 INT21 对齐添加文本后处理。
- 允许的两类例外：
  1. **IR 项渲染能力**：机器流已符号化的抽象项需要 C 表达式输出时，只扩 `_term_cexpr` / `_val_cexpr` 等渲染函数，且必须附合成镜像单测（如 P0-1 的 `lb/hb/and` 项渲染）。
  2. **影子构建/链接基础设施**：G64 段对齐、G66 连续帧等保证影子 exe 可加载的基础设施保持可用，不作为"新规则"扩张。
- P14 的新语义推理一律落在 `tools/machine_flow.py`（机器码 IR）与 `tools/state_checkpoint_compare.py`（状态级证据），并写进证据层/条件层，而不是写进 Ghidra C 文本改写器。
- 任何对 p13 规则的回填改动按 `P14_SYMPTOM_DIAGNOSIS_PLAN.md` §8 执行（默认不回填）。

## 2. G68–G72 逐条迁移映射

| 规则 | 补的丢失信息 | 证据来源 | 当前实现位置 | P14 IR 推理点 | 处置 |
|---|---|---|---|---|---|
| G68 入口形参回退 | Watcom `__regcall` 槽序 ABI；`func_0x` 调用点 Ghidra 无寄存器快照 | 调用者入口块的 `__regcall` 签名 + 调用点机器码寄存器值 | `p9_generate.py:956` 附近 | 条件层：函数签名/调用约定模型由机器码入口块 `mov`/`push` 与 call 站点寄存器快照推导，作为 IR 的函数元数据 | **待替换为 ABI 推理**；p13 实现保留作为影子重建基线 |
| G70 全局宽度回落 | 16 位整数被 Ghidra 误标 `char *`，导致 `f_21eb` 编译失败被桩化 | 机器码 `[imm16]` 访存宽度（word 访问）+ 生成 C 无直接指针消费 | `p9_generate.py:5040, 5156` | 证据层：数据布局/全局符号表从 DGROUP 直接位移访存宽度建索引，供诊断问答与条件树引用 | **待替换为类型恢复 pass**；p13 实现保留 |
| G71 raw thunk AH 恢复 | 内联 `mov ah,4Ah; int 21h` 选了不设 AH 的 raw thunk，AL 重装把 AH 清零 | `machine_flow` 证明 INT21 前 `AX` 高字节为定值 | `p9_generate.py:4380` | 条件层：INT21 服务站点表（地址 + AH + 全寄存器表达式）直接由机器流产出，P14 证据层消费该表 | **待替换为 INT21 服务索引**；服务 thunk 生成保留 |
| G72 重定位段立即数归一 | `mov ax,0x2259` 是 MZ 重定位前 DGROUP 常量，运行时需加装载段 | MZ 装载/重定位模型 + `dseg_para` | `machine_flow.py:575`（`_analyze` 的 `mov reg,imm`） | 证据层：段常量归一规则内建在 IR 抽象值 `("sym","dgroup_seg")` 中，所有地址/段比较按此对齐 | **已进 IR，保留并扩展**；文本侧不再新增特判 |

## 3. p9_generate 规则分类与处置

| 类别 | 代表规则 | 处置 |
|---|---|---|
| 保留（构建/链接基础设施） | G64 DGROUP 段对齐、G66 连续栈帧、G50 前缀规范化、服务 thunk 表 | 保留，保障影子 exe 可编译可运行 |
| 待替换（语义后处理） | G68 入口形参回退、G70 全局宽度回落、G71 raw thunk AH 选择 | 在 P3 由 IR 推理 pass 接管；P0–P2 不删除、不扩张 |
| 已进 IR | G72 段常量归一；P0-1 的 `lb/hb/and` 字节/掩码项渲染 | 以 `machine_flow.py` 为唯一语义来源，p9_generate 仅做渲染 |
| 停更 | 针对 `edit.exe` 单样本的 INT21 序列对齐规则 | 立即停止；P14 指标改为症状诊断五项度量 |

## 4. 与 P0-1 / P0-2 的衔接

- P0-1 已把**分支选路**（常量 `cmp/test` 静态剪枝 + 实测 `trace_edges` 消歧）与**字节/掩码符号化**（`and v,mask`、`lb/hb`）落到 `machine_flow.py`，使条件树与 INT21 实参的每一步都能回指机器码偏移，不再依赖 Ghidra C 文本猜测。
- P0-2 已提供**状态级检查点比较器**（`tools/state_checkpoint_compare.py`）：INT21 全寄存器 + 段相对值 + 关键内存写 + 退出码。它是评估上述任何规则/IR 推理是否真正改善等价性的唯一尺子。
- 后续 P1 的触发条件树、成因排序、受控实验，全部消费 `machine_flow.py` 的 IR 与检查点报告，不再新增文本规则。
