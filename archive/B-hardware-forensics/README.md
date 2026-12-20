# B 支归档（硬件控制类工作线）

> 冻结日期：2026-12-20。用户指令：「B 支暂时不推进不进入 report，隔离进 archive，直到我另行通知。」

## 这是什么
用户把未来工作分成三条线：A（大型软件主/子调用关系）、B（硬件控制类 1-11 号问题）、C（COM 与 EXE 区别）。
本目录是 **B 支** 的归档区。冻结期内：不推进、不进入任何 report、不改车间主线。

## 归档内容
| 文件 | 原位置 | 职责 |
|---|---|---|
| `HW_SAMPLE_REPEAT_FINDINGS.md` | `docs/` | REPEAT.EXE 电路引脚/端口基址/三层虚拟化边界 finding |
| `test_p13_g42_hw_trace_forensics.py` | `tests/` | G42 硬件指印三处修复单测（COM / 32 位前缀 / 通用端口降级） |

## 保留在原位、但已标注冻结的部分
`tools/hw_trace_forensics.py` **未移动**：`ctrg_extract.py` 与 `test_p10_tools.py` 依赖它的纯函数
（`RE_OUT`/`RE_IN`/`parse_port_arg`/`port_label`/`scan_pseudocode` 等），移走会破坏现有测试。
已在文件头加 `[B 支冻结]` 标注。冻结期内不再给它加功能、不再写进 report。

## 如何恢复（可回退）
1. `git mv archive/B-hardware-forensics/HW_SAMPLE_REPEAT_FINDINGS.md docs/`
2. `git mv archive/B-hardware-forensics/test_p13_g42_hw_trace_forensics.py tests/`
3. 删掉 `tools/hw_trace_forensics.py` 文件头的 `[B 支冻结]` 标注。
4. `pytest tests/ -q` 确认恢复后 207 passed。

> 注：G42 的三处修复代码本身仍在 `hw_trace_forensics.py` 内且继续被依赖；本次只归档「支线资产」，不回退已合并的修复。
