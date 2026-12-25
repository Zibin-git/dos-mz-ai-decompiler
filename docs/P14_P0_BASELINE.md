# P14 P0 验收与基线归档

> 提交：`5e6c395`（分支 `feat/p14-symptom-diagnosis`，2026-12-25）
> 说明：P0 修的是验证尺子与机器流精度，未改重建生成器；基线对照物沿用 p13 末期的 G72 影子 exe，并归档到仓库以保证可复现。

## 1. 验收结果

| 项 | 结果 |
|---|---|
| 全量单测 | `322 passed, 11 subtests passed`（新增 17 条：P0-1 13 条、P0-2 4 条） |
| P0-1 精度 | 常量 `cmp/test` 剪枝、实测 `trace_edges` 消歧、`and`/`lb`/`hb` 符号化；`f_21eb` 在 `0x1fd5d` 的 AX/DX 可渲染为含 `0x1000` 与 `& 0xf` 的 C 表达式 |
| P0-2 检查点比较器 | 支持 INT21 全寄存器、相对 DGROUP 段值、指定 DGROUP 内存写、检查点内存快照与退出码；已接入双跑脚本 |
| P0-3 规则冻结 | `docs/P14_RULE_FREEZE_IR_MIGRATION.md`：G68–G72 逐条映射与 p9_generate 分类处置 |

## 2. 复现命令

```bash
cd dos-decompiler-platform
# 1) 全量单测
python -m pytest tests -q --basetemp=D:/tmp/pytest_p14_all1

# 2) 状态级检查点比较器（独立 CLI）
python tools/state_checkpoint_compare.py \
  samples/oss/edit/bin/edit.exe docs/baselines/g72_shadow.exe \
  --out D:/tmp/p14_p0_cp.json --mem-read 0x76ec --mem-read 0x76ee

# 3) 双跑基线（INT21 序列 + 检查点报告，结果已存 docs/p14_p0_baseline.json）
python tools/dual_run_compare.py \
  samples/oss/edit/bin/edit.exe docs/baselines/g72_shadow.exe \
  200000 docs/baselines/g72_shadow.map > docs/p14_p0_baseline.json
```

归档物：`docs/baselines/g72_shadow.exe`、`docs/baselines/g72_shadow.map`、`docs/p14_p0_baseline.json`。

## 3. 基线结论（诚实记录，不粉饰）

- **INT21 序列**：前 5 条 AH 与原版一致（`4A12, 3000, 4A12, 6300, 4A7B`）；原版共 7 条，重建共 12 条，第 6 条分叉为 `4A12` vs `2524`。
- **状态级检查点**：`matched_checkpoints = 0 / 7`，`verdict = diverged`。此前只看 AH 得出的"5 连中"并不等于状态等价：
  - 第 1 条：`CX` `7584` vs `0000`，`DS_rel/ES_rel` `DD97` vs `0000`（原版初始化阶段临时段未复现）；
  - 第 5 条：`CX` `7904` vs `0004`（AH 同为 `4A7B`，但入参不同）；
  - 第 7 条：`mem[0x76ec]` `FFFE` vs `CD70`（堆顶全局变量不一致）；
  - 退出码：原版未到 `4C` 终止（`None`），重建 `0x0F`。
- **对 P1 的意义**：诊断平台只承诺按问题锁定路径，不承诺全量等价。此基线证明检查点比较器能暴露旧指标看不见的偏差，是后续"影子探索 + 原版裁决"的可信起点。

## 4. 证据等级

进程内 Unicorn 半虚拟双跑（`dos_vm.DosVM`），非真机 DOSBox-X；段值按运行时 DGROUP 段相对归一，布局寄存器（CS/IP/SP/BP）单列 `layout_diffs`，不参与语义等价判定。
