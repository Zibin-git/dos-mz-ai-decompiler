# P1-5 受控实验记录：Invalid parameter - /xxx

- 实验工具：`tools/controlled_experiment.py`
- 机器可读报告：`docs/cases/p14_invalid_parameter_experiment.json`
- 原版：`samples/oss/edit/bin/edit.exe`（SHA-256 `89e0079497e5e55466e6b35c6762707f0af0b6ecb45438efa1627768f14d5f86`）
- 影子：`docs/baselines/g72_shadow.exe`（P0-4 归档的 G72 基线）
- 报警文本子串：`Invalid parameter`
- 报警地址：`0x2cf`（装载镜像偏移，原版）

## 复现命令

```bash
python tools/controlled_experiment.py \
  --orig samples/oss/edit/bin/edit.exe \
  --shadow docs/baselines/g72_shadow.exe \
  --pattern "Invalid parameter" \
  --orig-alarm-off 0x2cf \
  --scenario "prog.exe /X" \
  --scenario "prog.exe /B" \
  --scenario "prog.exe" \
  --scenario 'prog.exe "my file.txt"' \
  --out docs/cases/p14_invalid_parameter_experiment.json
```

## 结果总表

| 场景 | 判定 | 原版输出 / 退出 | 影子输出 / 退出 |
|---|---|---|---|
| S1 `prog.exe /X` | `orig_reproduced_shadow_missed` | `Invalid parameter - /X\r\n` / `1` | 空 / `15` |
| S2 `prog.exe /B` | `orig_eliminated` | 空 / 未退出（停在等待键盘） | 空 / `15` |
| S3 `prog.exe` | `orig_eliminated` | 空 / 未退出（停在等待键盘） | 空 / `15` |
| S4 `prog.exe "my file.txt"` | `orig_eliminated` | 空 / `UC_ERR_FETCH_UNMAPPED` | 空 / `15` |

## 关键发现

1. **R1 已由原版复现支持**：`prog.exe /X` 触发 `Invalid parameter - /X\r\n`，退出码 `1`，并到达报警地址 `0x2cf`；`/B` 与无参数场景不报警。这与条件树中合法开关集合 `{?, B, b, I, i, R, r, H, h}` 的静态结论一致。
2. **G72 影子未复现，且不是“局部偏差”而是命令行未生效**：4 个场景下影子的 INT21 序列完全一致：
   `4A12, 3000, 4A12, 6300, 4A7B, 2524, 3523, 2523, 3D01, 4000, 4000, 4C0F`，
   退出码恒为 `15`。影子没有进入 `/X` 的开关解析分支，而是走了 `3D01`（打开文件）与 `4000` 路径。
3. **与 P0 状态级基线吻合**：原版与影子在第 6 条 INT21 处即分叉（原版 `4A12`，影子 `2524`），对应 P0 基线中第 5 条 `CX 7904 vs 0004`、第 7 条 `mem[0x76ec] FFFE vs CD70` 的早期状态偏差。因此 `orig_reproduced_shadow_missed` 是预期内的诚实结果，不是实验工具故障。
4. **S4 不是有效证据**：原版在 `prog.exe "my file.txt"` 下出现 `UC_ERR_FETCH_UNMAPPED`，属于虚拟环境桩不完整，不能据此判定 R2 被排除或确认。R2 仍标记为未验证。

## 对 A 锁的含义

- 原版是唯一裁决者；影子只用于低成本探索，不能拿影子未报警来否定原版报警。
- 当前 G72 影子**不能**作为该症状的 A 锁等价实验台。要达成 `orig_reproduced_shadow_matched`，需先在机器码 IR / 生成器层面修复命令行参数传递与早期状态偏差（P0-1 已修的 `f_21eb` 仅是其中一处），再重跑本实验。
- 诊断报告中的成因排序与证据引用不受影响（8/8 校验通过），但 R1 的验证状态应表述为“原版已复现、影子未匹配”，不得表述为“双跑等价已锁定”。

## 单测覆盖

`tests/test_p14_p1_controlled_experiment.py`：3 条通过，覆盖合成 MZ 的 INT21 + BIOS 桩、三种裁决（`orig_reproduced_shadow_matched` / `orig_reproduced_shadow_missed` / `orig_eliminated`）以及无影子时以原版为准。
