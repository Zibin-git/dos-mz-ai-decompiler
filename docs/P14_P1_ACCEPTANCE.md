# P1 端到端验收记录

- 案例：`p14-invalid-parameter-01`，真因：`R1`
- 真因依据：原版在 prog.exe /X 下复现 Invalid parameter - /X 且退出码 1，/B 消除
- 总判定：`p1_closed_loop_pass_with_shadow_gap`

## 链路各阶段

1. 症状定位：字符串 `0x3270d`，引用 `0x102cf`，校验通过 `True`
2. 支配条件树：节点 `14`，必经条件 `12`，可选条件 `10`
3. 诊断报告：排序 `R1, R2, R3`，引用 `8/8`
4. 受控实验：判定 `{'S1': 'orig_reproduced_shadow_missed', 'S2': 'orig_eliminated', 'S3': 'orig_eliminated', 'S4': 'orig_eliminated'}`；原版复现 `['S1']`；影子匹配 `[]`
5. 多轮问答：`2` 轮收敛到 `R1`，引用 `5/5`

## 指标报数

| 指标 | 结果 | 目标 |
|---|---|---|
| Top-1 命中 | `True` | 持续跟踪 |
| Top-3 命中 | `True` | 样板必中 |
| 证据校验通过率 | `100%` | 100% |
| 未锁定误报 | `0` | 0 |
| 平均交互轮数 | `2` | 越少越好 |
| 原版可复现率（有效场景） | `100%` | 持续跟踪 |
| A 锁影子匹配 | `False` | 未达成，如实标记 |

## 诚实结论

- 原版已复现/消除关键结论，多轮问答收敛且引用全通过；但 G72 影子未匹配原版报警（orig_reproduced_shadow_missed），A 锁等价未达成，不得以影子结论替代原版裁决。
- `S4 prog.exe "my file.txt"` 因原版出现 `UC_ERR_FETCH_UNMAPPED`，不计入有效场景与指标；R2 仍为未验证。
