# 症状诊断报告

- **现象**：启动 EDIT 时弹出 Invalid parameter - /xxx 并立即退出
- **样本**：`samples/oss/edit/bin/edit.exe`（SHA-256 `89e0079497e5e55466e6b35c6762707f0af0b6ecb45438efa1627768f14d5f86`）

## 发出点

- 字符串：`Invalid parameter - /%s\n`（地址 `0x3270d`，文件偏移 `0x240cd`，字节 `496e76616c696420706172616d65746572202d202f25730a00`）
- 引用：`FUN_1000_0105 @ 0x102cf`（`mov ax, 0x17d`，字节 `b87d01`）

## 成因排序（Top-N）

### 1. 命令行传了 EDIT 不认识的开关  `需实验`

- 现实原因：EDIT 的开关解析循环只接受 /?, /B,/b, /I,/i, /R,/r, /H,/h；其余首字符直接落入 0x102c3 的非法参数出口。
- 对应条件：C3, C4-C12
- 证据（已校验）：
  - `string` @ `0x3270d` → `Invalid parameter - /%s\n`
  - `bytes` @ `0x102cf` → `b87d01`
  - `bytes` @ `0x102d3` → `9abb03e621`
  - `bytes` @ `0x101d8` → `3c3f`
  - `bytes` @ `0x102bf` → `3c68`
- 怎么确认 / 复现：
  1. 在隔离 DOS 环境用 `EDIT /X` 运行原版 exe，观察是否输出 Invalid parameter - /X 且退出码为 1。
  2. 改成合法开关 `EDIT /B` 复跑，观察报警是否消除。

### 2. 文件名或路径含空格未加引号，被拆成两个参数  `需实验`

- 现实原因：带空格路径未加引号时，第二段会被当作额外参数进入开关解析循环；若其首字符不在合法集合内即报此警。
- 对应条件：C3, C4-C12
- 证据（已校验）：
  - `bytes` @ `0x101c3` → `3b5efe`
  - `bytes` @ `0x102cf` → `b87d01`
- 怎么确认 / 复现：
  1. 用含空格的未加引号路径启动 EDIT，观察报警文本中的 /%s 是否为路径第二段。
  2. 给路径加引号后复跑，观察报警是否消除。

### 3. AUTOEXEC.BAT 或批处理脚本传错了参数  `需用户给信息`

- 现实原因：用户实际启动命令来自脚本而非手工输入，参数在脚本中被拼错或带多余字符。
- 对应条件：C3, C4-C12
- 证据（已校验）：
  - `bytes` @ `0x102cf` → `b87d01`
- 怎么确认 / 复现：
  1. 请用户提供实际执行的命令行或 AUTOEXEC.BAT 中 EDIT 那一行。
  2. 核对 `/` 后的字符是否属于 /? /B /I /R /H 集合。

## 受控实验验证（A 锁）

- 实验报告：`docs/cases/p14_invalid_parameter_experiment.json`
- 结论：原版在 prog.exe /X 下复现报警，G72 影子未匹配；当前状态为 orig_reproduced_shadow_missed，不以影子结论替代原版裁决。
- `S1` `prog.exe /X` → `orig_reproduced_shadow_missed`：原版 `Invalid parameter - /X\r\n` / 影子 ``
- `S2` `prog.exe /B` → `orig_eliminated`：原版 `` / 影子 ``
- `S3` `prog.exe` → `orig_eliminated`：原版 `` / 影子 ``
- `S4` `prog.exe "my file.txt"` → `orig_eliminated`：原版 `` / 影子 ``

## 未决项 / 还需什么信息

- 0x102c7: lcall 0x21e6,0x3b6（推测为参数文本格式化）是否需要首字符为 `/`，待在 IR 层核对。
- C1 (0x10124) 与 C2 (0x10175) 依赖运行时初始化/显示模式，需在受控实验中固定环境后复核。
- P1-5 已做原版复现与影子实验：prog.exe /X 原版输出 Invalid parameter - /X 且退出码 1；G72 影子未复现（orig_reproduced_shadow_missed），4 个场景影子 INT21 序列完全一致且退出码 15，说明当前影子未按命令行分支，不能作为该症状的 A 锁等价实验台。
- R2（未加引号含空格路径）在原版下触发 UC_ERR_FETCH_UNMAPPED，尚未得到干净的原版复现，不能标记为已验证。

## 校验统计

- 引用校验：8/8（100%）
- 未校验即展示：0
