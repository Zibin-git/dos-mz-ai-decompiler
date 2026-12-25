# P14 样板案例触发条件树：`Invalid parameter - /%s\n`

> 阶段：P1-3。工具：`tools/condition_tree.py`（指令级 CFG + 支配节点切片）。
> 机器码证据归档：`docs/p14_condition_tree_invalid_parameter.json`（12 个必经条件、10 个可选条件、全部节点带地址/文件偏移/指令字节）。
> 发出点：`FUN_1000_0105 @ 0x102cf: mov ax,0x17d`（`b87d01`，文件偏移 `0x1c8f`）。

## 1. 触发条件（合取，全部为必经支配节点）

| # | 分支地址 | 判定指令 | 条件含义 | 标签 |
|---|---|---|---|---|
| C1 | `0x10124` | `test al, al; jne 0x10129` | `FUN_1000_57ec` 返回非 0（「推测」为初始化/语言检测通过）；为 0 则跳到另一条启动路径 | 需实验 |
| C2 | `0x10175` | `cmp ax, 0x32; jne 0x101e4` | `ss:[0x19d4]`（显示模式/适配器号）≠ `0x32`；否则走 `0x10177` 分支 | 需实验 |
| C3 | `0x101c6` | `cmp bx, word ptr [bp-2]; jge 0x10225` | 参数循环未结束：`BX < 参数个数` | 需实验（依赖命令行输入） |
| C4 | `0x101da` | `cmp al, 0x3f; jne 0x1023a` | 首字符 ≠ `'?'`（帮助） | 静态可判 |
| C5 | `0x1023c` | `cmp al, 0x42; jne 0x1025f` | 首字符 ≠ `'B'`（单色） | 静态可判 |
| C6 | `0x10261` | `cmp al, 0x62; je 0x1023e` | 首字符 ≠ `'b'` | 静态可判 |
| C7 | `0x10265` | `cmp al, 0x69; jne 0x1027b` | 首字符 ≠ `'i'`（反色） | 静态可判 |
| C8 | `0x1027d` | `cmp al, 0x49; je 0x10267` | 首字符 ≠ `'I'` | 静态可判 |
| C9 | `0x10281` | `cmp al, 0x72; jne 0x1028b` | 首字符 ≠ `'r'`（只读） | 静态可判 |
| C10 | `0x1028d` | `cmp al, 0x52; je 0x10283` | 首字符 ≠ `'R'` | 静态可判 |
| C11 | `0x10291` | `cmp al, 0x48; jne 0x102bf` | 首字符 ≠ `'H'`（43/50 行） | 静态可判 |
| C12 | `0x102c1` | `cmp al, 0x68; je 0x10293` | 首字符 ≠ `'h'` | 静态可判 |

**C4–C12 汇总**：当前待处理参数的第一个字节 `AL = [DI]`（`0x101d6: mov al, byte ptr [di]`，`DI` 来自 `0x101ce: mov di, [bp+di-0x332]` 参数偏移表）不属于合法开关集合 `{'?','B','b','I','i','R','r','H','h'}`。满足后直接落入 `0x102c3` → `0x102cf` 加载格式串 → `0x102d3: lcall 0x21e6,0x3bb` 显示 → `0x102db: mov ax,1` 退出。

非必经（可选）条件 10 条及路径上的调用站点见归档 JSON；其中 `0x10148`（`cmp word ptr ss:[0x7b88],7`）、`0x101e7`（`cmp ax,0x2b`）、`0x1029a`（`FUN_1000_15e7b` 视频检测）决定走哪条启动分支，但不改变最终报警出口。

## 2. 候选成因映射（待 P1-4 排序与 P1-5 实验）

| 候选 | 现实原因 | 对应条件 | 确认/复现办法 | 标签 |
|---|---|---|---|---|
| R1 | 命令行传了 EDIT 不认识的开关，如 `EDIT /X file.txt` | C3 + C4–C12 | 在隔离 DOS 环境以 `EDIT /X` 运行，观察是否输出 `Invalid parameter - /X` 并退出码 1 | 需实验 |
| R2 | 文件名/路径含空格未加引号，被拆成多个参数，第二段被当作开关 | C3 + C4–C12 | 用含空格路径的命令行复现；对比加引号后是否消除 | 需实验 |
| R3 | AUTOEXEC.BAT / 批处理脚本向 EDIT 传了错误参数 | C3 + C4–C12（参数来源） | 请用户给出实际启动命令或批处理行；检查 `/` 后字符 | 需用户给信息 |

**尚需确认**：`AL` 是参数首字节，而报警格式是 `Invalid parameter - /%s`。`0x102c3: mov ax,di; 0x102c7: lcall 0x21e6,0x3b6` 负责把 `DI` 指向的参数文本加工为 `/%s`，其是否要求首字符为 `/` 需对 `FUN_21e6_03b6` 做进一步静态或动态验证（P1-5）。

## 3. 复现命令

```bash
cd dos-decompiler-platform
python tools/condition_tree.py \
  --exe samples/oss/edit/bin/edit.exe \
  --ghidra D:/tmp/g55_ghidra/ghidra_export.json \
  --func-entry 0x10105 --alarm-site 0x102cf \
  --out docs/p14_condition_tree_invalid_parameter.json
```
