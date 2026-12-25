# P14 样板案例事实包：命令行参数报警

> 阶段：P1-1（2026-12-25）。目标：`samples/oss/edit/bin/edit.exe`。
> 工具：`tools/symptom_locator.py`（字符串 + 重定位后机器码 xref）、`D:/tmp/g55_ghidra/ghidra_export.json`（Ghidra 函数表/字符串表，仅作索引，不信任其伪代码字符串绑定）。

## 1. 目标摘要（证据基线）

| 项 | 值 |
|---|---|
| 文件 | `samples/oss/edit/bin/edit.exe`（FreeDOS EDIT） |
| 大小 / SHA-256 | 178356 / `89e0079497e5e55466e6b35c6762707f0af0b6ecb45438efa1627768f14d5f86` |
| MZ 头 | `cparhdr=412` → `hdr=0x19c0`；`cp=349`、`cblp=180` → 装载镜像 `0x29ef4` 字节；`ss=0x2b30`、`cs=0x19c4`、`ip=0x00fe`；重定位项 `crlc=349` @ `0x001e` |
| 装载模型 | `dos_vm.PSP_SEG=0x0812`，`load_seg=0x0822`；Ghidra `load_base=0x10000`，故 Ghidra 地址 = `0x10000 + 镜像偏移`，运行时线性地址 = `0x8220 + 镜像偏移` |

## 2. 首选串 `Cannot open printer file` 的调查结论（如实记录）

| 项 | 证据 |
|---|---|
| 字符串 | `Cannot open printer file`（24 字节含 NUL） |
| Ghidra 地址 / 镜像偏移 / 文件偏移 | `0x3297c` / `0x2297c` / `0x2433c` |
| 文件字节 @ `0x2433c` | `43616e6e6f74206f70656e207072696e7465722066696c6500` |
| 机器码 xref | **0 处**。在 897 个已知函数体、1957 个 `mov/lea imm16` 站点中，按全部 322 个候选段常量推导出的段:偏移组合均无匹配；整镜像搜索偏移 `0x03ec` 的立即数字节 `ec 03` 仅 2 处且均非 `mov/lea` 指令 |
| 标签 | `未发现直接机器码引用`（可能为未链接打印模块残留或运行时构造，需实验才能确认；不能作为"有发出点"的样板） |

因此按"证据优先、不造假"原则，**P1 样板案例改用有唯一机器码 xref 且可在隔离 DOS 环境复现的报警** `Invalid parameter - /%s\n`（备选 `Could not load %s`，xref `FUN_1000_0cc2 @ 0x10d64: mov ax,0x3c0`，字节 `b8c003`）。

## 3. 样板串事实包：`Invalid parameter - /%s\n`

### 3.1 字符串证据

| 项 | 值 |
|---|---|
| 字符串 | `Invalid parameter - /%s\n`（含 `%s` 格式符；典型用户现象："EDIT 启动就报 Invalid parameter - /xxx"） |
| Ghidra 地址 / 镜像偏移 / 文件偏移 | `0x3270d` / `0x2270d` / `0x240cd` |
| 文件字节 @ `0x240cd` | `496e76616c696420706172616d65746572202d202f25730a00`（24 字节含 NUL） |
| 段:偏移 | `0x2a7b:0x017d`（运行时线性 `0x2a92d` = `0x8220 + 0x2270d`） |

### 3.2 唯一交叉引用（机器码证据）

| 项 | 值 |
|---|---|
| 函数 | `FUN_1000_0105`（Ghidra 入口 `0x10105`，镜像偏移 `0x105`，size 901） |
| 指令地址 | Ghidra `0x102cf`（镜像偏移 `0x2cf`，文件偏移 `0x1c8f`） |
| 指令 / 字节 | `mov ax, 0x17d` / `b87d01` |
| 紧邻发出调用 | `0x102d3: lcall 0x21e6, 0x3bb` / `9abb03e621`（「推测」为打印/报错例程，接受 `AX`=格式串偏移、`SS:AX/DX` 参数） |
| 后续退出 | `0x102d8: add sp,8`；`0x102db: mov ax,1`；`0x102de: ljmp 0x21e6:0x3dd`（带错误码 1 退出） |
| 标签 | `静态可判` |

### 3.3 调用链（树状，逐层标注依赖）

```
MZ 入口 0x21e6:0x00FE   [镜像 0x19d3e / Ghidra 0x29d3e; 字节 eb35]
 └─ jmp 0x29d75         [初始化 DGROUP 段 0x2a7b、堆栈、内存检查]
     └─ jmp 0x2cb84     [镜像 0x1cb84]
         └─ lcall 0x822:0x0000 @ 0x2cbb4   [字节 9a00002208]
             └─ FUN_1000_0006 (Ghidra 0x10006, size 151)
                 └─ call 1000:0105 @ 0x10097  [Ghidra calls 表确认]
                     └─ FUN_1000_0105 (Ghidra 0x10105, size 901)
                         ├─ 参数分支: 0x102bf cmp al,0x68 / je 0x10293 ('/H' 等开关)
                         ├─ 0x102cf mov ax,0x17d   ; "Invalid parameter - /%s\n"
                         ├─ 0x102d3 lcall 0x21e6,0x3bb ; 显示报警
                         └─ 0x102db mov ax,1 / 0x102de ljmp 0x21e6:0x3dd ; 退出
```

### 3.4 条件线索（待 P1-3 展开）

- `0x102bf: cmp al,0x68; je 0x10293`：参数首字符为 `0x68`（`'h'`/`'H'`）时跳转，未命中则落入参数报错路径附近；
- `0x102c3: mov ax,di; 0x102c5: mov dx,ds; 0x102c7: lcall 0x21e6,0x3b6`：把非法参数片段压栈后参与格式化；
- 完整条件树需从 `FUN_1000_0105` 入口对命令行参数解析做反向切片（P1-3）。

## 4. 复现命令

```bash
cd dos-decompiler-platform
python tools/symptom_locator.py \
  --exe samples/oss/edit/bin/edit.exe \
  --ghidra D:/tmp/g55_ghidra/ghidra_export.json \
  --symptom "Invalid parameter" --out D:/tmp/p14_invalid_facts.json
```

输出应给出 `xrefs=[1]`，`function=FUN_1000_0105`，`site=0x102cf`，`insn_bytes=b87d01`。
