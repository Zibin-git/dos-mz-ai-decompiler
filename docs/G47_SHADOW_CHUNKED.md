# G47：影子 DGROUP + 分片编译兼容（shadow-mem × edit 大样本）

## 问题

G46 把 edit recon 的阻塞定位到「G45 没开 shadow-mem」，但 shadow 对照版
（`shadow_mem=True + collapse`）在单 TU 编译时撞 `E1118 segment too large`
（代码段 >64KB），拿不到 exe，根因方向无法用 A/B 证死。

## 修复：shadow 大样本走分片

`tools/p9_generate.py` 改动（通用机制，不硬编码样本/函数）：

1. `emit_parts` 支持影子参数：`shadow_globals`（DGROUP 命名全局别名宏，**每片都要发**，
   因为宏是 TU 局部）、`code_relocs`（仅首片发 `relocate_code_tables`）、
   `zero_init_globals`（仅首片零初始化非别名全局）、`emit_main`；`compile_cc` 支持附加
   `flags`。
2. `build()`：shadow 大样本（总行数 >40000 或源码体量 >200000 字符）不再单 TU，走分片
   路径；小样本（如 find ~9 万字符）保持原单 TU small model 行为不变。
3. 分片模型选 **medium（`-mm`：far code + near data）**，不是既有普通分片用的 large：
   - large 的数据指针也变 far，伪代码里的 near 绝对偏移/函数指针调用会跑飞（实测：
     启动代码 `call far [bp-0x14]` 跳到垃圾段执行全 0）；
   - medium 代码可分多个 far 段满足 64KB 上限，同时数据保持 2 字节 near、DS=DGROUP，
     与影子 DGROUP 绝对偏移别名一致。
4. 启动桩 `emit_shadow_asm(..., large_code=True)`（far code 模式）：
   - `extrn entry_:far` / `relocate_code_tables_:far`（far call）；
   - 定义 `_big_code_` 标记（对应 small model 的 `_small_code_`）；
   - **SHADOW 段用 `para public 'BEGDATA'`**：far-code 链接会拉 clib，其 `_NULL`/
     `_AFTERNULL` 也属 BEGDATA 会抢占 DGROUP 头部；且前一段代码地址非段对齐时 wlink
     会给 DGROUP 非零组偏移（`1c90:0004`），near 偏移整体 +4。para 对齐 + BEGDATA +
     首目标文件，实测 SHADOW 稳定落在 `DGROUP:0000`。
5. 链接：`link_shadow` 支持显式 `library`（medium → `clibm`）；新增
   `link_shadow_objs`（带未定义符号自动补桩，与 `link_objs` 同构）；`parse_shadow_map`
   接受 `BEGDATA` 类。

## 实测（edit，同导出、collapse、max_rounds=10）

| 项 | G45（无 shadow，large 分片） | G47（shadow，medium 分片） |
|---|---|---|
| compile_ok | True | **True**（19 片，第 5 轮清零） |
| stub_count | 77 | 77（不带 real_int21）/ **76**（带 real_int21） |
| asm/link | link_ok | **asm_ok=True, link_ok=True** |
| exe 大小 | 130,742 B | 129,154 B（带 real_int21） |
| SHADOW 落位 | 无 | **DGROUP:0000**，size 0xAE70（44,656 B） |

产物：`D:/tmp/g47_shadow_medium_i21/build/new.exe`，报告
`D:/tmp/g47_shadow_medium_i21_report.json`。

## A/B 双跑（进程内 Unicorn，max-insn=30000）

| 跑法 | L3 健康 | L2 INT21 | 关键事实 |
|---|---|---|---|
| G45 无 shadow（G46） | **recon 第 1246 条取指 0x2768B 崩溃** | 0 对齐后分叉 | 启动阶段就崩 |
| G47 shadow（不带 real_int21） | 13622 条内未崩，遇 int 22 停 | 0 次 | 启动 13590 条（含 BSS 清零 13580 条 `rep stosb`）→ 进 `entry_` → `swi(0x21)` 占位调用跳到 `_DATA` 区（`DS:0xAEDC`，`__dos_swi_ptr` 地址）执行数据字节后 `int 22h` |
| G47 shadow + `real_int21=True` | **30000 条内未崩**（both_running） | recon `[4AA8, 3000]` vs orig `[4A12, 3000, 4A12, ...]` | 已真实发出 INT21；AH 序列前两个 `4A,30` 与原版一致 |

**根因方向结论**：补齐 shadow-mem 后，G45 的「启动阶段取指越界崩溃」消失，recon 能跑到
`entry_` 并发出真实 INT21 调用——「缺 shadow-mem」是 G45 崩溃的根因得到 A/B 支持。
但 parity 仍未成立（behavior_diverged），暴露出的是 recon C 本身的近似边界（见下）。

## 发现的下一层障碍（非 shadow 问题）

1. **`4AA8` vs `4A12`**：原版启动代码用 DS=PSP 读 `[0x0002]`（内存顶段）做内存大小检查；
   Ghidra 把段前缀访问拍平后，recon 的 `entry_` 入口 DS 被启动桩设成 DGROUP，读成
   `DGROUP:0002`。另外 `unaff_DS` 等寄存器输入在 `entry` 里仍是未初始化局部。
2. **36382 条后跳 `0000:2B60`**：Watcom 退出回调记录（DGROUP:0x7946 起 6 字节记录：
   flag/priority/offset/seg）里是 far 指针；Ghidra 生成 `(*(code *)*param_1)(0x29c4)`，
   `*param_1` 取 2 字节 int 再转 far `code *`，seg 变成 0 → 跳到 `0:2b60` 执行全 0。
   需按 4 字节 far 指针恢复并重定位到 recon 对应代码段（与 `code_table_relocations`
   同思路，但对象是 DGROUP 内 far 回调记录）。

## 诚实边界

1. 仍是进程内 Unicorn 半虚拟证据，不是真机 DOSBox-X 验收。
2. L1 逐字节：recon 从自建 `_cstart_` 起步（首条 `bbbd1c` vs 原版 `eb35`），index 0 即
   分叉——重编译+自建启动桩本就如此，L1 仅描述性，不作 parity 判据。
3. L2 的 `4AA8` 与 `4A12`：AH 都是 4A（DOS 4A 的 AL 不是入参），但当前判据按 (AH,AL)
   比较，如实记为 diverged；AL 差异反映上述 PSP/DGROUP 语义偏差，不当作通过。
4. 30000 条预算内 recon 未到原版 int10（orig 在 9672 条停在 int10）；edit 是 TUI，
   int10/int16 覆盖仍是后续大工程。
5. 结论只到「shadow 消除启动崩溃」，**不声称语义等价或 parity**。

## 复现

```bash
cd /d/Users/Hezb/WorkBuddy/spaces/2026_12_12_09-17-08/dos-decompiler-platform
python - <<'PY'
import sys; sys.path.insert(0, 'tools')
import p9_generate as P
res = P.build('D:/tmp/p13_g33_edit/ghidra_export.json',
              'D:/tmp/g47_shadow_medium_i21/recon.c',
              orig_exe='samples/oss/edit/bin/edit.exe',
              collapse_synthetic=True, shadow_mem=True, real_int21=True,
              max_rounds=10)
print(res['compile_ok'], res['stub_count'], res['shadow']['map'])
PY
python tools/dual_run_align.py samples/oss/edit/bin/edit.exe \
  D:/tmp/g47_shadow_medium_i21/build/new.exe --max-insn 30000 \
  --json data/analysis_out/p13_dual_align/edit_orig_vs_g47_shadow_i21.json
```

测试：`tests/test_p13_g47_shadow_chunked.py`（4 条：分片影子发射、reloc 仅首片、
far-code 启动桩、BEGDATA map 解析）。
