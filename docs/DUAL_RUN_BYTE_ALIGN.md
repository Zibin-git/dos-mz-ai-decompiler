# 真机双跑字节对齐诊断（G46）

## 目标与口径修正

G45 诚实边界留下的问题：recon 能生成 DOS exe，但「原版和还原版字节对字节
一样（真机双跑）还没验证」。本轮做这件事，但先修正了口径。

对 edit 这类**全屏 TUI**（int16h 直读键盘、无 stdout），传统 stdout SHA256
parity 对两边都空 → 天然假通过，**不成立**。于是改用更底层的三层判据：

| 层 | 判据 | 意义 |
|---|---|---|
| L1 机器码字节 | 逐指令 (CS:IP + 机器码字节) 对齐 | 描述性；对重编译**不是**充分判据 |
| L2 INT21 行为 | AH/AL 服务调用序列对齐 | 主判据（程序对外字节级行为） |
| L3 执行健康 | 是否崩溃 | recon 崩溃则 parity 不可能成立 |

诚实点：**重编译产物的机器码本就不可能逐字节相同**（编译器/布局差异），
所以 L1 divergent 不等于语义不等价；它只用来定位分叉点。真正致命的是 L3。

## 工具

`tools/dual_run_align.py` —— `TraceDosVM` 复用 `dos_vm.DosVM` 的加载/INT21
服务层，自己挂 `UC_HOOK_CODE` / `UC_HOOK_INSN_INVALID` / `UC_HOOK_MEM_INVALID`
记录逐指令机器码、非法指令、越界访问。不改核心 `dos_vm.py`（零回归）。
CLI：

```
python tools/dual_run_align.py <orig.exe> <recon.exe> --max-insn 5000 --json OUT
```

## 实测（edit 原版 vs G45 recon）

| 项 | 值 |
|---|---|
| verdict | **run_failed** |
| L1 机器码字节 | diverged（对齐 2/1246 条） |
| L2 INT21 行为 | diverged |
| L3 执行健康 | **recon_crashed** |
| 入口字节 | 前 2 条完全相同（`eb35 fb`，Watcom CRT 桩一致） |
| 第一处分叉 | 第 3 条指令：原版 `b97b2a` vs recon `b95126` |
| INT21 序列 | 原版 `4A12,3000`；recon `4A12,3000,3502,2502` |
| recon 崩溃 | 第 1246 条，取指线性地址 0x2768B 越界（size 垃圾值 4059165169） |

报告：`data/analysis_out/p13_dual_align/edit_orig_vs_g45.json`。

## 根因方向（诚实：是方向，未定论）

recon 在第 3 条指令起就分叉，随后跳进**数据区**取指越界崩溃。G45 的 recon
没有 shadow-mem（`report.json` 里 `shadow_layout=None`、`orig_exe=None`）：
折叠 138 个「数据假函数」后，这些字节既没当代码还原，也没作为原始镜像嵌入，
recon 跳过去就取指越界。这与 G45 文档中「5 个边界函数保守保留、折叠的是数据」
的边界判断一致——数据确实被折叠掉了，而程序执行时会走到那里。

## 对照实验（否定简单修复）

试过 `shadow_mem=True + collapse_synthetic=True` 重生成：
- shadow 生效（大量 `shadow_global_aliases`，`init_sha256` 记录）；
- 但编译失败：`E1118 ***FATAL*** segment too large`（单 TU 代码段超 64KB），
  第 6 轮 stub=64 未通过，**拿不到 exe**，无法做双跑对照。

所以「开 shadow-mem 就能对齐」不成立：shadow 模式走单 TU，而 collapse 后源码
仍有 103 万字符，超单段。要拿 shadow 版 exe 需先解决分片 + shadow 的兼容。

## 诚实边界

1. **证据等级**：进程内 Unicorn 半虚拟，不是真机 DOSBox-X 验收。外部 DOSBox-X
   在本沙箱被拦截（25s timeout + 安全策略拒绝），无法启动。
2. **TUI 限制**：edit 无 stdout，传统 parity 不可用；L2 只覆盖 INT21 服务调用，
   不覆盖 int10 视频/int16 键盘（VM 如实停在 int10，不 stub 伪造）。
3. **未定论**：L1 分叉 + 崩溃是硬事实，但「缺 shadow-mem」是根因方向，尚未
   用可运行的 shadow 版 exe 做 A/B 证明（对照版编译失败）。

## 下一步

1. 修 shadow-mem + 分片编译兼容（`E1118`），拿到 shadow 版 exe 再做 A/B 双跑。
2. 或换有 stdout 的样本（find）做严格 stdout parity —— 那条路 parity 定义完整。
3. 逐字节定位 recon 第 1246 条为何跳到 0x2768B：对照原版同 PC 的行为，
   确认是折叠桩破坏控制流还是数据假函数的真实调用点被误桩。
