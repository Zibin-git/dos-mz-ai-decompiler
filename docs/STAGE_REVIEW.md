# 阶段评估记录（P0 → P1 → P2）

> 每阶段记录：完成状态 / 与目标及验收标准的 gap / 关键问题 / 下一步计划。
> 全部检查点为本地提交，不推送。

## P0 — 仓库可运行 + 跨平台冒烟（A+C+D）

- **完成状态**：完成。
  - README 去除“设计阶段”，新增 30 秒 Quickstart 与跨平台环境说明。
  - 新增 `requirements.txt`、`tools/smoke_all.py`、`tools/platform_env.py`、
    `docs/VERSION_RUNLOG.md`、`.github/workflows/smoke.yml`。
  - 修复 `ghidra_runner.py`（Windows `.bat`/POSIX 启动、JDK 探测）、
    `dosboxx_runner.py`（`dosbox-x`/`.exe`、`DOSBOXX_BIN`）、
    `p9_generate.py`/`diff_loop.py`（Watcom `binnt`/`binl`、无 `.exe` 后缀）、
    `qas_suite.py`/`rerun_parity.py`（`D:/tmp` 默认目录）、
    `llm_adapter.py`（`models.yaml` 缺失回退 `.example`）、
    `p6_dynamic_recon.py`（硬编码本机绝对路径）。
  - NOTICE 补 Python/前端依赖与 unicorn 授权歧义、himem 许可证缺口、无 GPU 耦合说明。
- **验收标准对比**：
  - 目标：fresh clone 后 `pytest` + `smoke_all` 通过；本机 P13 结果不回退。
  - 实测：全量测试 **122 passed**（原 114 + P0 新增 8）；9/9 DOS 样本冒烟通过（无 CPU 错、无低区写）；
    find recon 重新构建 `compile_ok True / stub 0 / switch_recovery ok`，emu_probe 仍为 **196,167** 条指令后同一崩溃点。
  - Gap：CI 矩阵尚未在真实 GitHub runner 上执行（本地无 GitHub Actions 环境）；Windows ARM64 无 unicorn wheel，未纳入首轮矩阵。
- **关键问题**：
  - `unicorn` PyPI 元数据与上游 README 的许可证口径不一致，已在 NOTICE 标注，分发前必须解决。
  - 外部重型工具（Ghidra/DOSBox-X/Watcom）的完整链路仍绑定本机实测配置；跨平台只保证 T0 冒烟。
- **下一步计划**：进入 P1，实现用户定向问答与双跑差异评分最小切片；P2 再处理 G20/G22/G25。
