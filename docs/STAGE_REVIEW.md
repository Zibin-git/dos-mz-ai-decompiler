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

## P1 — 用户定向问答与差异评分（B）

- **完成状态**：完成最小切片。
  - 新增 `backend/probe_service.py`：安全的 DOS 命令行/输入文件校验；以原 exe 实跑为 ground truth，
    用同一 DOSBox-X 配置双跑 recon exe，返回 stdout 预览/SHA256/退出码/trace 与 parity checks。
  - 新增 `backend/qas_h.py`：把用户问题、场景、证据、答案正确性、体验差异写入 `data/qas_h.json`；
    计算 `answer_accuracy / behavior_match_rate / experience_identical_rate / scenario_coverage / QAS_H`。
  - 后端新增 `POST /api/probe`、`POST /api/probe/feedback`、`GET /api/qas-h`。
  - 前端新增 QAS-H 面板：条件/参数、DOS 命令行、输入文件、recon exe 路径、双跑结果、一致性检查、反馈与评分显示。
- **验收标准对比**：
  - 目标：用户能问“传某参数/条件下输出什么、退出码多少”，系统双跑并给出可回溯证据；反馈可写回并产生评分。
  - 实测：全量测试 **128 passed**（新增 6 条 P1 单测）；前端 `npm run build` 通过。
  - 本机真实 DOSBox-X 双跑尝试触发沙箱安全策略拦截（命令未能完成），因此端到端实跑未纳入本阶段验收；
    双跑路径由 stub 单测覆盖，待有许可的环境补跑。
  - Gap：体验差异目前是 0–3 离散分，不含屏幕/显存快照；类 S 程序的“感觉差异”仍依赖 `hw_trace_forensics` 钩子。
    recon exe 默认从任务报告 `obj` 字段解析，未实现按 recon 源码在线编译。
- **关键问题**：
  - 沙箱策略阻止真实 DOSBox-X 子进程调用，属环境限制而非代码失败；CI 的 Tier-0 不依赖 DOSBox-X。
  - `data/qas_h.json` 是运行数据，被 `.gitignore` 忽略；不会污染仓库。
- **下一步计划**：进入 P2，优先修 find 的 `mark_loose` 寄存器参数 ABI（G20 残留），再处理 G22/G25。
