# 验证指南（clone / fork 后如何确认“我这台机器能跑”）

> 面向第一次克隆或 fork 的读者。目标：**10 分钟内**判断环境是否可用、哪一层可用、
> 结果是否和上游一致，并能把验证报告贴回来定位问题。

## 1. 一条命令完成 Tier-0 验证

```bash
git clone -b feat/p13-semantic-recovery https://github.com/Zibin-git/dos-mz-ai-decompiler.git
cd dos-mz-ai-decompiler
python -m pip install -r requirements.txt
python tools/validate_all.py --json validation.json
```

`validate_all.py` 依次做四件事，并写出 `validation.json`（含操作系统 / 架构 / Python /
依赖版本 / 可选工具探测 / 每项结果）：

| 检查 | 内容 | 需要外部工具 |
|---|---|---|
| `pytest` | 全量单元 / 回归测试 | 否 |
| `smoke` | 9 个入库 DOS 样本经 `emu_probe` 执行：无 CPU 错、无低区写、停在已知终止条件 | 否 |
| `behavior` | 进程内 DOS 虚拟机跑 `find.exe` hit 场景，输出与 DOSBox-X 采样证据逐字节比对（长度 / SHA256 / 退出码） | 否 |
| `external_tools` | 探测 Ghidra / DOSBox-X / Open Watcom 是否可用（仅报告，缺失不判失败） | 仅探测 |

通过标准（与平台、CPU 架构无关）：

- `pytest`：**197 passed, 11 subtests passed**（本地 Windows 11 ARM64 / Python 3.13 实测）
- `smoke`：**9/9 passed**
- `behavior`：`len=57`、`sha256=f0e90f3a771a…`、`exit=0`，与 `samples/oss/find/qas_evidence.json` 一致
- 退出码 0 即整体 PASS
- 全新克隆/无外部工具时的预期：`clrs.exe` 样本未入库时 2 条段布局测试自动跳过；
  未安装 Open Watcom 时生成器仍产出 `recon.c`，仅 `compile_ok=false`（不抛异常）

如果只想起草验证，`python tools/validate_all.py --skip-pytest` 可跳过 pytest（约 3 秒），
只跑 smoke + behavior；也可单独跑 `python tools/smoke_all.py`。

## 2. 验证分层

| 层级 | 内容 | 依赖 | CI 是否必跑 |
|---|---|---|---|
| **Tier-0** 通用冒烟 | pytest + smoke + behavior | 仅 `requirements.txt`（unicorn / capstone 等纯 Python 包） | 是，3 OS × 3 Python 版本 |
| **Tier-1** 可选工具 | Ghidra 导出、DOSBox-X 真机双跑、Open Watcom 重编译 | 自行安装的外部工具（见 README 环境准备） | 否（仅报告可用性） |
| **Tier-2** 全链路复现 | ARL 闭环 / rerun parity / 生成 recon.exe 等 | Tier-1 全部或部分工具 | 否（本机执行） |

Tier-0 不保证“反编译全链路通”，只保证**仓库骨架、样本、x86-16 执行探针与 DOS 服务层可用**；
带工具的完整复现步骤见 README 与 `docs/STAGE_REVIEW.md` 各阶段记录。

## 3. 软硬系统矩阵

| 系统 / 硬件 | Python | 状态 |
|---|---|---|
| Windows 11 ARM64 | 3.13 | 本地实测通过（197 passed / 9-of-9 smoke / behavior 一致） |
| Windows x64 | 3.10 / 3.12 / 3.13 | GitHub Actions `tier0` 矩阵覆盖 |
| Linux x64 | 3.10 / 3.12 / 3.13 | GitHub Actions `tier0` 矩阵覆盖 |
| macOS（Intel / Apple Silicon） | 3.10 / 3.12 / 3.13 | GitHub Actions `tier0` 矩阵覆盖 |
| Windows x86（32 位） | — | 未纳入；`unicorn` 新版无 32 位 wheel |

> CI 配置见 `.github/workflows/smoke.yml`：`windows-latest / ubuntu-latest / macos-latest`
> × Python `3.10 / 3.12 / 3.13`，每个组合上传 `validation.json` 作为 artifact。
> 实际结果以 Actions 页面最近一次运行为准；本地未跑的 OS 不在文档里冒充实测。

## 4. 可选工具（Tier-1）自检

```bash
python - <<'PY'
import sys; sys.path.insert(0, "tools")
import platform_env as p
for name, fn in [("ghidra", p.ghidra_headless), ("dosbox-x", p.dosboxx_exe), ("watcom", p.watcom_bin)]:
    try:
        print(name, "->", fn())
    except Exception as e:
        print(name, "missing:", e)
PY
```

环境变量与安装来源见 README「环境准备（外部工具）」。本仓库不收录、不分发这些工具。

## 5. fork 后如何跟随上游

```bash
git clone https://github.com/<你的账号>/dos-mz-ai-decompiler.git
cd dos-mz-ai-decompiler
git remote add upstream https://github.com/Zibin-git/dos-mz-ai-decompiler.git
git checkout feat/p13-semantic-recovery
git fetch upstream
git rebase upstream/feat/p13-semantic-recovery
```

- 当前发布分支：`feat/p13-semantic-recovery`（**尚未合并 main**；主线后续两项能力完成后才考虑合并）。
- 提 issue / 反馈时请附上 `validation.json`（`host` 与 `checks` 两段即可），能直接定位是环境差异还是代码问题。
- 不要提交 `validation.json`、`smoke.json` 到仓库（已在 `.gitignore` 之外，请放本机临时目录或用 `D:/tmp` / `/tmp`）。

## 6. 已知边界（诚实声明）

- `find` 的 recon 仍无输出、ARL 在 find 上 `no_gradient`；`edit` 等的试跑结果见 `docs/STAGE_REVIEW.md`。
- 这些 gap 是当前研究进度的真实状态，不影响 Tier-0 验证的通过标准。
