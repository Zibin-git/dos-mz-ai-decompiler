"""DOSBox-X 插桩运行封装 (M2 动态验证).

合规 (DESIGN.md §8.7): 仅外部子进程调用, 配置文件进/日志文件出, 零代码耦合.
DOSBox-X 为 GPL-2.0, 独立进程使用不构成衍生作品.

无头运行要点 (2026.12.01 版实测):
- -silent: 无窗口 + 执行完 autoexec 自动退出 (批量操作专用);
- -log-int21: debug 级记录 INT 21h 调用 (无头可用的基础 trace);
- logfile 属 [log] 配置节 (不是 [dosbox]);
- heavydebug=true (逐指令级) 在 MinGW 构建下 headless 会挂起 —— 仅对
  vsbuild/调试构建开放, 通过 trace_level="heavy" 显式开启.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

CONF_TEMPLATE = """[sdl]
nosound = true

[log]
logfile = {logfile}
exec = true
dosmisc = debug
files = debug
fcb = debug

[cpu]
core = normal
cycles = max
{heavy}

[autoexec]
mount c {workdir}
c:
{exename}
exit
"""


def _dosboxx_exe() -> Path:
    home = Path(os.environ.get("DOSBOXX_HOME", "D:/tools/dosbox-x"))
    for cand in home.rglob("dosbox-x.exe"):
        return cand
    raise FileNotFoundError(f"在 {home} 下找不到 dosbox-x.exe (检查 DOSBOXX_HOME)")


def dosboxx_available() -> bool:
    try:
        return _dosboxx_exe().exists()
    except FileNotFoundError:
        return False


def run_traced(exe_path: str | Path, out_dir: str | Path,
               env_dir: str | Path | None = None, timeout: int = 120,
               trace_level: str = "int21") -> dict:
    """在克隆 DOS 环境中插桩运行 exe.

    env_dir: DOS 环境快照目录 (系统文件/驱动/输入数据), None 则用 DOSBox-X
             内置 DOS 最小环境 (无需镜像, 适合 M2 样例).
    trace_level: "int21"  —— INT 21h/文件 I/O debug 日志, 无头稳定 (默认);
                 "heavy"  —— heavydebug 逐指令日志, 需支持调试器的构建.
    返回 {log_path, returncode, seconds, conf}
    """
    exe_path = Path(exe_path).resolve()
    out_dir = Path(out_dir).resolve()
    workdir = out_dir / "c_drive"
    workdir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(exe_path, workdir / exe_path.name)

    if env_dir:
        env_dir = Path(env_dir).resolve()
        for item in env_dir.iterdir():
            dest = workdir / item.name
            if item.is_dir():
                shutil.copytree(item, dest, dirs_exist_ok=True)
            else:
                shutil.copy2(item, dest)

    logfile = out_dir / "trace.log"
    heavy_block = "heavydebug = true" if trace_level == "heavy" else ""
    conf = out_dir / "dosbox-x.conf"
    conf.write_text(CONF_TEMPLATE.format(logfile=logfile.as_posix(),
                                         workdir=workdir.as_posix(),
                                         exename=exe_path.name,
                                         heavy=heavy_block), encoding="utf-8")

    cmd = [str(_dosboxx_exe()), "-conf", str(conf), "-silent"]
    if trace_level == "int21":
        cmd += ["-log-int21", "-log-fileio"]

    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace", cwd=str(out_dir))
    seconds = round(time.time() - t0, 1)

    if not logfile.exists():
        raise RuntimeError(
            f"DOSBox-X 运行完成但未产生 trace.log (exit={proc.returncode}). "
            "请检查 [log] logfile 配置与 -log-int21 参数. stderr 摘要: "
            + (proc.stderr or "")[:500])
    return {"log_path": str(logfile), "returncode": proc.returncode, "seconds": seconds,
            "conf": str(conf), "trace_level": trace_level}
