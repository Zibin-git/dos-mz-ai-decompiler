"""DOSBox-X 插桩运行封装 (M2 动态验证).

合规 (DESIGN.md §8.7): 仅外部子进程调用, 配置文件进/日志文件出, 零代码耦合.
DOSBox-X 为 GPL-2.0, 独立进程使用不构成衍生作品.

流程: 快照目录 + 被测 exe -> 生成 dosbox-x.conf (heavydebug) -> 无头运行 -> trace.log
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

CONF_TEMPLATE = """[sdl]
nosound = true

[dosbox]
machine = vga
logfile = {logfile}
fastlaunch = true

[cpu]
core = normal
cycles = max
heavydebug = true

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
               env_dir: str | Path | None = None, timeout: int = 120) -> dict:
    """在克隆 DOS 环境中插桩运行 exe.

    env_dir: DOS 环境快照目录 (系统文件/驱动/输入数据), None 则用最小内置 DOS 环境
             (DOSBox-X 内置 DOS, 无需镜像, 适合 M2 样例).
    返回 {log_path, returncode, seconds}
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
    conf = out_dir / "dosbox-x.conf"
    conf.write_text(CONF_TEMPLATE.format(logfile=logfile.as_posix(),
                                         workdir=workdir.as_posix(),
                                         exename=exe_path.name), encoding="utf-8")

    cmd = [str(_dosboxx_exe()), "-conf", str(conf), "--quiet", "-nologo", "-noconsole"]
    import time
    t0 = time.time()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace", cwd=str(out_dir))
    seconds = round(time.time() - t0, 1)

    if not logfile.exists():
        raise RuntimeError(
            f"DOSBox-X 运行完成但未产生 trace.log (exit={proc.returncode}). "
            "请检查 dosbox-x.conf 的 heavydebug/logfile 配置项. stderr 摘要: "
            + (proc.stderr or "")[:500])
    return {"log_path": str(logfile), "returncode": proc.returncode, "seconds": seconds,
            "conf": str(conf)}
