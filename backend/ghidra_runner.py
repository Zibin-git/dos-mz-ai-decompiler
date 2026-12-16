"""Ghidra headless 子进程封装 —— 静态反编译执行器.

设计要点 (DESIGN.md §3):
- 只通过 analyzeHeadless 命令行交互, 不依赖 Java API/链接, 解耦 Ghidra;
- 每个二进制用独立项目目录 (按 sha256 命名), 为 M4 增量重分析留口子;
- 调用结束 -deleteProject 清理 (体积大).
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_TOOLS = _ROOT / "tools"
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))
if importlib.util.find_spec("platform_env"):
    import platform_env as penv
else:  # pragma: no cover - compatibility fallback when helper is unavailable
    penv = None

SCRIPT_DIR = _ROOT / "analysis" / "ghidra-scripts"


def _ghidra_home() -> Path:
    return penv.ghidra_home() if penv else Path(os.environ.get("GHIDRA_HOME", "D:/tools/ghidra_12.2_PUBLIC"))


def _subprocess_env() -> dict:
    """Ghidra 12.2 要求 JDK 21+; 通过 JAVA_HOME / PATH 探测, 不依赖单一本机路径."""
    return penv.java_env() if penv else dict(os.environ)


def ghidra_available() -> bool:
    try:
        penv.ghidra_headless(_ghidra_home()) if penv else None
        return True
    except FileNotFoundError:
        return False


def run_ghidra(exe_path: str | Path, out_json: str | Path,
               ghidra_home: str | None = None, timeout: int = 300,
               emulate: bool = False) -> Path:
    """对单个 exe 执行 headless 分析+反编译, 产出 JSON. 返回 JSON 路径.

    emulate: 开启 Ghidra 内 DOS 仿真执行覆盖 (实验性, 默认关 —— x86 实模式
             EmulatorHelper 存在 context 寄存器折叠等上游限制, 见 M3 备注).
    """
    exe_path = Path(exe_path).resolve()
    out_json = Path(out_json).resolve()
    out_json.parent.mkdir(parents=True, exist_ok=True)

    home = Path(ghidra_home) if ghidra_home else _ghidra_home()
    prefix, _ = penv.ghidra_headless(home) if penv else (
        ["cmd", "/c", str(home / "support" / "analyzeHeadless.bat")], None)

    proj_dir = out_json.parent / "ghidra_projects" / exe_path.stem
    proj_dir.mkdir(parents=True, exist_ok=True)

    cmd = prefix + [
           str(proj_dir), exe_path.stem,          # 项目目录 + 项目名(按文件名)
           "-import", str(exe_path),
           "-scriptPath", str(SCRIPT_DIR),
           "-postScript", "ExportFunctions.java", str(out_json),
           "emu" if emulate else "noemu",
           "-deleteProject"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace",
                          env=_subprocess_env())
    log_path = out_json.with_suffix(".ghidra.log")
    log_path.write_text((proc.stdout or "") + "\n---STDERR---\n" + (proc.stderr or ""),
                        encoding="utf-8", errors="replace")
    if proc.returncode != 0 or not out_json.exists():
        raise RuntimeError(f"Ghidra headless 失败 (exit={proc.returncode}), 日志: {log_path}")
    return out_json
