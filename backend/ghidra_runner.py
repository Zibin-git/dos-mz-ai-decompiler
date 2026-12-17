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
    # P13/G28: 不再无条件假定目标是 Watcom。先用编译器指纹从真实机器码
    # 推出 ABI, 只有高置信度识别为 Watcom 16 位才校准 Ghidra 的 __regcall
    # (AX,DX,BX,CX)。证据不足时保持 Ghidra 默认, 避免把错误的调用约定
    # 强加给非 Watcom 样本 (这才是以往"退化降级"的根因)。
    fingerprint = None
    try:
        import compiler_fingerprint as cfp
        fingerprint = cfp.identify_file(exe_path)
        abi = cfp.abi_for_ghidra(fingerprint)
        print(f"[ghidra_runner] 编译器指纹: {fingerprint['conclusion']['compiler']} "
              f"({fingerprint['conclusion']['confidence']})", file=sys.stderr)
        if abi["cspec_watcom"]:
            import ghidra_cspec_watcom
            ghidra_cspec_watcom.ensure_watcom_regcall(home)
        else:
            print("[ghidra_runner] 非 Watcom/证据不足: 跳过 cspec 校准", file=sys.stderr)
    except Exception as e:  # 不阻断: 指纹/cspec 失败时仍继续默认分析
        print(f"[ghidra_runner] 编译器指纹/cspec 校准跳过: {e}", file=sys.stderr)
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
    # 把指纹与 ABI 决策写入导出 JSON (finding 随产物走, 生成器据此消除降级)
    if fingerprint is not None:
        try:
            import json
            doc = json.loads(out_json.read_text(encoding="utf-8"))
            doc["compiler_fingerprint"] = {
                "conclusion": fingerprint["conclusion"],
                "abi_decision": __import__("compiler_fingerprint").abi_for_ghidra(fingerprint),
                "evidence_hits": [
                    {"rule": d["id"], "hits": [h for h in d["checks"] if h["matched"]]}
                    for d in fingerprint["details"] if any(h["matched"] for h in d["checks"])
                ],
            }
            out_json.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"[ghidra_runner] 指纹写入导出 JSON 失败: {e}", file=sys.stderr)
    return out_json
