#!/usr/bin/env python3
"""Rerun Parity 验证器 —— 用户拍板的保底机制 (QA 设计 §4.5).

判据: recon 重编译 new.exe 后, 与 original.exe 在**相同 DOS 环境**下对跑,
      输出**真实内容**逐字节 + SHA256 + 退出码全等 → parity=True.

为什么不用 trace 的 CON 字节数: DOSBox-X `-log-int21/-log-fileio` 只记
`Writing N bytes to CON`, 只有字节数无内容 —— 内容错但长度同会漏判.
正确做法: autoexec 里 `prog.exe > out.txt`, 事后读真实字节.

三层判据 (布尔事实, 非连续量):
  1. stdout 真实内容: 逐字节 + SHA256
  2. 退出码: trace 中 AH=4C 的 AL
  3. [类 S 扩展] 端口事件序列 / VRAM 稳定态快照 (钩子, 见 capture_snapshot)

诚实边界:
  - parity 只对"可比对输出"的程序成立; 纯显存 TUI 需要快照钩子才可比.
  - parity=True ≠ 逻辑正确 (硬编码输出也能过) —— 它是必要条件, QAS 是充分条件.
  - 同环境是硬前提: DOSBox-X 版本 / conf / 输入 / 挂载路径任一不同会假阴性.

用法:
  python tools/rerun_parity.py <original.exe> <recon.c> --work-dir D:/tmp/parity_test
  python tools/rerun_parity.py --compare D:/tmp/a/out.txt D:/tmp/b/out.txt   # 只比两份输出
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "emulator"), str(ROOT / "analysis")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
import platform_env as penv  # noqa: E402

import dosboxx_runner  # noqa: E402
import dos_vm  # noqa: E402

CONF_TEMPLATE = """[sdl]
nosound = true

[log]
logfile = {logfile}
exec = true
dosmisc = debug
files = debug
fcb = debug
int21 = debug
fileio = debug

[cpu]
core = normal
cycles = max

[autoexec]
mount c {workdir}
c:
{cmdline}
exit
"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def first_diff(a: bytes, b: bytes, context: int = 24) -> dict | None:
    """首个差异字节 + 上下文 (诊断用)."""
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            lo = max(0, i - context)
            hi = min(n, i + context)
            return {
                "offset": i,
                "a_byte": f"0x{a[i]:02X}", "b_byte": f"0x{b[i]:02X}",
                "a_context": repr(a[lo:hi]), "b_context": repr(b[lo:hi]),
            }
    if len(a) != len(b):
        return {"offset": n, "reason": "length differs",
                "a_len": len(a), "b_len": len(b),
                "a_context": repr(a[max(0, n - context):n + context]),
                "b_context": repr(b[max(0, n - context):n + context])}
    return None


def exit_code_from_trace(log_path: str | Path) -> int | None:
    """从 trace 提取程序退出码 (AH=4C 的 AL).

    真实 DOSBox-X 行格式 (dasm dosmisc=debug):
        `... DEBUG DOSMISC:Executing interrupt 21, ah=4c, al=7`
    注意:
      - AH/AL 是小写, 值可能 1 位 (al=7) 或 2 位 (al=07);
      - 一个进程里可能有多次 ah=4c (CRT 脚手架 al=0 + 程序自身 al=7),
        取**最后一次**即程序真正退出码 (实测 clrs: al=0 先, al=7 后 → 取 7).
    """
    try:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    code = None
    pat_ah_first = re.compile(
        r"(?:AH|ah)\s*=\s*4[cC](?:\s*h)?[^\n]{0,20}?(?:AL|al)\s*=\s*([0-9a-fA-F]{1,2})(?![0-9a-fA-F])")
    pat_al_first = re.compile(
        r"(?:AL|al)\s*=\s*([0-9a-fA-F]{1,2})(?![0-9a-fA-F])[^\n]{0,20}?(?:AH|ah)\s*=\s*4[cC](?:\s*h)?")
    for pat in (pat_ah_first, pat_al_first):
        for m in pat.finditer(text):
            code = int(m.group(1), 16)   # 取最后一次
        if code is not None:
            break
    return code


def int21_seq_from_trace(log_path: str | Path, limit: int = 400) -> list[dict]:
    """Extract the ordered INT 21h (AH/AL) call sequence from a DOSBox-X trace.

    Used by ARL's fine-grained fitness: even when both outputs are empty the
    interrupt sequence still shows *where* the reconstructed program first
    diverges from the original.  Returns ``[{"ah": int, "al": int}, ...]``.
    """
    try:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    pat = re.compile(r"interrupt\s+21,\s*ah=([0-9a-fA-F]{1,2})(?:,\s*al=([0-9a-fA-F]{1,2}))?")
    out: list[dict] = []
    for m in pat.finditer(text):
        out.append({"ah": int(m.group(1), 16),
                    "al": int(m.group(2), 16) if m.group(2) else 0})
        if len(out) >= limit:
            break
    return out


def _dosboxx_exe() -> Path:
    return dosboxx_runner._dosboxx_exe()


def _capture_vm(exe_path: str | Path, cmdline: str,
                input_files: dict[str, bytes] | None = None,
                max_insn: int = 2_000_000) -> dict:
    """进程内 DOS 虚拟机跑单个 exe (无外部子进程, 结果结构与 run_capture 对齐)."""
    r = dos_vm.run_dos(exe_path, cmdline=cmdline,
                       input_files=input_files or {}, max_insn=max_insn)
    sig_payload = json.dumps({
        "engine": "dos_vm", "cmdline": cmdline,
        "inputs": {k.upper(): sha256_bytes(v) for k, v in (input_files or {}).items()},
    }, sort_keys=True)
    return {
        "out_bytes": r["out_bytes"],
        "sha256": r["out_sha256"],
        "length": r["out_len"],
        "exit_code": r["exit"],
        "trace_path": None,
        "conf": None,
        "conf_signature": sha256_bytes(sig_payload.encode("utf-8")),
        "dosbox_returncode": None,
        "stderr_tail": str(r.get("error") or "")[-300:],
        "engine": "dos_vm",
        "done": r["done"],
        "insn_count": r["insn_count"],
        "low_writes": len(r["low_writes"]),
        "intr_count": r["intr_count"],
        "unimplemented": r["unimplemented"],
        "intr_log": r.get("intrs") or [],
    }


def _run_capture_dosboxx(exe_path: str | Path, out_dir: str | Path,
                         cmdline: str = "prog.exe > out.txt",
                         input_files: dict[str, bytes] | None = None,
                         timeout: int = 120) -> dict:
    """在隔离目录用 DOSBox-X 跑单个 exe, 返回 {out_bytes, sha256, exit_code, trace_path, conf}."""
    exe_path = Path(exe_path).resolve()
    out_dir = Path(out_dir).resolve()
    workdir = out_dir / "c_drive"
    workdir.mkdir(parents=True, exist_ok=True)
    # 统一 DOS 8.3 短名, 消除 exe 名进入 trace 的差异
    shutil.copy2(exe_path, workdir / "prog.exe")
    for name, data in (input_files or {}).items():
        (workdir / name).write_bytes(data)

    logfile = out_dir / "trace.log"
    conf = out_dir / "dosbox-x.conf"
    conf.write_text(CONF_TEMPLATE.format(logfile=logfile.as_posix(),
                                         workdir=workdir.as_posix(),
                                         cmdline=cmdline), encoding="utf-8")

    cmd = [str(_dosboxx_exe()), "-conf", str(conf), "-silent",
           "-log-int21", "-log-fileio"]
    env = dict(os.environ)
    env.setdefault("SDL_VIDEODRIVER", "dummy")   # 无显示/CI 环境无需真实窗口
    env.setdefault("SDL_AUDIODRIVER", "dummy")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace", cwd=str(out_dir),
                          env=env)

    out_file = workdir / "out.txt"
    out_bytes = out_file.read_bytes() if out_file.exists() else b""
    # conf_signature: 归一化两侧不同的绝对路径 (logfile/workdir) 后的环境指纹,
    # 用于 parity 时验证"同环境"——crc 配置/cmdline 相同但目录不同应判等价.
    conf_sig = conf.read_text(encoding="utf-8")
    conf_sig = conf_sig.replace(str(out_dir).replace("\\", "/"), "<OUTDIR>")
    conf_sig = conf_sig.replace(str(workdir).replace("\\", "/"), "<CWD>")
    return {
        "out_bytes": out_bytes,
        "sha256": sha256_bytes(out_bytes),
        "length": len(out_bytes),
        "exit_code": exit_code_from_trace(logfile),
        "trace_path": str(logfile) if logfile.exists() else None,
        "conf": str(conf),
        "conf_signature": sha256_bytes(conf_sig.encode("utf-8")),
        "dosbox_returncode": proc.returncode,
        "stderr_tail": (proc.stderr or "")[-300:],
        "engine": "dosbox-x",
        "done": "exit" if exit_code_from_trace(logfile) is not None else "unknown",
        "insn_count": None,
        "low_writes": 0,
        "intr_count": None,
        "unimplemented": [],
        "intr_log": int21_seq_from_trace(logfile) if logfile.exists() else [],
    }


def _resolve_capture_engine(engine: str | None) -> str:
    raw = (engine or os.environ.get("WORKBUDDY_PROBE_ENGINE") or "auto").strip().lower()
    if raw in ("dos_vm", "dos-vm", "vm"):
        return "dos_vm"
    if raw in ("dosbox-x", "dosbox", "dosbox_x"):
        return "dosbox-x"
    disabled = os.environ.get("WORKBUDDY_DISABLE_DOSBOX", "").strip().lower() in (
        "1", "true", "yes", "on")
    if disabled or not dosboxx_runner.dosboxx_available():
        return "dos_vm"
    return "dosbox-x"


def run_capture(exe_path: str | Path, out_dir: str | Path,
                cmdline: str = "prog.exe > out.txt",
                input_files: dict[str, bytes] | None = None,
                timeout: int = 120, engine: str | None = None) -> dict:
    """在相同 DOS 环境下跑单个 exe, 返回 {out_bytes, sha256, exit_code, engine, ...}.

    engine: "auto" (默认) 优先 DOSBox-X 子进程, 不可用或启动失败时回退到进程内
            DOS 虚拟机 dos_vm; "dosbox-x" 强制外部 DOSBox-X; "dos_vm" 强制内置 VM.
    cmdline: DOS 主命令行, 默认重定向 stdout 到 out.txt; 支持 `>` `>>` `<`.
    input_files: 预置到 C: 盘的额外输入文件 {文件名: 字节}.
    """
    chosen = _resolve_capture_engine(engine)
    if chosen == "dosbox-x":
        try:
            return _run_capture_dosboxx(exe_path, out_dir, cmdline,
                                        input_files, timeout)
        except Exception as e:  # noqa: BLE001 - 外部进程被拦截/不可用时回退
            if (engine or "").strip().lower() in ("dosbox-x", "dosbox", "dosbox_x"):
                raise
            res = _capture_vm(exe_path, cmdline, input_files)
            res["fallback_from"] = f"dosbox-x: {type(e).__name__}: {e}"[:200]
            return res
    return _capture_vm(exe_path, cmdline, input_files)


def capture_snapshot(out_dir: str | Path) -> dict:
    """[类 S 扩展钩子] 端口事件序列 + VRAM 稳定态快照摘要.

    当前 DOSBox-X 无头构建不暴露逐端口 I/O; 预留接口, 由
    tools/hw_trace_forensics.py 的静态 PORT_REF/VRAM_REF + 外部 Bochs/QEMU
    动态日志填充. 返回结构固定, 未取证时 verdict='unavailable'.
    """
    return {"verdict": "unavailable",
            "note": "需要外部端口 I/O 日志 + VRAM 快照; 见 tools/hw_trace_forensics.py"}


def check_parity(orig: dict, recon: dict,
                 compare_snapshot: bool = False,
                 snap_orig: dict | None = None,
                 snap_recon: dict | None = None) -> dict:
    """比对两次 run_capture 结果, 返回结构化判定.

    cmdline 相同 / conf 相同是调用方责任 (本函数检查 conf 内容 SHA 一致性).
    """
    diff = first_diff(orig["out_bytes"], recon["out_bytes"])
    out_equal = diff is None and orig["sha256"] == recon["sha256"]
    exit_equal = orig["exit_code"] == recon["exit_code"] and orig["exit_code"] is not None
    conf_equal = orig.get("conf_signature") == recon.get("conf_signature") and \
        orig.get("conf_signature") is not None

    checks = {
        "stdout_bytes_equal": out_equal,
        "stdout_sha256_equal": orig["sha256"] == recon["sha256"],
        "exit_code_equal": exit_equal,
        "conf_identical": conf_equal,
    }
    if orig.get("engine") or recon.get("engine"):
        checks["same_engine"] = (orig.get("engine") == recon.get("engine")
                                 and orig.get("engine") is not None)
    if compare_snapshot:
        s1, s2 = snap_orig or capture_snapshot(None), snap_recon or capture_snapshot(None)
        checks["port_trace_equal"] = (s1.get("verdict") == "available" and
                                      s1.get("events_sha256") == s2.get("events_sha256"))
        checks["vram_snapshot_equal"] = (s1.get("verdict") == "available" and
                                         s1.get("vram_sha256") == s2.get("vram_sha256"))

    # 保底判据: stdout + 退出码 + conf 一致. 类 S 若启用快照则一并要求.
    core = checks["stdout_bytes_equal"] and checks["exit_code_equal"] and checks["conf_identical"]
    if "same_engine" in checks:
        core = core and checks["same_engine"]
    if compare_snapshot:
        core = core and checks.get("port_trace_equal", False) and checks.get("vram_snapshot_equal", False)

    return {
        "parity": bool(core),
        "verdict": "保底通过" if core else "保底失败",
        "checks": checks,
        "orig": {k: orig[k] for k in ("sha256", "length", "exit_code")},
        "recon": {k: recon[k] for k in ("sha256", "length", "exit_code")},
        "first_diff": diff,
        "boundary": "parity=True 是必要条件非充分条件; 逻辑正确性由 QAS 验 (QA 设计 §4.5.4).",
    }


def parity_run(original_exe: str | Path, recon_source: str | Path,
               work_dir: str | Path, cmdline: str = "prog.exe > out.txt",
               input_files: dict[str, bytes] | None = None,
               compile_fn=None, timeout: int = 120,
               engine: str | None = None) -> dict:
    """完整保底闭环: 编译 recon → 同环境对跑 → 比对.

    compile_fn: 可选 (src, out_exe, workdir) -> dict, 默认用 diff_loop.compile_reconstruction.
    """
    work_dir = Path(work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    recon_source = Path(recon_source).resolve()

    # 1. 编译
    if compile_fn is None:
        sys.path.insert(0, str(ROOT / "analysis"))
        from diff_loop import compile_reconstruction as compile_fn  # noqa: E402
    recon_exe = work_dir / "new.exe"
    compile_info = compile_fn(recon_source, recon_exe, work_dir / "build")

    # 2. 同环境对跑 (两个隔离目录, 统一 prog.exe 名 + 相同 cmdline/conf)
    orig_run = run_capture(original_exe, work_dir / "orig", cmdline, input_files,
                           timeout, engine=engine)
    recon_run = run_capture(recon_exe, work_dir / "recon", cmdline, input_files,
                            timeout, engine=engine)

    # 3. 比对
    result = check_parity(orig_run, recon_run)
    result["compile"] = compile_info
    result["cmdline"] = cmdline
    result["orig_exe"] = str(original_exe)
    result["recon_src"] = str(recon_source)
    return result


def compare_files(a: str | Path, b: str | Path) -> dict:
    """只比两份 out.txt (脱离 DOSBox 的纯比对, 便于手工取证)."""
    a, b = Path(a), Path(b)
    da, db = a.read_bytes(), b.read_bytes()
    return check_parity(
        {"out_bytes": da, "sha256": sha256_bytes(da), "exit_code": 0,
         "conf": str(a), "conf_signature": "file-mode"},
        {"out_bytes": db, "sha256": sha256_bytes(db), "exit_code": 0,
         "conf": str(b), "conf_signature": "file-mode"},
    )


def main():
    ap = argparse.ArgumentParser(description="Rerun Parity 保底验证器")
    ap.add_argument("original_exe", nargs="?")
    ap.add_argument("recon_source", nargs="?")
    ap.add_argument("--work-dir", default=str(penv.work_dir("parity_run")))
    ap.add_argument("--cmdline", default="prog.exe > out.txt")
    ap.add_argument("--engine", default="auto",
                    choices=("auto", "dosbox-x", "dos_vm"),
                    help="双跑引擎: auto 优先 DOSBox-X, 不可用回退内置 dos_vm")
    ap.add_argument("--compare", nargs=2, metavar=("A_OUT", "B_OUT"),
                    help="只比两份输出文件")
    ap.add_argument("--json")
    args = ap.parse_args()

    if args.compare:
        result = compare_files(*args.compare)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    if not args.original_exe or not args.recon_source:
        ap.error("需要 original.exe 与 recon_source (或用 --compare)")

    result = parity_run(args.original_exe, args.recon_source,
                        args.work_dir, args.cmdline, engine=args.engine)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.json:
        Path(args.json).write_text(json.dumps(result, ensure_ascii=False, indent=2),
                                   encoding="utf-8")
        print("wrote", args.json)


if __name__ == "__main__":
    main()
