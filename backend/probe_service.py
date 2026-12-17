"""User-directed differential probe: run original and recon exe side by side.

The original exe is the ground truth for the user's condition/parameters; the
recon exe (if available) is run in an identical DOS environment.  Two execution
engines are supported:
  - dosbox-x: external headless DOSBox-X subprocess (real DOSBox environment);
  - dos_vm:   in-process 16-bit DOS VM (Unicorn x86-16 + INT 21h service layer)
              used when DOSBox-X is unavailable or blocked by the sandbox.
Both run the same cmdline (with > / < redirection), virtual files and DTA /
wildcard semantics, then compare real out.txt bytes / SHA256 / exit code.
No LLM is needed: the answer is derived from captured bytes and exit code.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "backend"), str(ROOT / "emulator")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dosboxx_runner  # noqa: E402
import rerun_parity as rp  # noqa: E402
import platform_env as penv  # noqa: E402
import emu_probe  # noqa: E402
import dos_vm  # noqa: E402

_ALLOWED_CMD = re.compile(r"^[\w\s./\\:|,;<>\"'\-]+$")
_DOS83 = re.compile(r"^[A-Za-z0-9_!#$%&'{}()\-@^`~]{1,8}$")


def _sha_file(path: Path) -> str | None:
    if not path or not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def validate_cmdline(cmdline: str) -> str:
    """Limit autoexec injection while keeping normal redirections/pipelines."""
    cmd = (cmdline or "prog.exe > out.txt").strip()
    if not cmd:
        raise ValueError("cmdline 不能为空")
    if "\n" in cmd or "\r" in cmd or not _ALLOWED_CMD.match(cmd):
        raise ValueError("cmdline 含不支持的字符或换行")
    return cmd


def sanitize_inputs(input_files: dict[str, str] | None) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for name, value in (input_files or {}).items():
        stem, dot, ext = str(name).rpartition(".")
        stem, ext = stem or str(name), ext if dot else ""
        if (not stem or len(stem) > 8 or len(ext) > 3 or "/" in stem or "\\" in stem
                or ".." in stem or not re.match(r"^[\w!#$%&'{}()\-@^`~]+$", stem)):
            raise ValueError(f"非法 DOS 8.3 输入文件名: {name}")
        out[f"{stem}.{ext}" if ext else stem] = str(value).encode("latin-1", errors="replace")
    return out


def resolve_recon_exe(task: dict, explicit: str | None) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    report = task.get("report") or {}
    for key in ("obj", "exe", "new_exe"):
        val = report.get(key)
        if isinstance(val, str) and val:
            candidates.append(Path(val))
    sha = (task.get("mz") or {}).get("sha256")
    if sha:
        candidates += [ROOT / "data" / "analysis_out" / sha / "new.exe",
                       ROOT / "data" / "analysis_out" / sha / "build" / "new.exe"]
    return next((p.resolve() for p in candidates if p.exists() and p.is_file()), None)


def _preview(run: dict) -> str:
    raw = run.get("out_bytes") or b""
    return raw[:240].decode("latin-1", errors="replace")


def _public_run(run: dict | None) -> dict | None:
    if not run:
        return None
    return {
        "sha256": run.get("sha256"),
        "length": run.get("length"),
        "exit_code": run.get("exit_code"),
        "out_preview": _preview(run),
        "trace_path": run.get("trace_path"),
        "conf_signature": run.get("conf_signature"),
        "stderr_tail": run.get("stderr_tail"),
        "done": run.get("done"),
        "insn_count": run.get("insn_count"),
        "low_writes": run.get("low_writes"),
        "intrs": run.get("intrs"),
    }


DOS_VM_METHOD = ("dos_vm 同环境双跑 parity (Unicorn x86-16 + INT 21h 服务层; "
                  "命令行/重定向/虚拟文件/DTA/通配符)")
_EMU_METHOD = "emu_probe (最小探针, 无命令行/文件系统语义, 不等价 parity)"


def _engine_requested(engine: str | None = None) -> str:
    raw = (engine or os.environ.get("WORKBUDDY_PROBE_ENGINE") or "auto").strip().lower()
    if raw in ("dos_vm", "dos-vm", "vm"):
        return "dos_vm"
    if raw in ("dosbox-x", "dosbox", "dosbox_x"):
        return "dosbox-x"
    if raw in ("emu_probe", "emu-probe", "emu"):
        return "emu_probe"
    return "auto"


def _dosbox_disabled() -> bool:
    return os.environ.get("WORKBUDDY_DISABLE_DOSBOX", "").strip().lower() in (
        "1", "true", "yes", "on")


def _vm_run(path: Path, cmdline: str, inputs: dict[str, bytes],
            max_insn: int = 2_000_000) -> dict:
    """进程内 DOS 虚拟机实跑: 命令行/重定向/虚拟文件/DTA/通配符语义齐全."""
    r = dos_vm.run_dos(path, cmdline=cmdline, input_files=inputs,
                       max_insn=max_insn)
    sig = hashlib.sha256(json.dumps({
        "engine": "dos_vm", "cmdline": cmdline,
        "inputs": {k.upper(): hashlib.sha256(v).hexdigest()
                   for k, v in (inputs or {}).items()},
    }, sort_keys=True).encode("utf-8")).hexdigest()
    raw = r["out_bytes"]
    return {
        "sha256": r["out_sha256"],
        "length": r["out_len"],
        "exit_code": r["exit"],
        "out_bytes": raw,
        "trace_path": None,
        "conf_signature": sig,
        "stderr_tail": str(r.get("error") or "")[-400:],
        "done": r["done"],
        "insn_count": r["insn_count"],
        "low_writes": len(r["low_writes"]),
        "unimplemented": r.get("unimplemented") or [],
        "intrs": r["intr_count"],
    }


def _emu_run(path: Path, max_insn: int = 200_000) -> dict:
    """最小 unicorn 探针 (无命令行/文件语义), 仅在 dos_vm 无法使用时兜底."""
    r = emu_probe.run_exe(path, max_insn=max_insn, dos_services=True)
    raw = (r.get("stdout") or "").encode("latin-1", errors="replace")
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "length": len(raw),
        "exit_code": r.get("exit"),
        "out_bytes": raw,
        "trace_path": None,
        "conf_signature": "emu_probe:16bit:minimal-dos",
        "stderr_tail": str(r.get("error") or "")[-400:],
        "done": r.get("done"),
        "insn_count": r.get("insn_count"),
        "low_writes": len(r.get("low_writes") or []),
        "unimplemented": r.get("unimplemented") or [],
        "intrs": len(r.get("intrs") or []),
    }


def _run_comparison(orig: dict, recon: dict, method: str) -> dict:
    checks = {
        "stdout_sha256": orig["sha256"] == recon["sha256"],
        "stdout_length": orig["length"] == recon["length"],
        "exit_code": (orig["exit_code"] == recon["exit_code"]
                      and orig["exit_code"] is not None),
        "conf_identical": (orig.get("conf_signature") == recon.get("conf_signature")
                           and orig.get("conf_signature") is not None),
        "no_low_writes": recon["low_writes"] == 0,
        "no_cpu_error": recon["done"] not in ("cpu_error", "too_many_intrs"),
        "both_completed": (orig["done"] in dos_vm.EXIT_DONE
                           and recon["done"] in dos_vm.EXIT_DONE),
    }
    return {"parity": all(checks.values()), "checks": checks, "method": method}


def _emu_comparison(orig: dict, recon: dict) -> dict:
    """兼容旧接口名: 最小探针比较."""
    return _run_comparison(orig, recon, _EMU_METHOD)


_CHECK_LABELS = {
    "stdout_sha256": "输出内容/SHA256",
    "stdout_length": "输出长度",
    "exit_code": "退出码",
    "conf_identical": "同环境配置",
    "no_low_writes": "低区写",
    "no_cpu_error": "CPU 异常",
    "both_completed": "程序是否正常退出",
    "stdout_bytes_equal": "输出字节",
    "exit_code_equal": "退出码",
    "same_engine": "运行引擎",
}


def _derived_answer(question: str, orig: dict, recon: dict | None, comparison: dict | None) -> str:
    head = (f"原 exe 在该条件下退出码={orig.get('exit_code')}，stdout {orig.get('length')} 字节 "
            f"(SHA256 {str(orig.get('sha256'))[:12]})，预览：{_preview(orig)!r}")
    if not recon:
        return head + "。未找到 recon exe，因此无法判断行为一致性。"
    if comparison and comparison.get("parity"):
        return head + "。recon exe 的 stdout 与退出码均一致。"
    details = []
    if comparison:
        for k, v in comparison.get("checks", {}).items():
            if not v:
                details.append(_CHECK_LABELS.get(k, k))
    return head + "。recon exe 不一致：" + (", ".join(details) or "见 comparison 字段")


def run_probe(task: dict, question: str, cmdline: str = "prog.exe > out.txt",
              input_files: dict[str, str] | None = None,
              recon_exe: str | None = None, timeout: int = 120,
              engine: str | None = None) -> dict:
    """同环境双跑: 原 exe (ground truth) 与 recon exe 在相同 DOS 环境各跑一遍.

    引擎选择 (可用 WORKBUDDY_PROBE_ENGINE / WORKBUDDY_DISABLE_DOSBOX 覆盖):
      - dosbox-x: 外部 DOSBox-X 无头子进程 (有显示/权限限制的环境可能被拦截);
      - dos_vm:   进程内 16 位 DOS 虚拟机 (Unicorn x86-16 + INT 21h 服务层),
                  支持命令行/重定向/虚拟文件/DTA/通配符, 不依赖外部进程;
      - auto:     优先 dosbox-x, 不可用或启动失败时回退 dos_vm;
                  dos_vm 不可用(无 unicorn)再兜底最小 emu_probe.
    命令行/输入文件/超时在两侧完全一致, 比对 out.txt 真实字节/SHA256/退出码.
    """
    if task.get("status") != "done":
        raise ValueError("任务未完成，无法按用户条件双跑")
    orig_exe = Path(task["exe_path"]).resolve()
    if not orig_exe.exists():
        raise FileNotFoundError(f"原始 exe 不存在: {orig_exe}")
    cmd = validate_cmdline(cmdline)
    inputs = sanitize_inputs(input_files)
    probe_hash = hashlib.sha256(
        (question + "|" + cmd + "|" + json.dumps(
            {k: v.decode("latin-1", errors="replace") for k, v in inputs.items()},
            sort_keys=True)).encode("utf-8")
    ).hexdigest()[:16]
    scenario = {"question": question, "cmdline": cmd,
                "input_files": {k: len(v) for k, v in inputs.items()},
                "timeout": timeout}
    result: dict = {"task_id": task.get("id"), "probe_id": probe_hash,
                    "question": question, "scenario": scenario,
                    "engine": None, "orig": None, "recon": None,
                    "comparison": None, "answer": "", "evidence": [],
                    "warning": None}

    req = _engine_requested(engine)
    dosbox_ok = (not _dosbox_disabled()) and dosboxx_runner.dosboxx_available()
    if req == "dos_vm":
        chosen = "dos_vm"
    elif req == "emu_probe":
        chosen = "emu_probe"
    else:                               # auto / dosbox-x
        chosen = "dosbox-x" if dosbox_ok else "dos_vm"

    recon_path = resolve_recon_exe(task, recon_exe)

    # ---- 引擎 1: DOSBox-X 外部子进程
    if chosen == "dosbox-x":
        result["engine"] = "dosbox-x"
        work = penv.work_dir("probe", probe_hash)
        try:
            orig_run = rp.run_capture(orig_exe, work / "orig", cmd, inputs, timeout)
            result["orig"] = _public_run(orig_run)
            result["evidence"].append({
                "id": "P001", "kind": "original_run",
                "loc": f"probe:{probe_hash}:orig",
                "text": f"exit={orig_run.get('exit_code')} sha256={orig_run.get('sha256')}"})
            if recon_path and recon_path.exists():
                recon_run = rp.run_capture(recon_path, work / "recon", cmd, inputs, timeout)
                result["recon"] = _public_run(recon_run)
                comp = rp.check_parity(orig_run, recon_run)
                result["comparison"] = comp
                result["evidence"].append({
                    "id": "P002", "kind": "recon_run",
                    "loc": f"probe:{probe_hash}:recon",
                    "text": f"exit={recon_run.get('exit_code')} parity={comp.get('parity')}"})
            else:
                result["warning"] = "未找到 recon exe；可在请求中提供 recon_exe 路径"
            result["answer"] = _derived_answer(question, orig_run, result["recon"],
                                               result["comparison"])
            return result
        except Exception as e:  # noqa: BLE001 - 外部进程被沙箱/环境拦截时回退
            result["warning"] = (f"DOSBox-X 启动或运行失败({type(e).__name__}: {e})；"
                                 "已回退到内置 DOS 虚拟机 (dos_vm)")
            result["orig"] = result["recon"] = result["comparison"] = None
            result["evidence"] = []
            chosen = "dos_vm"

    # ---- 引擎 2: 进程内 DOS 虚拟机 (Unicorn x86-16 + INT 21h 服务层)
    if chosen in ("dos_vm", "auto"):
        result["engine"] = "dos_vm"
        if not result["warning"]:
            if _dosbox_disabled():
                result["warning"] = ("已按 WORKBUDDY_DISABLE_DOSBOX 禁用外部 DOSBox-X；"
                                     "使用内置 DOS 虚拟机同环境双跑")
            elif not dosbox_ok:
                result["warning"] = ("DOSBox-X 不可用；使用内置 DOS 虚拟机 (dos_vm: "
                                     "Unicorn x86-16 + INT 21h 服务层) 同环境双跑，"
                                     "命令行/重定向/虚拟文件语义齐全")
        try:
            orig_run = _vm_run(orig_exe, cmd, inputs)
            result["orig"] = _public_run(orig_run)
            result["evidence"].append({
                "id": "P001V", "kind": "original_dos_vm_run",
                "loc": f"probe:{probe_hash}:orig:dos_vm",
                "text": f"done={orig_run['done']} exit={orig_run['exit_code']} "
                        f"sha256={orig_run['sha256']} insn={orig_run['insn_count']}"})
            recon_run = None
            if recon_path and recon_path.exists():
                recon_run = _vm_run(recon_path, cmd, inputs)
                result["recon"] = _public_run(recon_run)
                result["comparison"] = _run_comparison(orig_run, recon_run, DOS_VM_METHOD)
                result["evidence"].append({
                    "id": "P002V", "kind": "recon_dos_vm_run",
                    "loc": f"probe:{probe_hash}:recon:dos_vm",
                    "text": f"done={recon_run['done']} exit={recon_run['exit_code']} "
                            f"parity={result['comparison']['parity']}"})
            else:
                result["warning"] = ((result["warning"] + "；") if result["warning"] else "") \
                    + "未找到 recon exe；可在请求中提供 recon_exe 路径"
            result["answer"] = _derived_answer(question, orig_run,
                                               recon_run or result["recon"],
                                               result["comparison"])
            return result
        except Exception as e:  # noqa: BLE001 - dos_vm 不可用时兜底最小探针
            result["warning"] = (result["warning"] + "；" if result["warning"] else "") \
                + f"dos_vm 失败({type(e).__name__}: {e})，回退最小 emu_probe"
            chosen = "emu_probe"

    # ---- 引擎 3: 最小 emu_probe 兜底 (无命令行/文件系统语义, 不等价 parity)
    result["engine"] = "emu_probe"
    work = penv.work_dir("probe", probe_hash)
    try:
        orig_run = _emu_run(orig_exe)
        result["orig"] = _public_run(orig_run)
        result["evidence"].append({"id": "P001E", "kind": "original_emu_run",
                                   "loc": f"probe:{probe_hash}:orig:emu",
                                   "text": f"done={orig_run['done']} "
                                           f"insn={orig_run['insn_count']} "
                                           f"sha256={orig_run['sha256']}"})
        recon_run = None
        if recon_path:
            recon_run = _emu_run(recon_path)
            result["recon"] = _public_run(recon_run)
            result["comparison"] = _emu_comparison(orig_run, recon_run)
            result["evidence"].append({"id": "P002E", "kind": "recon_emu_run",
                                       "loc": f"probe:{probe_hash}:recon:emu",
                                       "text": f"done={recon_run['done']} "
                                               f"parity={result['comparison']['parity']}"})
        else:
            result["warning"] = ((result["warning"] + "；") if result["warning"] else "") \
                + "未找到 recon exe"
        result["answer"] = _derived_answer(question, orig_run,
                                           recon_run or result["recon"],
                                           result["comparison"])
    except Exception as e:  # noqa: BLE001
        result["warning"] = ((result["warning"] + "；") if result["warning"] else "") \
            + f"探针失败: {type(e).__name__}: {e}"
    return result
