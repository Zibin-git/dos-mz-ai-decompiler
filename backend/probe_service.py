"""User-directed differential probe: run original and recon exe side by side.

The original exe is the ground truth for the user's condition/parameters; the
recon exe (if available) is run in an identical DOSBox-X configuration.  No LLM
is needed: the answer is derived from captured bytes, exit code and trace path.
"""
from __future__ import annotations

import hashlib
import json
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


def _emu_run(path: Path, max_insn: int = 200_000) -> dict:
    """DOSBox-X 不可用时的降级实跑: unicorn + 最小 DOS 服务模拟."""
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


def _emu_comparison(orig: dict, recon: dict) -> dict:
    checks = {
        "stdout_sha256": orig["sha256"] == recon["sha256"],
        "stdout_length": orig["length"] == recon["length"],
        "exit_code": orig["exit_code"] == recon["exit_code"],
        "no_low_writes": recon["low_writes"] == 0,
        "no_cpu_error": recon["done"] not in ("cpu_error", "too_many_intrs"),
    }
    return {"parity": all(checks.values()), "checks": checks,
            "method": "emu_probe (降级, 不等价 DOSBox-X parity)"}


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
                details.append(k)
    return head + "。recon exe 不一致：" + (", ".join(details) or "见 comparison 字段")


def run_probe(task: dict, question: str, cmdline: str = "prog.exe > out.txt",
              input_files: dict[str, str] | None = None,
              recon_exe: str | None = None, timeout: int = 120) -> dict:
    """Run original (and recon if present) under identical DOSBox-X config."""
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
                    "engine": "dosbox-x" if dosboxx_runner.dosboxx_available() else "unavailable",
                    "orig": None, "recon": None, "comparison": None,
                    "answer": "", "evidence": [], "warning": None}
    if result["engine"] == "unavailable":
        # 不把用户的问题丢进黑盒: 用 unicorn 探针给出可回溯的降级证据,
        # 并明确声明它不等于 DOSBox-X parity (无命令行/文件系统语义).
        result["engine"] = "emu_probe"
        result["warning"] = ("DOSBox-X 不可用；已降级为 unicorn 最小 DOS 服务探针，"
                             "命令行/文件重定向不受模拟，结果仅供观察，不等价 parity")
        try:
            orig_run = _emu_run(orig_exe)
            result["orig"] = _public_run(orig_run)
            result["evidence"].append({"id": "P001E", "kind": "original_emu_run",
                                       "loc": f"probe:{probe_hash}:orig:emu",
                                       "text": f"done={orig_run['done']} "
                                               f"insn={orig_run['insn_count']} "
                                               f"sha256={orig_run['sha256']}"})
            recon_path = resolve_recon_exe(task, recon_exe)
            if recon_path:
                recon_run = _emu_run(recon_path)
                result["recon"] = _public_run(recon_run)
                result["comparison"] = _emu_comparison(orig_run, recon_run)
                result["evidence"].append({"id": "P002E", "kind": "recon_emu_run",
                                           "loc": f"probe:{probe_hash}:recon:emu",
                                           "text": f"done={recon_run['done']} "
                                                   f"parity={result['comparison']['parity']}"})
            else:
                result["warning"] += "；未找到 recon exe"
            result["answer"] = _derived_answer(question, orig_run, result["recon"],
                                               result["comparison"])
        except Exception as e:  # noqa: BLE001
            result["warning"] += f"；探针失败: {type(e).__name__}: {e}"
        return result

    work = penv.work_dir("probe", probe_hash)
    try:
        orig_run = rp.run_capture(orig_exe, work / "orig", cmd, inputs, timeout)
        result["orig"] = _public_run(orig_run)
    except Exception as e:  # noqa: BLE001
        result["warning"] = f"原 exe 双跑失败: {type(e).__name__}: {e}"
        return result
    result["evidence"].append({"id": "P001", "kind": "original_run",
                               "loc": f"probe:{probe_hash}:orig",
                               "text": f"exit={orig_run.get('exit_code')} sha256={orig_run.get('sha256')}"})

    recon_path = resolve_recon_exe(task, recon_exe)
    if recon_path and recon_path.exists():
        try:
            recon_run = rp.run_capture(recon_path, work / "recon", cmd, inputs, timeout)
            result["recon"] = _public_run(recon_run)
            comp = rp.check_parity(orig_run, recon_run)
            result["comparison"] = comp
            result["evidence"].append({"id": "P002", "kind": "recon_run",
                                       "loc": f"probe:{probe_hash}:recon",
                                       "text": f"exit={recon_run.get('exit_code')} parity={comp.get('parity')}"})
        except Exception as e:  # noqa: BLE001
            result["warning"] = f"recon exe 双跑失败: {type(e).__name__}: {e}"
    else:
        result["warning"] = "未找到 recon exe；可在请求中提供 recon_exe 路径"
    result["answer"] = _derived_answer(question, orig_run, result["recon"], result["comparison"])
    return result
