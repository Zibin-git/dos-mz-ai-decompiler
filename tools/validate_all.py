#!/usr/bin/env python3
"""One-command validation for fresh clones / forks (Tier-0 + optional tool report).

用法:
    python tools/validate_all.py                    # pytest + smoke + behavior + tool report
    python tools/validate_all.py --skip-pytest      # 只跑无需外部工具的行为基线
    python tools/validate_all.py --json validation.json

验证分层 (详见 docs/VALIDATION.md):
  * Tier-0 (必须通过): 只依赖 requirements.txt 中的纯 Python 包
    (unicorn / capstone / ...)。不需要 Ghidra / DOSBox-X / Open Watcom,
    在 Windows / Linux / macOS 及 x86_64 / ARM64 宿主上应得到一致结论:
      - pytest: 单元/回归测试
      - smoke: 9 个入库 DOS 样本经 emu_probe 执行 (无 CPU 错、无低区写)
      - behavior: 进程内 DOS 虚拟机跑 find.exe hit 场景, 输出与 DOSBox-X
        采样证据 (samples/oss/find/qas_evidence.json) 的字节数/SHA256/退出码全等
  * Tier-1 (仅报告): 探测 Ghidra / DOSBox-X / Open Watcom 是否可用,
    缺失只记录不判失败 —— 它们是可选外部工具, 按需安装。
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import importlib.metadata as md
import json
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import platform_env as penv  # noqa: E402
import smoke_all  # noqa: E402

BEHAVIOR_CASE = {
    "sample": "samples/oss/find/bin/find.exe",
    "cmdline": "prog.exe FINDME DATA.TXT > out.txt",
    "files": {"DATA.TXT": b"FINDME hello\r\nother line\r\nFINDME again\r\n"},
    "evidence": "samples/oss/find/qas_evidence.json",
    "scenario": "hit",
}


def host_info() -> dict:
    """Record host OS/arch/Python/package versions for CI artifacts & issue reports."""
    pkgs: dict[str, str | None] = {}
    for name in ("unicorn", "capstone", "pytest", "fastapi", "uvicorn", "pyyaml"):
        try:
            pkgs[name] = md.version(name)
        except md.PackageNotFoundError:
            pkgs[name] = None
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "packages": pkgs,
    }


def tool_status() -> dict:
    """Best-effort discovery of optional external tools; never raises."""
    out: dict[str, dict] = {}
    try:
        _prefix, path = penv.ghidra_headless()
        out["ghidra"] = {"available": True, "path": str(path)}
    except Exception as e:  # noqa: BLE001 - informational only
        out["ghidra"] = {"available": False, "path": None, "detail": str(e)}
    try:
        p = penv.dosboxx_exe()
        out["dosbox_x"] = {"available": True, "path": str(p)}
    except Exception as e:  # noqa: BLE001
        out["dosbox_x"] = {"available": False, "path": None, "detail": str(e)}
    try:
        p = penv.watcom_bin(tool="wcc")
        out["open_watcom"] = {"available": p.exists(), "path": str(p)}
    except Exception as e:  # noqa: BLE001
        out["open_watcom"] = {"available": False, "path": None, "detail": str(e)}
    return out


def behavior_smoke() -> dict:
    """Tier-0 behavioral baseline: in-process DOS VM vs DOSBox-X sampled evidence."""
    rec: dict = {"name": "find hit (dos_vm vs qas_evidence)", "ok": False}
    try:
        import dos_vm  # local import: only needed for this check

        exe = ROOT / BEHAVIOR_CASE["sample"]
        ev_all = json.loads((ROOT / BEHAVIOR_CASE["evidence"]).read_text(encoding="utf-8"))
        ev = ev_all["runs"][BEHAVIOR_CASE["scenario"]]
        r = dos_vm.run_dos(exe, BEHAVIOR_CASE["cmdline"], BEHAVIOR_CASE["files"])
        out_bytes = r.get("out_bytes") or b""
        digest = hashlib.sha256(out_bytes).hexdigest()
        rec.update({
            "done": r.get("done"),
            "exit": r.get("exit"),
            "out_len": r.get("out_len"),
            "sha256": digest,
            "expected_sha256": ev.get("sha256"),
            "expected_out_len": ev.get("out_len"),
            "expected_exit": ev.get("exit_code"),
        })
        rec["ok"] = (
            r.get("done") == "exit"
            and r.get("exit") == ev.get("exit_code")
            and r.get("out_len") == ev.get("out_len")
            and digest == ev.get("sha256")
            and not r.get("unimplemented")
            and not r.get("low_writes")
        )
    except Exception as e:  # noqa: BLE001 - validation must report, never abort
        rec["error"] = f"{type(e).__name__}: {e}"
    return rec


def run_pytest(extra: list[str] | None = None, timeout: int = 900) -> dict:
    cmd = [sys.executable, "-m", "pytest", "-q", *(extra or [])]
    try:
        p = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=timeout)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "returncode": None, "command": " ".join(cmd),
                "summary": [], "stderr_tail": [f"{type(e).__name__}: {e}"]}
    lines = [ln for ln in (p.stdout or "").splitlines() if ln.strip()]
    failed = [ln.strip() for ln in lines if ln.lstrip().startswith(("FAILED ", "ERROR "))]
    return {
        "ok": p.returncode == 0,
        "returncode": p.returncode,
        "command": " ".join(cmd),
        "summary": lines[-3:],
        "failed": failed[:20],
        "stderr_tail": (p.stderr or "").splitlines()[-5:],
    }


def collect(skip_pytest: bool = False, pytest_args: list[str] | None = None) -> dict:
    report: dict = {
        "generated_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "host": host_info(),
        "external_tools": tool_status(),
    }
    checks: dict[str, dict] = {}
    checks["smoke"] = smoke_all.run_all()
    checks["behavior"] = behavior_smoke()
    if not skip_pytest:
        checks["pytest"] = run_pytest(pytest_args)
    report["checks"] = checks
    report["ok"] = all(bool(c.get("ok")) for c in checks.values())
    return report


def _print_summary(report: dict, out: Path | None) -> None:
    h = report["host"]
    print(f"host: {h['os']} {h['os_release']} ({h['machine']}) | "
          f"python {h['python']} | unicorn {h['packages'].get('unicorn')} "
          f"capstone {h['packages'].get('capstone')}")
    for name, c in report["checks"].items():
        if name == "pytest":
            detail = (c.get("summary") or ["(no output)"])[-1]
        elif name == "smoke":
            detail = f"{c.get('passed')}/{c.get('total')} samples"
        elif name == "behavior":
            detail = (f"sha256={str(c.get('sha256'))[:12]}... len={c.get('out_len')} exit={c.get('exit')}"
                      if not c.get("error") else c["error"])
        else:
            detail = ""
        print(f"[{'OK' if c.get('ok') else 'FAIL'}] {name:<8} {detail}")
        if not c.get("ok"):
            if name == "pytest":
                for f in c.get("failed") or []:
                    print(f"    {f}")
                for ln in c.get("stderr_tail") or []:
                    print(f"    stderr: {ln}")
            elif name == "smoke":
                for s in c.get("samples") or []:
                    if not s.get("ok"):
                        print(f"    {s.get('sample')}: {';'.join(s.get('problems') or [])}")
            elif name == "behavior" and c.get("error"):
                print(f"    {c['error']}")
    t = report["external_tools"]
    print("optional tools: " + ", ".join(
        f"{k}={'yes' if v.get('available') else 'no'}" for k, v in t.items()))
    if out is not None:
        print(f"validation: {'PASS' if report['ok'] else 'FAIL'} -> {out}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="克隆/fork 后一键验证 (Tier-0 + 外部工具探测)")
    ap.add_argument("--json", default=None, help="JSON 报告路径 (默认临时目录)")
    ap.add_argument("--skip-pytest", action="store_true", help="跳过 pytest, 只跑冒烟与行为基线")
    ap.add_argument("--pytest-args", default=None, help="额外传给 pytest 的参数 (如 -k foo)")
    a = ap.parse_args(argv)
    pytest_args = a.pytest_args.split() if a.pytest_args else None
    report = collect(skip_pytest=a.skip_pytest, pytest_args=pytest_args)
    out = Path(a.json) if a.json else penv.work_dir("validation", "validation.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    _print_summary(report, out)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
