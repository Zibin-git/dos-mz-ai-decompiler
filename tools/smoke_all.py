#!/usr/bin/env python3
"""Clone/fork smoke test: run every tracked DOS MZ sample through emu_probe.

This is deliberately a *Tier-0* test: no Ghidra, DOSBox-X or Open Watcom is
required.  It proves the repository is usable after a fresh clone on Windows,
Linux or macOS (x86-64 / ARM64 hosts supported by the unicorn wheel).

Pass criteria for each sample:
  * MZ header loads without exception;
  * at least one instruction executes;
  * no CPU error / unmapped memory error;
  * no write into low memory (IVT/BDA/DOS area);
  * execution stops at a known terminal reason (exit, INT handling, or budget).
"""
from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import emu_probe  # noqa: E402
import platform_env as penv  # noqa: E402

TERMINAL_RE = re.compile(r"^(exit|exit20|limit|too_many_intrs|int[0-9a-f]{2}|int21_[0-9a-f]{2})$")


def discover_samples() -> list[Path]:
    """Prefer git-tracked .exe files; fall back to a filesystem glob."""
    try:
        out = subprocess.run(["git", "ls-files", "samples/**/*.exe"], cwd=str(ROOT),
                             capture_output=True, text=True, timeout=20)
        if out.returncode == 0 and out.stdout.strip():
            paths = [ROOT / p for p in out.stdout.splitlines() if p.strip()]
            return sorted(p for p in paths if p.is_file())
    except (OSError, subprocess.SubprocessError):
        pass
    return sorted((ROOT / "samples").glob("**/bin/*.exe"))


def judge(result: dict) -> tuple[bool, list[str]]:
    problems: list[str] = []
    if result.get("error"):
        problems.append(f"cpu_error: {result['error']}")
    if result.get("low_writes"):
        problems.append(f"low_memory_writes: {len(result['low_writes'])}")
    if result.get("insn_count", 0) <= 0:
        problems.append("no_instruction_executed")
    done = str(result.get("done") or "")
    if not TERMINAL_RE.match(done):
        problems.append(f"unknown_terminal: {done}")
    return (not problems), problems


def smoke_sample(path: Path, max_insn: int = 30_000) -> dict:
    rec = {"sample": path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)}
    try:
        result = emu_probe.run_exe(path, max_insn=max_insn)
        rec.update({k: result.get(k) for k in
                    ("done", "exit", "error", "low_writes", "intrs", "insn_count")})
        ok, problems = judge(result)
        rec["ok"] = ok
        rec["problems"] = problems
    except Exception as e:  # noqa: BLE001 - smoke must report, never abort on one sample
        rec.update({"ok": False, "error": f"{type(e).__name__}: {e}",
                    "problems": ["exception"], "done": None, "exit": None,
                    "low_writes": [], "intrs": [], "insn_count": 0})
    return rec


def run_all(max_insn: int = 30_000, samples: list[Path] | None = None) -> dict:
    paths = samples if samples is not None else discover_samples()
    records = [smoke_sample(p, max_insn) for p in paths]
    passed = sum(1 for r in records if r["ok"])
    return {"ok": passed == len(records) and bool(records),
            "passed": passed, "total": len(records),
            "max_insn": max_insn,
            "host": {"os": platform.system(), "machine": platform.machine(),
                     "python": platform.python_version()},
            "samples": records}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DOS 样本冒烟测试 (无外部工具)")
    ap.add_argument("--max-insn", type=int, default=30_000)
    ap.add_argument("--json", default=None, help="JSON 报告路径 (默认临时目录)")
    ap.add_argument("samples", nargs="*", help="可选：只跑指定 exe")
    a = ap.parse_args(argv)
    samples = [Path(p).resolve() for p in a.samples] or None
    report = run_all(a.max_insn, samples)
    out = Path(a.json) if a.json else penv.work_dir("smoke", "smoke.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    for r in report["samples"]:
        flag = "OK  " if r["ok"] else "FAIL"
        print(f"{flag} {str(r['sample']):<55} "
              f"done={str(r.get('done')):<14} insn={r.get('insn_count', 0):>7} "
              f"low={len(r.get('low_writes') or [])} {';'.join(r.get('problems') or [])}")
    print(f"smoke: {report['passed']}/{report['total']} passed; report={out}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
