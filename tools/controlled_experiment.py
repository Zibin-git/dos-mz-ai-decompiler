#!/usr/bin/env python3
"""P14 T4: 受控实验原型 (参数化场景 -> 影子探索 -> 原版裁决).

在隔离 Unicorn DOS 环境里对 cmdline / 虚拟盘文件 / 键盘输入做变异,
记录报警文本、退出码、INT21 序列与检查点地址; 影子 exe 先探索, 原版 exe
在同样条件下复跑裁决. 非 INT21 中断用最小 BIOS 桩继续 (INT10h 视频 /
INT16h 键盘 / INT33h 鼠标), 未实现的中断显式记录并停止, 不猜结果.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn.x86_const import (
    UC_X86_REG_AX, UC_X86_REG_CS, UC_X86_REG_IP,
    UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS, UC_X86_REG_SP,
)

from dos_vm import DosVM, PSP_SEG, parse_cmdline


def run_scenario(exe: str | Path, cmdline: str = "prog.exe",
                 files: dict[str, bytes] | None = None,
                 key_queue: bytes = b"",
                 alarm_image_offs: list[int] | None = None,
                 max_insn: int = 400000) -> dict:
    exe = Path(exe)
    parsed = parse_cmdline(cmdline)
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    vm = DosVM(files=files)
    vm.mu = mu
    if parsed["stdout_file"]:
        vm.stdout_file = parsed["stdout_file"]
        vm.files[parsed["stdout_file"]] = bytearray()
    info = vm._load_mz(exe.read_bytes(), parsed["args_tail"] + "\r")
    load = info["load_seg"] * 16
    st = {"n": 0, "reached_alarm": None, "int10": 0, "int16": 0,
          "int21": [], "exit": None, "err": None, "key_pos": 0,
          "hit_offs": []}
    alarm_set = set(alarm_image_offs or ())

    def hc(uc, addr, size, ud):
        st["n"] += 1
        link = ((uc.reg_read(UC_X86_REG_CS) & 0xFFFF) * 16
                + (uc.reg_read(UC_X86_REG_IP) & 0xFFFF) - load)
        if alarm_set and link in alarm_set:
            st["reached_alarm"] = hex(link)
        if st["n"] >= max_insn:
            uc.emu_stop()

    def hi(uc, no, ud):
        if no == 0x21:
            ax = uc.reg_read(UC_X86_REG_AX) & 0xFFFF
            st["int21"].append(f"{ax:04X}")
            if (ax >> 8) in (0x00, 0x4C) and st["exit"] is None:
                st["exit"] = ax & 0xFF
                vm._handle_21(uc)
                uc.emu_stop()
                return
            vm._handle_21(uc)
            return
        if no == 0x10:                      # BIOS 视频服务: 最小返回
            st["int10"] += 1
            ah = (uc.reg_read(UC_X86_REG_AX) >> 8) & 0xFF
            if ah in (0x00, 0x0F):
                uc.reg_write(UC_X86_REG_AX, 0x0003)
            return
        if no == 0x16:                      # BIOS 键盘: 预设按键, 耗尽即停
            st["int16"] += 1
            if st["key_pos"] < len(key_queue):
                uc.reg_write(UC_X86_REG_AX, key_queue[st["key_pos"]])
                st["key_pos"] += 1
                return
            uc.emu_stop()
            return
        if no == 0x33:                      # 鼠标服务: 无驱动
            uc.reg_write(UC_X86_REG_AX, 0)
            return
        st["err"] = f"int{no:02x}"
        uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hc)
    mu.hook_add(UC_HOOK_INTR, hi)
    for r, v in ((UC_X86_REG_CS, info["cs"]), (UC_X86_REG_IP, info["ip"]),
                 (UC_X86_REG_SS, info["ss"]), (UC_X86_REG_SP, info["sp"]),
                 (UC_X86_REG_DS, PSP_SEG), (UC_X86_REG_ES, PSP_SEG)):
        mu.reg_write(r, v)
    try:
        mu.emu_start(info["cs"] * 16 + info["ip"], 0, count=max_insn)
    except Exception as e:
        st["err"] = str(e)
    out = bytes(vm.files.get(vm.stdout_file, b"")) if vm.stdout_file else bytes(vm.console_out)
    return {
        "exe": str(exe), "cmdline": cmdline, "insn_count": st["n"],
        "reached_alarm": st["reached_alarm"], "exit": st["exit"],
        "err": st["err"], "out_bytes": out.hex(), "out_text": out.decode("latin-1", "replace"),
        "int21": st["int21"], "int10": st["int10"], "int16": st["int16"],
        "files": {k: bytes(v).hex() for k, v in vm.files.items()},
    }


def run_experiment(orig_exe: str | Path, shadow_exe: str | Path | None,
                   scenarios: list[dict], symptom_pattern: str,
                   orig_alarm_offs: list[int] | None = None,
                   shadow_alarm_offs: list[int] | None = None) -> dict:
    """按场景跑影子探索 + 原版裁决; symptom_pattern 为报警文本子串."""
    results = []
    for sc in scenarios:
        cmdline = sc["cmdline"]
        files = sc.get("files")
        keys = sc.get("keys", b"")
        shadow = (run_scenario(shadow_exe, cmdline, files, keys, shadow_alarm_offs)
                  if shadow_exe else None)
        orig = run_scenario(orig_exe, cmdline, files, keys, orig_alarm_offs)
        so = symptom_pattern.lower() in (shadow["out_text"] if shadow else "").lower()
        oo = symptom_pattern.lower() in orig["out_text"].lower()
        if oo:
            verdict = "orig_reproduced_shadow_matched" if so else "orig_reproduced_shadow_missed"
        else:
            verdict = "orig_eliminated"
        results.append({
            "id": sc.get("id"), "cmdline": cmdline, "verdict": verdict,
            "symptom_in_orig": oo, "symptom_in_shadow": so if shadow else None,
            "orig": orig, "shadow": shadow,
        })
    return {"symptom_pattern": symptom_pattern,
            "orig_exe": str(orig_exe), "shadow_exe": str(shadow_exe) if shadow_exe else None,
            "scenarios": results}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="P14 受控实验 (影子探索、原版裁决)")
    ap.add_argument("--orig", required=True)
    ap.add_argument("--shadow", default=None)
    ap.add_argument("--pattern", required=True, help="报警文本子串")
    ap.add_argument("--scenario", action="append", required=True,
                    help="命令行, 可多次; 如 'prog.exe /X'")
    ap.add_argument("--orig-alarm-off", action="append", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--shadow-alarm-off", action="append", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--out", help="JSON 报告路径")
    a = ap.parse_args(argv)
    scenarios = [{"id": f"S{i+1}", "cmdline": c} for i, c in enumerate(a.scenario)]
    rep = run_experiment(a.orig, a.shadow, scenarios, a.pattern,
                         a.orig_alarm_off, a.shadow_alarm_off)
    text = json.dumps(rep, ensure_ascii=False, indent=1)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print("verdicts:", [s["verdict"] for s in rep["scenarios"]], "->", a.out)
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
