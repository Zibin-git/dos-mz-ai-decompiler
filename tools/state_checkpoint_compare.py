"""P0-2: 状态级检查点比较器 (A 锁 / 受控实验的验证尺子).

双跑时在每次 INT21 调用前抓取全寄存器快照, 并记录 DGROUP 关键内存写与
退出码; 以「相对 DGROUP 段偏移」对齐原版与重建, 输出 JSON 级 diff.

与只看 INT21 AH 序列相比, 本比较器能发现:
  * 同一 AH 下 BX/CX/DX/DS/ES/SI/DI 的实参偏差;
  * 关键全局变量写 (如堆顶/内存块表) 的偏差;
  * 退出码与服务序列长度差异.

用法:
  python tools/state_checkpoint_compare.py orig.exe recon.exe \
      --out report.json --mem-range 0x76e0-0x7700
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

GPRS = ("AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP")
SEGS = ("DS", "ES", "SS", "CS")
REPORT_REGS = GPRS + SEGS + ("IP",)
DERIVED_REGS = tuple(s + "_rel" for s in SEGS)
# 语义等价判据: 通用寄存器 + 相对 DGROUP 的段值 (排除装载重定位与代码/栈布局)
SEMANTIC_REGS = ("AX", "BX", "CX", "DX", "SI", "DI") + DERIVED_REGS
LAYOUT_REGS = ("CS", "IP", "SP", "BP")
_REG_CONST = None


def _reg_consts():
    global _REG_CONST
    if _REG_CONST is None:
        from unicorn.x86_const import (
            UC_X86_REG_AX, UC_X86_REG_BX, UC_X86_REG_CX, UC_X86_REG_DX,
            UC_X86_REG_SI, UC_X86_REG_DI, UC_X86_REG_BP, UC_X86_REG_SP,
            UC_X86_REG_DS, UC_X86_REG_ES, UC_X86_REG_SS, UC_X86_REG_CS,
            UC_X86_REG_IP,
        )
        _REG_CONST = {
            "AX": UC_X86_REG_AX, "BX": UC_X86_REG_BX,
            "CX": UC_X86_REG_CX, "DX": UC_X86_REG_DX,
            "SI": UC_X86_REG_SI, "DI": UC_X86_REG_DI,
            "BP": UC_X86_REG_BP, "SP": UC_X86_REG_SP,
            "DS": UC_X86_REG_DS, "ES": UC_X86_REG_ES,
            "SS": UC_X86_REG_SS, "CS": UC_X86_REG_CS,
            "IP": UC_X86_REG_IP,
        }
    return _REG_CONST


def _parse_mem_ranges(specs) -> list[tuple[int, int]]:
    out = []
    for s in specs or ():
        if isinstance(s, tuple):
            out.append((int(s[0]), int(s[1])))
            continue
        a, _, b = str(s).partition("-")
        lo = int(a, 16) if a.lower().startswith("0x") else int(a, 0)
        hi = int(b, 16) if b.lower().startswith("0x") else int(b, 0) if b else lo
        out.append((lo, hi))
    return out


def _guess_dgroup(checkpoints, fallback: int) -> int:
    """取 INT21 检查点中 DS 的众数作为运行时 DGROUP 段 (忽略 0000 空段)."""
    from collections import Counter
    vals = [c["regs"].get("DS") for c in checkpoints
            if c["regs"].get("DS") not in (None, "0000")]
    if not vals:
        return fallback
    cnt = Counter(vals)
    top = max(cnt.values())
    for v in reversed(vals):
        if cnt[v] == top:
            return int(v, 16)
    return fallback


def _run_once(data: bytes, cmdline: str, max_insns: int, files,
              ranges: list[tuple[int, int]], max_int21, mem_reads,
              dgroup_seg: int, capture_writes: bool) -> dict:
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE, UC_HOOK_INTR
    from unicorn import UC_HOOK_MEM_WRITE
    root = Path(__file__).resolve().parents[1]
    if str(root / "tools") not in sys.path:
        sys.path.insert(0, str(root / "tools"))
    import dos_vm as dv

    rc = _reg_consts()
    parsed = dv.parse_cmdline(cmdline)
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    vm = dv.DosVM(files=files)
    vm.mu = mu
    info = vm._load_mz(data, parsed["args_tail"] + "\r")
    load_seg = info["load_seg"]
    dgroup_base = dgroup_seg * 16
    st = {"n": 0, "k": 0, "exit_code": None, "err": None}
    checkpoints = []
    mem_writes = []
    addrs = set(mem_reads or ())

    def _snap(uc, ordinal, site):
        regs = {name: f"{uc.reg_read(rc[name]) & 0xFFFF:04X}" for name in REPORT_REGS}
        for seg in ("DS", "ES", "SS"):
            v = uc.reg_read(rc[seg]) & 0xFFFF
            regs[seg + "_rel"] = f"{(v - dgroup_seg) & 0xFFFF:04X}"
        mem = {}
        for off in sorted(addrs):
            try:
                mem[f"0x{off:04x}"] = f"{int.from_bytes(uc.mem_read(dgroup_base + off, 2), 'little'):04X}"
            except Exception:
                mem[f"0x{off:04x}"] = None
        return {"ordinal": ordinal, "site": hex(site),
                "regs": regs, "mem": mem}

    def hc(uc, addr, size, ud):
        st["n"] += 1
        if st["n"] >= max_insns:
            uc.emu_stop()

    def hw(uc, access, addr, size, value, ud):
        if not (dgroup_base <= addr < dgroup_base + 0x10000):
            return
        off = addr - dgroup_base
        if not any(lo <= off and off + size - 1 <= hi for lo, hi in ranges):
            return
        mem_writes.append({"ordinal": st["k"] + 1, "off": f"0x{off:04x}",
                           "size": size, "val": f"{value & ((1 << (8 * size)) - 1):0{size * 2}X}"})

    def hi(uc, no, ud):
        # UC_HOOK_INTR 时 IP 指向 INT 之后; 减 2 得 INT 指令自身偏移
        cs = uc.reg_read(rc["CS"]) & 0xFFFF
        ip = uc.reg_read(rc["IP"]) & 0xFFFF
        site = cs * 16 + ip - load_seg * 16 - 2
        if no == 0x21:
            st["k"] += 1
            checkpoints.append(_snap(uc, st["k"], site))
            ax = uc.reg_read(rc["AX"]) & 0xFFFF
            ah, al = (ax >> 8) & 0xFF, ax & 0xFF
            if ah in (0x00, 0x4C) and st["exit_code"] is None:
                st["exit_code"] = al
            if max_int21 is not None and st["k"] >= max_int21:
                uc.emu_stop()
                return
            vm._handle_21(uc)
            return
        if no == 0x20 and st["exit_code"] is None:
            st["exit_code"] = 0
        uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hc)
    if capture_writes:
        mu.hook_add(UC_HOOK_MEM_WRITE, hw)
    mu.hook_add(UC_HOOK_INTR, hi)
    for name, v in (("CS", info["cs"]), ("IP", info["ip"]),
                    ("SS", info["ss"]), ("SP", info["sp"]),
                    ("DS", dv.PSP_SEG), ("ES", dv.PSP_SEG)):
        mu.reg_write(rc[name], v)
    try:
        mu.emu_start(info["cs"] * 16 + info["ip"], 0, count=max_insns)
    except Exception as e:
        st["err"] = str(e)
    return {"checkpoints": checkpoints, "mem_writes": mem_writes,
            "exit_code": st["exit_code"], "dgroup_seg": f"{dgroup_seg:04X}",
            "insns": st["n"], "done": st["n"] >= max_insns, "err": st["err"]}


def capture_run(exe, cmdline: str = "prog.exe > out.txt",
                max_insns: int = 200000, files: dict | None = None,
                mem_ranges=None, max_int21: int | None = None,
                mem_reads: list[int] | None = None,
                dgroup_seg: int | None = None) -> dict:
    """在隔离 Unicorn DOS 环境跑一次, 返回状态级检查点轨迹.

    mem_ranges: 关注的 DGROUP 相对偏移范围, 例如 [(0x76e0, 0x7700)];
                None 表示不记录内存写 (只比 INT21 检查点与 mem_reads).
    mem_reads:  在每次 INT21 检查点额外抓取的 DGROUP offset (如 [0x76ec, 0x76ee]).
    dgroup_seg: 运行时 DGROUP 段; None 时由 INT21 检查点 DS 众数自动推断.
    """
    data = Path(exe).read_bytes()
    # 关键内存写范围由调用方指定; 不指定则只比 INT21 检查点与 mem_reads
    ranges = _parse_mem_ranges(mem_ranges) if mem_ranges else []
    root = Path(__file__).resolve().parents[1]
    if str(root / "tools") not in sys.path:
        sys.path.insert(0, str(root / "tools"))
    import dos_vm as dv
    hdr_ss = struct.unpack_from("<H", data, 0x0E)[0]
    fallback = (dv.PSP_SEG + 0x10 + hdr_ss) & 0xFFFF
    if dgroup_seg is None:
        probe = _run_once(data, cmdline, max_insns, files, ranges,
                          max_int21, mem_reads, fallback, False)
        dgroup_seg = _guess_dgroup(probe["checkpoints"], fallback)
    return _run_once(data, cmdline, max_insns, files, ranges,
                     max_int21, mem_reads, dgroup_seg, True)


def compare_traces(orig: dict, recon: dict) -> dict:
    """对齐两份状态轨迹, 输出逐检查点 + 内存写 + 退出码的 JSON 报告."""
    co, cr = orig["checkpoints"], recon["checkpoints"]
    n = min(len(co), len(cr))
    cps = []
    matched = 0
    for i in range(n):
        a, b = co[i], cr[i]
        diffs = []
        layout_diffs = []
        for reg in SEMANTIC_REGS:
            va, vb = a["regs"].get(reg), b["regs"].get(reg)
            if va != vb:
                diffs.append({"reg": reg, "orig": va, "recon": vb})
        for reg in LAYOUT_REGS + SEGS:
            va, vb = a["regs"].get(reg), b["regs"].get(reg)
            if va != vb:
                layout_diffs.append({"reg": reg, "orig": va, "recon": vb})
        for off, va in sorted((a.get("mem") or {}).items()):
            vb = (b.get("mem") or {}).get(off)
            if va != vb:
                diffs.append({"reg": f"mem[{off}]", "orig": va, "recon": vb})
        if not diffs:
            matched += 1
        cps.append({"ordinal": a["ordinal"], "site_orig": a["site"],
                    "site_recon": b["site"], "status": "match" if not diffs else "diff",
                    "diffs": diffs, "layout_diffs": layout_diffs})
    for i in range(n, len(co)):
        cps.append({"ordinal": co[i]["ordinal"], "site_orig": co[i]["site"],
                    "site_recon": None, "status": "missing_in_recon", "diffs": []})
    for i in range(n, len(cr)):
        cps.append({"ordinal": cr[i]["ordinal"], "site_orig": None,
                    "site_recon": cr[i]["site"], "status": "missing_in_orig", "diffs": []})

    # 内存写按 (ordinal, off, size) 对齐比较, 记录值差异与只出现在一侧的写
    def _index(writes):
        return {(w["ordinal"], w["off"], w["size"]): w["val"] for w in writes}

    wo, wr = _index(orig["mem_writes"]), _index(recon["mem_writes"])
    mem_diffs = []
    for key in sorted(set(wo) | set(wr)):
        if wo.get(key) != wr.get(key):
            mem_diffs.append({"ordinal": key[0], "off": key[1], "size": key[2],
                              "orig": wo.get(key), "recon": wr.get(key)})
    exit_match = orig["exit_code"] == recon["exit_code"]
    eq = (matched == len(co) == len(cr) and not mem_diffs and exit_match
          and bool(co) and bool(cr))
    first = next((c for c in cps if c["status"] != "match"), None)
    if first is None and mem_diffs:
        first = {"ordinal": mem_diffs[0]["ordinal"], "status": "mem_diff",
                 "diffs": mem_diffs[:1]}
    return {
        "verdict": "equivalent" if eq else "diverged",
        "matched_checkpoints": matched,
        "checkpoint_counts": {"orig": len(co), "recon": len(cr)},
        "checkpoints": cps,
        "mem_write_diffs": mem_diffs,
        "exit_code": {"orig": orig["exit_code"], "recon": recon["exit_code"],
                      "match": exit_match},
        "first_divergence": first,
        "meta": {"orig": {k: orig[k] for k in ("dgroup_seg", "insns", "done", "err")},
                 "recon": {k: recon[k] for k in ("dgroup_seg", "insns", "done", "err")}},
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="状态级双跑检查点比较器")
    ap.add_argument("orig", help="原版 exe")
    ap.add_argument("recon", help="重建 exe")
    ap.add_argument("--out", help="JSON 报告路径 (默认 stdout)")
    ap.add_argument("--max-insns", type=int, default=200000)
    ap.add_argument("--max-int21", type=int, default=None)
    ap.add_argument("--cmdline", default="prog.exe > out.txt")
    ap.add_argument("--mem-range", action="append", default=None,
                    help="DGROUP 相对偏移范围, 如 0x76e0-0x7700 (可多次)")
    ap.add_argument("--mem-read", action="append", type=lambda s: int(s, 0),
                    default=None, help="每次 INT21 抓取的 DGROUP word 偏移 (可多次)")
    args = ap.parse_args(argv)
    o = capture_run(args.orig, args.cmdline, args.max_insns, None,
                    args.mem_range, args.max_int21, args.mem_read)
    r = capture_run(args.recon, args.cmdline, args.max_insns, None,
                    args.mem_range, args.max_int21, args.mem_read)
    rep = compare_traces(o, r)
    text = json.dumps(rep, ensure_ascii=False, indent=1)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(rep["verdict"], "matched", rep["matched_checkpoints"], "->", args.out)
    else:
        print(text)
    return 0 if rep["verdict"] == "equivalent" else 1


if __name__ == "__main__":
    raise SystemExit(main())
