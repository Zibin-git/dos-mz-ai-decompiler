#!/usr/bin/env python3
"""类 S 显存与端口取证探针 (WORK_PLAN §2.3).

[B 支冻结 2026-12-20] 硬件控制类工作线（1-11 号问题）由用户决定暂停，
专属文档与测试已移入 archive/B-hardware-forensics/。本工具本体保留原位，
仅因 ctrg_extract.py / test_p10_tools.py 仍依赖其纯函数（RE_OUT/parse_port_arg/
scan_pseudocode 等）。冻结期内不再为本工具新增功能或写入 report；
用户另行通知恢复时，从 archive/B-hardware-forensics/README.md 反向操作。

两条证据链:
  A. 静态 (主证据, 可溯源):
     - Ghidra 伪代码扫 `outp(port,val)` / `inp(port)` / `0xB800`/`0xA000` 段引用
       → PORT_REF / VRAM_REF, 每条带函数名 + 证据定位.
     - exe 装载模块线性扫 I/O 机器码 E4/E5/E6/E7/EC/ED/EE/EF → 候选端口指令
       (标注 candidate + disassembler-free, 需与伪代码交叉核对, 不单独当证据).
  B. 动态 (钩子, 待外部工具填充):
     - port event log `{ip, port, dir, width, value}` 解析 (Bochs/QEMU/调试构建)
     - VRAM 稳定态快照差分 → {变化地址, before, after}

诚实边界:
  - 机器码线性扫描会误把数据字节当指令 → 只作 candidate, 不进 PORT_REF 硬证据.
  - Ghidra 伪代码里端口常被 BIOS (int 10h) 代理, 程序无 OUT 指令 → 静态会漏,
    需动态日志补; 探针在 report 里显式标注 coverage_gap.
  - DOSBox-X 无头构建无逐端口日志 → 动态部分默认 unavailable, 返回固定结构.

用法:
  python tools/hw_trace_forensics.py --ghidra D:/tmp/oss_mode_ghidra/ghidra_export.json --exe samples/oss/mode/bin/mode.exe
  python tools/hw_trace_forensics.py --ghidra ... --json D:/tmp/hw_mode.json
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
import mz_parser  # noqa: E402

# ---------------- 端口语义表 (DOS PC 标准, 用于标注) ----------------
PORT_NAMES = {
    0x20: "PIC1- commands", 0x21: "PIC1- mask/IMR",
    0x40: "PIT ch0 counter", 0x41: "PIT ch1", 0x42: "PIT ch2", 0x43: "PIT mode/control",
    0x60: "8042 keyboard data", 0x61: "8042 port B / speaker", 0x64: "8042 status/command",
    0x70: "CMOS index", 0x71: "CMOS data",
    0x3C8: "VGA DAC write index", 0x3C9: "VGA DAC data",
    0x3D4: "CRTC index", 0x3D5: "CRTC data (cursor/mode)",
    0x3F8: "COM1 data", 0x3F9: "COM1", 0x3FA: "COM1", 0x3FB: "COM1 line control",
    0x2F8: "COM2 data", 0x378: "LPT1 data", 0x279: "LPT1 status",
    0x1F0: "IDE data", 0x3F6: "IDE alt status",
}
VRAM_SEGMENTS = {0xA000: "VGA graphics bank (64KB)", 0xB800: "CGA/EGA/VGA text (80x25=4000B)",
                 0xB000: "MDA/Hercules text"}


def port_label(port: int) -> str:
    return PORT_NAMES.get(port & 0xFFFF, f"port 0x{port:04X}")


# ---------------- A1. Ghidra 伪代码证据 ----------------
# Ghidra decompiler 常见形态:
#   outp(0x3d4, 0xe) / outp(uVar, val) / inp(0x60) / _outp / __outp
RE_OUT = re.compile(r"\b(?:outp|outport|__?outp)\s*\(\s*([^,)]+)", re.I)
RE_IN = re.compile(r"\b(?:inp|inport|__?inp)\s*\(\s*([^,)]+)", re.I)
RE_SEG = re.compile(r"0x(?:b800|a000|b000)\b", re.I)
RE_IMM = re.compile(r"0x[0-9a-f]{1,4}\b|\b\d{1,5}\b", re.I)


def parse_port_arg(arg: str) -> int | None:
    """从 outp 参数解析立即数端口; 变量返回 None."""
    arg = arg.strip()
    if arg.lower().startswith("0x"):
        try:
            return int(arg, 16)
        except ValueError:
            return None
    if arg.isdigit():
        return int(arg)
    return None


def scan_pseudocode(ghidra_json: str | Path | dict) -> dict:
    """A1: 从 Ghidra 导出抽 PORT_REF / VRAM_REF (带函数溯源)."""
    d = (ghidra_json if isinstance(ghidra_json, dict)
         else json.loads(Path(ghidra_json).read_text(encoding="utf-8")))
    functions = d.get("functions", [])
    port_refs: list[dict] = []
    vram_refs: list[dict] = []
    for f in functions:
        name = f.get("name", "?")
        pc = f.get("pseudocode", "") or ""
        for line_no, line in enumerate(pc.splitlines(), 1):
            for m in RE_OUT.finditer(line):
                p = parse_port_arg(m.group(1))
                port_refs.append({
                    "function": name, "line": line_no, "dir": "OUT",
                    "port": p, "port_expr": m.group(1).strip(),
                    "label": port_label(p) if p is not None else "dynamic/variable",
                    "evidence": f"{name}:L{line_no}", "snippet": line.strip()[:160],
                })
            for m in RE_IN.finditer(line):
                p = parse_port_arg(m.group(1))
                port_refs.append({
                    "function": name, "line": line_no, "dir": "IN",
                    "port": p, "port_expr": m.group(1).strip(),
                    "label": port_label(p) if p is not None else "dynamic/variable",
                    "evidence": f"{name}:L{line_no}", "snippet": line.strip()[:160],
                })
            for m in RE_SEG.finditer(line):
                seg = int(m.group(0), 16)
                vram_refs.append({
                    "function": name, "line": line_no, "segment": f"0x{seg:04X}",
                    "label": VRAM_SEGMENTS.get(seg, "video segment"),
                    "evidence": f"{name}:L{line_no}", "snippet": line.strip()[:160],
                })

    # 去重 (同函数同端口同方向合并次数)
    port_agg: dict[tuple, dict] = {}
    for r in port_refs:
        key = (r["function"], r["dir"], r["port_expr"])
        if key in port_agg:
            port_agg[key]["count"] += 1
        else:
            port_agg[key] = dict(r, count=1)
    return {
        "source": "ghidra_pseudocode",
        "functions_scanned": len(functions),
        "PORT_REF": sorted(port_agg.values(), key=lambda x: (x["dir"], x["port_expr"])),
        "VRAM_REF": vram_refs,
        "port_candidates": len(port_refs),
        "vram_candidates": len(vram_refs),
    }


# ---------------- A2. exe 机器码线性扫描 (candidate) ----------------
# x86 16-bit I/O 指令:
#   E4 ib  IN AL, imm8      E5 iw  IN AX, imm8
#   E6 ib  OUT imm8, AL     E7 iw  OUT imm8, AX
#   EC     IN AL, DX        ED     IN AX, DX
#   EE     OUT DX, AL       EF     OUT DX, AX
IO_OPCODES = {
    0xE4: ("IN", "AL", "imm8"), 0xE5: ("IN", "AX", "imm8"),
    0xE6: ("OUT", "AL", "imm8"), 0xE7: ("OUT", "AX", "imm8"),
    0xEC: ("IN", "AL", "DX", 0), 0xED: ("IN", "AX", "DX", 0),
    0xEE: ("OUT", "AL", "DX", 0), 0xEF: ("OUT", "AX", "DX", 0),
}
# G42: 通用端口 —— 几乎每个 DOS 程序都碰 (读时钟/发声/PIC), 不是硬件控制的强信号.
# 命中这些只记 medium + common=True, 不计入 std_port_count.
COMMON_PORTS = {
    0x40: "PIT ch0 (读时钟/延时, 近乎所有 DOS 程序)",
    0x41: "PIT ch1", 0x43: "PIT mode/control (发声/延时)",
    0x61: "8042 port B / speaker (PC 喇叭)",
    0x20: "PIC1 command (EOI)", 0x21: "PIC1 mask",
    0xA0: "PIC2 command", 0xA1: "PIC2 mask",
}


def scan_exe_io(exe_path: str | Path, max_hits: int = 500) -> dict:
    """A2: 线性扫装载模块的 I/O 指令 (candidate, 需交叉核对)."""
    import hashlib
    data = Path(exe_path).read_bytes()
    # G42a: COM 支持 —— .COM 无 MZ 头, 整个文件从偏移 0 开始就是代码.
    try:
        mz = mz_parser.parse_mz(data)
        off = mz["load_module"]["offset"]
        size = mz["load_module"]["size"]
        file_kind = "mz"
        sha256, packed_hint = mz["sha256"], mz["packed_hint"]
    except ValueError:
        off, size, file_kind = 0, len(data), "com"
        sha256 = hashlib.sha256(data).hexdigest()
        packed_hint = False
    blob = data[off:off + size]
    # 标准 PC 端口白名单 (DOS 系统软件高频端口); 命中则置信度提升.
    std_ports = set(PORT_NAMES)
    hits = []
    i = 0
    while i < len(blob) and len(hits) < max_hits:
        op = blob[i]
        prefix66 = (op == 0x66 and i + 1 < len(blob) and blob[i + 1] in IO_OPCODES)
        if prefix66:
            op = blob[i + 1]
            op_pos = i + 1
        else:
            op_pos = i
        if op in IO_OPCODES:
            info = IO_OPCODES[op]
            entry = {"file_off": off + op_pos, "opcode": f"0x{op:02X}",
                     "dir": info[0], "width": "dword" if prefix66 else info[1],
                     "src": info[2], "prefix66": prefix66}
            if info[2] == "imm8" and op_pos + 1 < len(blob):
                port = blob[op_pos + 1]
                entry["port"] = port
                entry["label"] = port_label(port)
                entry["bytes"] = blob[i:op_pos + 2].hex()
                # G42b: 通用端口不算强信号; 标准非通用端口 = high.
                if port in COMMON_PORTS:
                    entry["confidence"] = "medium"
                    entry["common"] = True
                    entry["label"] = COMMON_PORTS[port]
                elif port in std_ports:
                    entry["confidence"] = "high"
                else:
                    entry["confidence"] = "low"
            else:
                entry["bytes"] = blob[i:op_pos + 1].hex()
                entry["confidence"] = "medium"   # DX 形式端口运行时确定, 无法静态定性
            hits.append(entry)
            i = op_pos + (2 if info[2] == "imm8" else 1)
        else:
            i += 1
    # 统计与分级
    imm_ports = Counter(h["port"] for h in hits if "port" in h)
    std_hits = [h for h in hits if h.get("confidence") == "high"]
    return {
        "source": "exe_linear_scan", "exe_sha256": sha256,
        "file_kind": file_kind, "packed_hint": packed_hint, "load_size": size,
        "candidates": hits,
        "std_port_hits": std_hits,   # 可信候选: 标准端口立即数 I/O
        "std_port_count": len(std_hits),
        "port_histogram": {f"0x{p:04X}": c for p, c in imm_ports.most_common(20)},
        "confidence_legend": {
            "high": "立即数端口在标准白名单且非通用 (LPT/COM/IDE/CMOS/VGA 等), 硬件控制强信号",
            "medium": "DX 间接端口 (运行时定性) 或通用端口 (PIT/PIC/speaker, 人人都用, 不算强信号)",
            "low": "立即数端口不在白名单, 多为 ModRM/数据字节误命中, 基本是噪声",
        },
        "prefix66_count": sum(1 for h in hits if h.get("prefix66")),
        "common_port_count": sum(1 for h in hits if h.get("common")),
        "boundary": ("线性扫描无反汇编; 仅 high 级候选有取证价值, 仍须动态插桩或人工反汇编确认触发条件. "
                     "COM 文件整篇当代码扫 (无头). 通用端口 (PIT/PIC/speaker) 已降级不计强信号. "
                     "大程序 candidate 受 max_hits 截断; 32 位 DX 间接端口 (66 EF/EC) 静态不可定性, "
                     "须动态插桩. 端口 I/O 命中只证明『程序可能碰硬件』, 不是『是硬件控制器』的判据."),
    }


# ---------------- B. 动态钩子 (待外部工具填充) ----------------
RE_PORT_EVENT = re.compile(
    r"(?:port|io)\s*(?:0x)?([0-9a-f]{1,4})\s+(IN|OUT)\s+(byte|word)\s+(?:val|value)\s*=\s*(?:0x)?([0-9a-f]+)",
    re.I)


def parse_port_log(log_path: str | Path) -> dict:
    """B: 解析外部 port I/O 日志 (Bochs/QEMU/调试构建)."""
    p = Path(log_path)
    events = []
    if not p.exists():
        return {"verdict": "unavailable", "reason": f"日志不存在: {log_path}", "events": []}
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        m = RE_PORT_EVENT.search(line)
        if m:
            events.append({
                "port": int(m.group(1), 16), "dir": m.group(2).upper(),
                "width": m.group(3).lower(), "value": int(m.group(4), 16),
                "raw": line.strip()[:160],
            })
    if not events:
        return {"verdict": "unavailable", "reason": "日志中无匹配 port 事件", "events": []}
    import hashlib
    canon = json.dumps(events, sort_keys=True).encode("utf-8")
    return {"verdict": "available", "count": len(events), "events": events,
            "events_sha256": hashlib.sha256(canon).hexdigest()}


def vram_diff(before: str | Path, after: str | Path, base: int = 0xB800,
              size: int = 4000) -> dict:
    """B: VRAM 快照差分 (两段原始快照文件)."""
    a, b = Path(before).read_bytes(), Path(after).read_bytes()
    n = min(len(a), len(b), size)
    changes = [{"offset": i, "addr": f"{base:04X}:{i:04X}",
                "before": f"0x{a[i]:02X}", "after": f"0x{b[i]:02X}"}
               for i in range(n) if a[i] != b[i]]
    return {"verdict": "available", "base": f"0x{base:04X}", "region_bytes": n,
            "change_count": len(changes), "changes": changes[:200]}


def forensics(ghidra_json: str | Path | None = None,
              exe_path: str | Path | None = None,
              port_log: str | Path | None = None,
              vram_before: str | Path | None = None,
              vram_after: str | Path | None = None) -> dict:
    """总入口: 汇总静态 + 动态取证结果, 标 coverage gap."""
    result: dict = {"static": {}, "dynamic": {}, "coverage_gaps": []}
    if ghidra_json:
        result["static"]["ghidra"] = scan_pseudocode(ghidra_json)
    if exe_path:
        result["static"]["exe"] = scan_exe_io(exe_path)
    if port_log:
        result["dynamic"]["ports"] = parse_port_log(port_log)
    if vram_before and vram_after:
        result["dynamic"]["vram"] = vram_diff(vram_before, vram_after)

    # coverage gap: 静态有候选但动态无日志 → 标注无法验证实际触发
    gh = result["static"].get("ghidra", {})
    ex = result["static"].get("exe", {})
    pseudo_ports = gh.get("port_candidates", 0)
    exe_std_ports = ex.get("std_port_count", 0)
    if (pseudo_ports > 0 or exe_std_ports > 0) and \
            result["dynamic"].get("ports", {}).get("verdict") != "available":
        result["coverage_gaps"].append(
            f"静态发现端口访问 (伪代码 {pseudo_ports} / exe 标准端口 {exe_std_ports}) "
            "但无动态 port 日志: 无法确认触发条件与实际值, 需外部 I/O 插桩.")
    if pseudo_ports == 0 and exe_std_ports == 0:
        result["coverage_gaps"].append(
            "未发现可信端口证据: Ghidra 可能内联 I/O 或程序仅用 int21/BIOS 代理, "
            "机器码 DX 间接形式静态无法定性, 需动态插桩.")
    if gh.get("vram_candidates", 0) > 0 and "vram" not in result["dynamic"]:
        result["coverage_gaps"].append(
            "静态发现显存段引用但无 VRAM 快照: 无法比对渲染结果, 需稳定态快照.")
    return result


def main():
    ap = argparse.ArgumentParser(description="类 S 显存/端口取证探针")
    ap.add_argument("--ghidra")
    ap.add_argument("--exe")
    ap.add_argument("--port-log")
    ap.add_argument("--vram-before")
    ap.add_argument("--vram-after")
    ap.add_argument("--json")
    args = ap.parse_args()
    if not (args.ghidra or args.exe or args.port_log):
        ap.error("至少提供 --ghidra / --exe / --port-log 之一")
    r = forensics(args.ghidra, args.exe, args.port_log, args.vram_before, args.vram_after)
    print(json.dumps(r, ensure_ascii=False, indent=2)[:8000])
    if args.json:
        Path(args.json).write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
        print("wrote", args.json)


if __name__ == "__main__":
    main()
