#!/usr/bin/env python3
"""G20: 机器码级 INT 21 语义恢复 —— 从 exe 字节扫出 DOS 调用点及其功能号/参数.

背景 (WORK_PLAN §7.3 / P11 报告 §5 G20):
  Ghidra 伪代码把 INT 21 的 AH/AL 设置折叠进 in_AX 等伪寄存器, 并译成
  `pcVar = (code *)swi(0x21); (*pcVar)();` —— 中断号在, 但**功能号/字符串参数丢失**,
  于是 QAS L1/L2 (退出码/功能号/条件) 几乎全 0, 语义还原无据可依.

  本工具不看源码、不看伪代码: 直接在函数机器码里找 `CD 21`, 再在同一基本块内
  向前回看最近的寄存器立即数装载:
    B4 imm8      MOV AH, imm8        → 功能号
    B8 imm16     MOV AX, imm16       → AH=hi, AL=lo
    B0 imm8      MOV AL, imm8        → 子功能/退出码
    BA imm16     MOV DX, imm16       → DS:DX 指针 (字符串参数)
  再按 MZ 镜像解析 DX 指向的 $-结尾字符串 (WATCOM 小模型常见 DS 偏移=镜像偏移;
  否则用 Ghidra strings 地址表回查), 分类 exit/print/open/read/write/close 等.

输出 sites[] + function_summary; 可选 --trace 与 DOSBox-X 动态 trace 的 ah 序列交叉核对
(静态恢复的 AH 集合应覆盖动态出现的程序侧功能号).

归属口径: 优先取导出 int21_static (Ghidra getFunctionContaining), 其余按最近前驱
函数入口分区 —— 导出 size 是函数体内指令地址个数, 不是连续字节长度, 不能当区间.

用法:
  python tools/int21_recover.py --exe samples/oss/find/bin/find.exe \
      --ghidra D:/tmp/oss_find_ghidra/ghidra_export.json \
      --out D:/tmp/p13_find/int21.json [--trace D:/tmp/oss_find_run/trace.log]
"""
from __future__ import annotations

import argparse
import json
import re
import struct
from collections import Counter
from pathlib import Path

# AH → (语义名, 类别)  常用 DOS 1.x–5.x 功能号
AH_NAMES: dict[int, tuple[str, str]] = {
    0x00: ("terminate_program", "exit"),
    0x01: ("read_char_stdin", "input"),
    0x02: ("print_char", "output"),
    0x06: ("direct_console_io", "console"),
    0x07: ("read_char_nofilter", "input"),
    0x08: ("read_char_stdin", "input"),
    0x09: ("print_string", "output"),
    0x0A: ("buffered_input", "input"),
    0x0B: ("check_input_status", "console"),
    0x0C: ("flush_input", "console"),
    0x0D: ("disk_reset", "disk"),
    0x0E: ("select_disk", "disk"),
    0x19: ("get_current_disk", "disk"),
    0x1A: ("set_dta", "mem"),
    0x25: ("set_interrupt_vector", "vector"),
    0x2A: ("get_date", "time"),
    0x2C: ("get_time", "time"),
    0x2F: ("get_dta", "mem"),
    0x30: ("get_dos_version", "info"),
    0x33: ("get_set_ctrl_break", "info"),
    0x35: ("get_interrupt_vector", "vector"),
    0x36: ("get_disk_free_space", "disk"),
    0x39: ("create_directory", "fs"),
    0x3A: ("remove_directory", "fs"),
    0x3B: ("change_directory", "fs"),
    0x3C: ("create_file", "fs"),
    0x3D: ("open_file", "fs"),
    0x3E: ("close_file", "fs"),
    0x3F: ("read_file", "fs"),
    0x40: ("write_file", "fs"),
    0x41: ("delete_file", "fs"),
    0x42: ("seek_file", "fs"),
    0x43: ("file_attributes", "fs"),
    0x44: ("ioctl", "fs"),
    0x45: ("dup_handle", "fs"),
    0x46: ("redirect_handle", "fs"),
    0x47: ("get_current_directory", "fs"),
    0x48: ("allocate_memory", "mem"),
    0x49: ("free_memory", "mem"),
    0x4A: ("resize_memory", "mem"),
    0x4B: ("exec_program", "process"),
    0x4C: ("terminate_with_code", "exit"),
    0x4D: ("get_exit_code", "process"),
    0x4E: ("find_first", "fs"),
    0x4F: ("find_next", "fs"),
    0x56: ("rename_file", "fs"),
    0x57: ("file_datetime", "fs"),
    0x59: ("get_extended_error", "info"),
    0x5A: ("create_temp_file", "fs"),
    0x5B: ("create_new_file", "fs"),
    0x60: ("expand_pathname", "fs"),
    0x63: ("dos_internal_63", "internal"),
    0x66: ("code_page", "info"),
    0x67: ("set_handle_count", "fs"),
}


def mz_image(path: str | Path) -> bytes:
    """读 MZ exe, 返回去掉头之后的装载镜像 (线性偏移 0 = 装载段起点)."""
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"不是 MZ 文件: {path}")
    e_cparhdr = struct.unpack_from("<H", data, 8)[0]
    hdr = e_cparhdr * 16
    return data[hdr:]


def load_base_of(export: dict) -> int:
    return int(str((export.get("program") or {}).get("load_base", "0x0")), 16)


def _read_cstr(img: bytes, off: int, limit: int = 64) -> str | None:
    if off < 0 or off >= len(img):
        return None
    chunk = img[off:off + limit]
    end = chunk.find(b"\x00")
    if end <= 0:
        return None
    raw = chunk[:end]
    if b"$" in raw:                      # '$' 结尾是 DOS 09h 串, 交给 _read_dollar
        return None
    if not all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return None
    return raw.decode("ascii", errors="replace").strip()


def _win(lo: int, s: int) -> int:
    return max(lo, s - 48)


def _read_bytes_literal(img: bytes, off: int, n: int) -> str | None:
    if off < 0 or off + n > len(img) or n <= 0:
        return None
    raw = img[off:off + n]
    if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return raw.decode("ascii", errors="replace")
    return None


def _read_dollar(img: bytes, off: int, limit: int = 128) -> str | None:
    """DOS 09h 字符串: '$' 结尾 (WATCOM C 字符串则是 NUL 结尾)."""
    if off < 0 or off >= len(img):
        return None
    chunk = img[off:off + limit]
    end = chunk.find(b"$")
    if end <= 0:
        return None
    raw = chunk[:end]
    if not all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        return None
    return raw.decode("ascii", errors="replace").strip()


def _scan_back(img: bytes, s: int, lo: int) -> dict:
    """自 CD 21 起点向前 (同基本块内最多 48 字节) 找最近的 AH/AL/CX/DX 立即数装载.

    不做完整指令解码 (会引入长度表维护), 用「最近立即数装载」+ 边界停止:
    遇到前一个 CD/ret/jmp/call 即停止 —— 保守地只看同一基本块尾部.
    """
    ah = al = cx = dx = None
    ah_dist = al_dist = dx_dist = None
    lo = max(lo, s - 48)
    i = s - 1
    while i >= lo:
        b = img[i]
        # 基本块边界: 控制转移/返回/前一个软中断 → 停止向左.
        # 注意不把 0x70-0x7F(条件跳转) 当边界: 它们常作为上一条 MOV 立即数的
        # 低字节出现 (如 b4 09 ba 70 00), 误判会提前截断回看漏掉 MOV AH.
        if b in (0xC3, 0xCB, 0xC2, 0xCA, 0xE9, 0xEA, 0xEB, 0xCC):
            break
        if b == 0xCD and i + 1 < s:
            break
        if b in (0xE8, 0x9A):
            break
        if i + 1 < s:
            if b == 0xB4 and ah is None:
                ah = img[i + 1]
                ah_dist = (s - 2) - (i + 1)
            elif b == 0xB8 and i + 2 < s and ah is None:
                v = img[i + 1] | (img[i + 2] << 8)
                ah, al = v >> 8, v & 0xFF
                ah_dist = (s - 2) - (i + 2)
                al_dist = ah_dist
            elif b == 0xB0 and i + 1 < s and al is None:
                al = img[i + 1]
                al_dist = (s - 2) - (i + 1)
        if b == 0xBA and i + 2 < s and dx is None:
            dx = img[i + 1] | (img[i + 2] << 8)
            dx_dist = (s - 2) - (i + 2)
        if b == 0xB9 and i + 2 < s and cx is None:
            cx = img[i + 1] | (img[i + 2] << 8)
        i -= 1
    if ah is None and dx is None and al is None and cx is None:
        return {}
    return {"ah": ah, "al": al, "cx": cx, "dx": dx,
            "ah_dist": ah_dist, "al_dist": al_dist, "dx_dist": dx_dist}


def _resolve_string(img: bytes, dx: int | None, export: dict, load_base: int,
                    cx: int | None = None) -> dict:
    """DX 偏移 → 字符串/字面量. 先按镜像偏移 (WATCOM 合并段实测), 再查 Ghidra strings 表.

    写句柄 (AH=40h) 的 DX 指向的不一定是 NUL 结尾串: 若 CX 立即数已知且较小,
    按 CX 长度读取字面量 (find 实测 `write(1, "\\r\\n", 2)`).
    """
    if dx is None:
        return {"string": None, "string_via": None}
    if cx is not None and 0 < cx <= 32:
        lit = _read_bytes_literal(img, dx, cx)
        if lit:
            return {"string": lit, "string_via": f"literal_cx={cx}"}
    s = _read_cstr(img, dx)
    if s:
        return {"string": s, "string_via": "image_offset"}
    s = _read_dollar(img, dx)
    if s:
        return {"string": s, "string_via": "image_dollar"}
    for st in export.get("strings") or []:
        try:
            a = int(str(st.get("addr", "0")), 16) - load_base
        except ValueError:
            continue
        if a == dx and st.get("value"):
            return {"string": st["value"], "string_via": "ghidra_strings"}
    return {"string": None, "string_via": None}


def _recon_symbol(name: str) -> str:
    """Ghidra 函数名 → recon 生成器里的稳定符号 (FUN_1000_0f45 → f_0f45)."""
    if name.startswith("FUN_") or "FUN_" in name:
        return "f_" + name.rsplit("_", 1)[-1]
    return name


def recover(exe: str | Path, export: dict, trace_log: str | Path | None = None) -> dict:
    img = mz_image(exe)
    lb = load_base_of(export)
    # 函数入口表: 注意导出里的 size 是 getBody().getNumAddresses() (体内指令地址
    # 个数), 不是连续字节长度, 不能拿 entry+size 当区间; 用 "最近前驱入口" 分区.
    # G30 后函数边界干净, 但仍有 Ghidra 未建模的代码空洞 (例如 Watcom 运行时里
    # 被单文件库带进来、无引用的辅助函数 open/create 对中的 create 分支):
    # 最近入口 + size 之内才认作该函数, 否则标 "(uncovered)" 空洞, 不冒名归到
    # 前一个函数.
    fn_entries: list[tuple[int, int, str]] = []
    for f in export.get("functions") or []:
        name = f.get("name", "?")
        try:
            off = int(str(f.get("entry", "0")), 16) - lb
        except ValueError:
            continue
        if 0 <= off < len(img):
            sz = int(f.get("size") or 0)
            fn_entries.append((off, off + max(1, sz), name))
    fn_entries.sort(key=lambda x: x[0])
    fn_starts = [a for a, _, _ in fn_entries]

    # Ghidra 导出时按 listing 归属记录的 INT21 位点 (getFunctionContaining),
    # 作为归属的首选证据; 其余位点按最近前驱函数入口归属.
    static_attr: dict[int, str] = {}
    for x in export.get("int21_static") or []:
        try:
            a = int(str(x.get("addr", "0")), 16) - lb
        except ValueError:
            continue
        if x.get("function") and 0 <= a < len(img):
            static_attr[a] = str(x["function"])

    import bisect

    def fn_at(off: int) -> tuple[str, str]:
        if off in static_attr:
            return static_attr[off], "ghidra_static"
        i = bisect.bisect_right(fn_starts, off) - 1
        if i < 0:
            return "(unattributed)", "unattributed"
        a, end, n = fn_entries[i]
        if off >= end:
            return "(uncovered)", "gap_uncovered"
        return n, "nearest_entry"

    sites = []
    # 全镜像扫描 CD 21 (不只导出函数内): Ghidra 漏掉的小函数/启动代码同样要恢复
    for s in range(0, len(img) - 1):
        if img[s] != 0xCD or img[s + 1] != 0x21:
            continue
        name, attribution = fn_at(s)
        info = _scan_back(img, s, 0)
        ah = info.get("ah")
        ax = None
        if ah is not None and info.get("al") is not None:
            ax = (ah << 8) | info["al"]
        name_kind = AH_NAMES.get(ah) if ah is not None else None
        st = _resolve_string(img, info.get("dx"), export, lb, info.get("cx"))
        conf = "unknown"
        if ah is not None:
            conf = "high" if (info.get("ah_dist") or 99) <= 6 else "medium"
        sites.append({
            "addr": hex(lb + s), "offset": s,             "function": name,
            "recon_symbol": _recon_symbol(name),
            "attributed": name not in ("(unattributed)", "(uncovered)"),
            "attribution": attribution,
            "ah": ah, "al": info.get("al"), "ax": ax,
            "cx": info.get("cx"), "dx": info.get("dx"),
            "kind": name_kind[1] if name_kind else None,
            "name": name_kind[0] if name_kind else None,
            "confidence": conf,
            **st,
        })
    sites.sort(key=lambda x: x["offset"])

    by_kind = Counter(s["kind"] for s in sites if s.get("kind"))
    ah_set = sorted({s["ah"] for s in sites if s["ah"] is not None})

    # 函数级语义汇总: QAS / 报告按 recon 符号消费, 不必逐位点匹配.
    fn_summary: dict[str, dict] = {}
    for s in sites:
        fn = s["function"]
        e = fn_summary.setdefault(fn, {
            "function": fn, "recon_symbol": s["recon_symbol"],
            "attribution": s["attribution"],
            "sites": 0, "ah": set(), "kinds": set(), "names": set(),
            "strings": set(), "exit_codes": set(), "addresses": [],
        })
        e["sites"] += 1
        e["addresses"].append(s["addr"])
        if s["ah"] is not None:
            e["ah"].add(s["ah"])
        for k in ("kind", "name", "string"):
            if s.get(k):
                e["kinds" if k == "kind" else "names" if k == "name" else "strings"].add(s[k])
        if s["ah"] in (0x00, 0x4C) and s["al"] is not None:
            e["exit_codes"].add(s["al"])
    for e in fn_summary.values():
        e["ah"] = sorted(e["ah"])
        e["ah_hex"] = [hex(a) for a in e["ah"]]
        e["kinds"] = sorted(e["kinds"])
        e["names"] = sorted(e["names"])
        e["strings"] = sorted(e["strings"])
        e["exit_codes"] = sorted(e["exit_codes"])

    out = {
        "exe": str(exe), "image_bytes": len(img), "load_base": hex(lb),
        "sites_total": len(sites),
        "ah_known": sum(1 for s in sites if s["ah"] is not None),
        "al_known": sum(1 for s in sites if s["al"] is not None),
        "dx_known": sum(1 for s in sites if s["dx"] is not None),
        "attributed": sum(1 for s in sites if s.get("attributed")),
        "uncovered_gap": sum(1 for s in sites if s["attribution"] == "gap_uncovered"),
        "attribution_breakdown": dict(sorted(Counter(s["attribution"] for s in sites).items())),
        "strings_resolved": sum(1 for s in sites if s.get("string")),
        "ah_set": [hex(a) for a in ah_set],
        "by_kind": dict(sorted(by_kind.items())),
        "function_summary": fn_summary,
        "sites": sites,
    }
    if trace_log and Path(trace_log).exists():
        log = Path(trace_log).read_text(encoding="utf-8", errors="replace")
        dyn = re.findall(r"Executing interrupt 21, ah=([0-9a-fA-F]+), al=([0-9a-fA-F]+)", log)
        dyn_set = sorted({int(a, 16) for a, _ in dyn})
        static_set = set(ah_set)
        out["trace_check"] = {
            "trace": str(trace_log),
            "dynamic_int21_calls": len(dyn),
            "dynamic_ah_set": [hex(a) for a in dyn_set],
            "static_ah_covered_by_trace": [hex(a) for a in sorted(static_set & set(dyn_set))],
            "static_ah_not_exercised": [hex(a) for a in sorted(static_set - set(dyn_set))],
            "dynamic_ah_missing_in_static": [hex(a) for a in sorted(set(dyn_set) - static_set)],
        }
    return out


def main():
    ap = argparse.ArgumentParser(description="G20: 机器码级 INT 21 语义恢复")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ghidra", required=True, help="Ghidra 导出 JSON (函数地址/大小/strings)")
    ap.add_argument("--trace", help="(可选) DOSBox-X trace.log 用于 AH 序列交叉核对")
    ap.add_argument("--out", help="写出 JSON")
    args = ap.parse_args()
    export = json.loads(Path(args.ghidra).read_text(encoding="utf-8"))
    res = recover(args.exe, export, args.trace)
    print(json.dumps({k: v for k, v in res.items() if k != "sites"},
                     ensure_ascii=False, indent=2)[:3000])
    if args.out:
        Path(args.out).write_text(json.dumps(res, ensure_ascii=False, indent=2),
                                  encoding="utf-8")


if __name__ == "__main__":
    main()
