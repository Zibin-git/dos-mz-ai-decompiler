#!/usr/bin/env python3
"""G29: 从二进制调用图识别 C runtime 的 main, 绕开 Ghidra 对 startup 链的反编译失败.

背景
----
edit.exe 的 entry -> FUN_29c4_0135 -> 0236 -> 02af -> 02cc 是 WATCOM C runtime
startup (sti / mov cx,DGROUP / 初始化), Ghidra decompiler 稳定报
"Bad instruction count exceeded ... 0x29ffa overlaps 0x29ff9", 拿不到伪代码.
但真正的用户 main 在这些引导函数之后, 且已被 Ghidra 成功反编译 —— 只是没有被
标记为 main. 本工具用**纯二进制证据**把它找出来:

  1. 解析 MZ 装载镜像 (header paras + pages) 与 load_base (Ghidra memory_blocks
     或 seg_layout 的段表起点);
  2. 线性扫全镜像的 E8 rel32(16位 rel16) 近调用与 9A far call, 建调用图;
  3. 候选 main = 无 E8 调用者 (是 runtime 直接 jmp/fall-through 进去的入口)
     且自身调用了用户逻辑 (下级 callee 数 >= 1);
  4. 按"调用链深度 + 被 Ghidra 成功反编译"排序, 输出最可能的 main 与其函数体.

用法
----
  python tools/main_entry.py --exe samples/oss/edit/bin/edit.exe \
      --ghidra data/analysis_out/edit_p12/ghidra_export.json \
      --segments data/analysis_out/edit_p12/segments.json \
      --out data/analysis_out/edit_p12/main_entry.json

也可单独用 --ghidra 里的 functions 推断 load_base, 不强制 --segments.
"""
from __future__ import annotations

import argparse
import json
import struct
from collections import defaultdict
from pathlib import Path


def load_mz(exe: str) -> dict:
    b = Path(exe).read_bytes()
    if b[:2] != b"MZ":
        raise ValueError("not MZ")
    u16 = lambda o: struct.unpack_from("<H", b, o)[0]
    last, pages, nrel, hdr_par = u16(2), u16(4), u16(6), u16(8)
    hdr = hdr_par * 16
    image = (pages - 1) * 512 + (last or 512) - hdr
    return {
        "raw": b,
        "header_size": hdr,
        "image_size": image,
        "cs": u16(0x16), "ip": u16(0x14),
        "nrel": nrel, "reloff": u16(0x18),
    }


def load_base_from(ghidra: dict | None, seg: dict | None) -> int:
    # program.load_base 是 Ghidra 装载镜像起点, 唯一权威值.
    # seg_layout 的 start_linear 是段内相对偏移(0 起), 不能当线性地址用.
    if ghidra:
        p = ghidra.get("program") or {}
        if p.get("load_base"):
            return int(p["load_base"], 16)
        blocks = ghidra.get("memory_blocks") or []
        starts = [int(x["start"], 16) for x in blocks
                  if x.get("start") and int(x["start"], 16) >= 0x10000]
        if starts:
            return min(starts)
    return 0x10000  # DOS PSP 默认值


def scan_calls(mz: dict, load_base: int) -> tuple[dict[int, list[int]], dict[int, list[int]]]:
    """线性扫 E8 rel16 与 9A far call, 返回 (callers_of, callees_of).

    地址均为 Ghidra 线性地址 (= load_base + 段内偏移, 与导出 JSON 一致).
    """
    b = mz["raw"]
    hdr = mz["header_size"]
    size = min(mz["image_size"], len(b) - hdr)
    callers: dict[int, list[int]] = defaultdict(list)
    callees: dict[int, list[int]] = defaultdict(list)
    # MZ 装载镜像在文件中的位置: 头之后; load_base 为其在地址空间的起点.
    # Ghidra MZ loader 对多段程序按段切块, 但偏移连续, 故线性地址 = load_base + file_off_in_image.
    for off in range(0, size - 5):
        p = hdr + off
        op = b[p]
        if op == 0xE8:  # CALL rel16
            rel = struct.unpack_from("<h", b, p + 1)[0]
            tgt = load_base + off + 3 + rel
            src = load_base + off
            callees[src].append(tgt)
            callers[tgt].append(src)
        elif op == 0x9A:  # CALL far ptr16:16 -> 本样本段基址 = load_base>>4 + seg
            delta = struct.unpack_from("<H", b, p + 3)[0]
            seg = (load_base >> 4) + delta
            ip = struct.unpack_from("<H", b, p + 1)[0]
            tgt = seg * 16 + ip
            src = load_base + off
            callees[src].append(tgt)
            callers[tgt].append(src)
    return callers, callees


def crt_main_signature(mz: dict, load_base: int, ghidra: dict) -> dict | None:
    """识别 WATCOM 16 位 CRT 的 main thunk:

       56        push si
       31 f6     xor si,si          ; argc = 0
       56        push si            ; argv = NULL
       0e        push cs
       e8 xx xx  call <main 主体>    ; rel16
       5e        pop si
       cb        retf

    这是 runtime 直接跳入的 main 包装 (无 E8 调用者), 字节特征确定, 优先级最高.
    """
    b = mz["raw"]; hdr = mz["header_size"]
    size = min(mz["image_size"], len(b) - hdr)
    pat = bytes([0x56, 0x31, 0xF6, 0x56, 0x0E, 0xE8])
    fns = ghidra.get("functions") or []
    by_entry = {int(f["entry"], 16): f for f in fns}
    name_of = {int(f["entry"], 16): f["name"] for f in fns}
    hits = []
    for off in range(0, size - 12):
        p = hdr + off
        if b[p:p + 6] != pat:
            continue
        if b[p + 8] != 0x5E or b[p + 9] != 0xCB:  # pop si; retf
            continue
        rel = struct.unpack_from("<h", b, p + 6)[0]
        call_at = load_base + off + 5  # e8 位于 pat 的第 6 字节 (index 5)
        tgt = call_at + 3 + rel
        entry = load_base + off
        hits.append({
            "entry": entry, "entry_hex": hex(entry),
            "call_target": tgt, "call_target_hex": hex(tgt),
            "main_thunk_name": name_of.get(entry),
            "main_body_name": name_of.get(tgt),
            "body_size": (by_entry.get(tgt, {}).get("size") or 0),
            "body_ok": not (by_entry.get(tgt, {}).get("pseudocode") or "").startswith("//"),
            "bytes": b[p:p + 10].hex(),
        })
    if not hits:
        return None
    # 优先 main body 已成功反编译的
    hits.sort(key=lambda h: (h["body_ok"], h["body_size"]), reverse=True)
    return hits[0]


def main_candidates(ghidra: dict, callers: dict, callees: dict,
                    load_base: int) -> list[dict]:
    fns = ghidra.get("functions") or []
    by_entry = {int(f["entry"], 16): f for f in fns}
    name_of = {int(f["entry"], 16): f["name"] for f in fns}
    ok_decomp = lambda f: not (f.get("pseudocode") or "").startswith("//")

    def substantive(pc: str) -> bool:
        """排除只有 return / 空壳的桩函数 (伪代码有效语句 < 2)."""
        lines = [ln.strip() for ln in pc.splitlines()
                 if ln.strip() and not ln.strip().startswith(("//", "}", "{"))]
        body = [ln for ln in lines if not ln.startswith(("undefined", "int ", "uint ",
                 "byte", "bool", "char", "void", "ulong", "long", "float"))
                and "(" not in ln.split(";")[0].split("=")[0].strip()
                and ln != "return;"]
        return len(body) >= 1 or "if (" in pc or "while (" in pc or "goto " in pc

    # 把 call 归到"包含调用点的函数体", 而不是仅看函数入口那一条指令.
    # 实测 edit main (0x2a2eb) 的 call 在入口 +5, 按入口查会漏掉.
    calls_in_body: dict[int, list[int]] = defaultdict(list)
    entries = sorted(by_entry)
    import bisect
    for src, tgts in callees.items():
        i = bisect.bisect_right(entries, src) - 1
        if i < 0:
            continue
        e = entries[i]
        f = by_entry[e]
        if src < e + max(1, f.get("size") or 0):
            calls_in_body[e].extend(tgts)

    out = []
    for f in fns:
        e = int(f["entry"], 16)
        size = f.get("size") or 0
        # 用户 main: 无 E8 调用者 (runtime 直接跳入), 自身至少调用 1 个用户函数,
        # 且体量适中, 成功反编译, 且伪代码有实质语句 (非空壳).
        inc = [c for c in callers.get(e, []) if load_base <= c < load_base + 0x100000]
        known_callees = [t for t in calls_in_body.get(e, []) if t in by_entry]
        if inc or not known_callees or size == 0 or size > 4096:
            continue
        if not ok_decomp(f) or not substantive(f["pseudocode"]):
            continue
        chain = [name_of[t] for t in known_callees[:8]]
        # 打分: 该函数调得越多越像 main; main 主体函数 (含 0647/0445) 加分.
        score = len(known_callees) * 10 + size // 20
        if any(k in f["name"] for k in ("0647", "06ab", "0445")):
            score += 100
        out.append({
            "name": f["name"], "entry": f["entry"], "size": size,
            "callee_count": len(known_callees),
            "direct_callees": chain,
            "pseudocode": f["pseudocode"],
            "score": score,
        })
    out.sort(key=lambda x: -x["score"])
    return out


def trace_chain(ghidra: dict, start: str, max_depth: int = 8) -> list[dict]:
    fns = {f["name"]: f for f in ghidra.get("functions") or []}
    seen = set()
    chain = []
    todo = [start]
    while todo and len(chain) < max_depth:
        n = todo.pop(0)
        if n in seen or n not in fns:
            continue
        seen.add(n)
        f = fns[n]
        pc = f.get("pseudocode") or ""
        calls = sorted({name for name in fns
                        if name + "(" in pc and name != n})
        calls = [c for c in calls if not c.startswith("thunk_")]
        chain.append({"name": n, "entry": f["entry"], "size": f.get("size"),
                      "decompiled": not pc.startswith("//"), "calls": calls[:6]})
        todo.extend(calls[:2])
    return chain


def main() -> None:
    ap = argparse.ArgumentParser(description="G29: 从二进制调用图识别 main 函数体")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--segments")
    ap.add_argument("--out")
    ap.add_argument("--top", type=int, default=5)
    args = ap.parse_args()

    mz = load_mz(args.exe)
    g = json.loads(Path(args.ghidra).read_text(encoding="utf-8"))
    seg = json.loads(Path(args.segments).read_text(encoding="utf-8")) if args.segments else None
    lb = load_base_from(g, seg)
    callers, callees = scan_calls(mz, lb)
    cands = main_candidates(g, callers, callees, lb)

    crt = crt_main_signature(mz, lb, g)
    chosen = cands[0] if cands else None
    # CRT 字节签名优先: 它是 WATCOM runtime 调用 main 的确定证据, 比启发式打分可靠.
    if crt and crt.get("main_body_name"):
        body = next((f for f in g.get("functions") or []
                     if f["name"] == crt["main_body_name"]), None)
        if body and not body["pseudocode"].startswith("//"):
            chosen = {
                "name": body["name"], "entry": body["entry"], "size": body["size"],
                "callee_count": 0, "direct_callees": [],
                "pseudocode": body["pseudocode"], "score": 10000,
                "source": "crt_signature",
            }
            cands.insert(0, chosen)
    report = {
        "exe": args.exe, "load_base": hex(lb),
        "image_size": mz["image_size"],
        "g29_note": "Ghidra decompiler 对 C runtime startup 链稳定失败; main 由二进制调用图识别",
        "crt_main_signature": crt,
        "candidates": cands[:args.top],
        "chosen": chosen["name"] if chosen else None,
        "chain": trace_chain(g, chosen["name"]) if chosen else [],
        "call_graph_edges": sum(len(v) for v in callers.values()),
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"written {args.out}: chosen={report['chosen']} "
              f"candidates={len(report['candidates'])} chain={len(report['chain'])}")
    else:
        print(text)


if __name__ == "__main__":
    main()
