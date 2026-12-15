#!/usr/bin/env python3
"""P12-e: 用 MZ 段表作 oracle, 比对 recon 实际切出的段 (纯二进制证据, 不看源码).

两路独立证据
------------
  路 A (oracle)  : seg_layout.py 从 MZ 重定位表还原的段表 segments.json
                   —— 4 个目标段 (edit: 3 code + 1 data), 边界来自段基址,
                      入口段来自 CS:IP + jmp 跟随. 全程不看 C 源码/Ghidra.
  路 B (recon)   : p9_generate 发射的 C 里 `#pragma code_seg("B<n>_TEXT")` ——
                   编译器实际落地的段名; 块表 blocks.json 的 main 归属.

比对维度
--------
  D1 代码段数       oracle.code_segments vs recon 发射的 B<n>_TEXT 数
  D2 段号连续覆盖    recon 段号集合是否 == oracle code 段号集合
  D3 入口段归属     oracle entry.in_segment.index vs main 函数所在 block id
  D4 数据段假函数    oracle data 段函数是否被丢弃 (G27)
  D5 单段体积 <64KB   wlink map 真实段字节 (无 map 时退回行数代理)
  D6 编译链接闭合    report.compile_ok && report.link.ok

诚实边界
--------
  - 段表既是 oracle 又被 --seg-layout 当分块输入, 所以 D1/D2 是「声明 vs 落地」
    的一致性检查 (生成器声称按 oracle 切, 编译器确实发射了这些段), 不是独立
    发现能力. 真正的独立信号是 D3 入口段归属与 D4 数据段过滤.
  - D5 有 --map 时读真实段字节 (64KB 硬证据); 无 map 时行数仅为预算代理.

用法
----
  python tools/seg_eval.py --oracle segments.json --blocks blocks.json \
      --report report.json --recon-c-dir <dir-with-recon_p*.c> --out seg_eval.json
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

_PRAGMA_RE = re.compile(r'#pragma\s+code_seg\s*\(\s*"([^"]+)"\s*\)')
_BSEG_RE = re.compile(r"^B(\d+)_TEXT$")
_BX_RE = re.compile(r"^BX_TEXT$")


def emitted_segments(c_dir: str | Path | None) -> list[str]:
    """从 recon C 源文件扫 #pragma code_seg —— 编译器实际发射的段名."""
    if not c_dir:
        return []
    d = Path(c_dir)
    if not d.exists():
        return []
    out: list[str] = []
    for c in sorted(d.glob("recon_p*.c")):
        for m in _PRAGMA_RE.finditer(c.read_text(encoding="utf-8", errors="replace")):
            if m.group(1) not in out:
                out.append(m.group(1))
    return out


def _block_of_main(blocks: dict, main_sym: str | None) -> int | None:
    for b in blocks.get("blocks") or []:
        if main_sym and main_sym in (b.get("functions") or []):
            return int(b["id"])
    return None


_MAP_SEG_RE = re.compile(
    r"^\s*(B\d+_TEXT|BX_TEXT|_TEXT)\s+CODE\s+\S+\s+[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}\s+([0-9A-Fa-f]{8})\s*$",
    re.M)


def parse_map_segments(map_path: str | Path | None) -> dict[str, int]:
    """从 wlink map 读每个 CODE 段的真实字节数 (64KB 硬限的硬证据)."""
    if not map_path or not Path(map_path).exists():
        return {}
    txt = Path(map_path).read_text(encoding="utf-8", errors="replace")
    return {m.group(1): int(m.group(2), 16) for m in _MAP_SEG_RE.finditer(txt)}


def evaluate(oracle: dict, blocks: dict, report: dict | None = None,
             recon_c_dir: str | Path | None = None,
             budget_lines: int = 2000,
             map_segments: dict[str, int] | None = None) -> dict:
    """比对两路证据, 产出逐维度 verdict + 总体裁决."""
    segs = oracle.get("segments") or []
    code_idx = [int(s["index"]) for s in segs if s.get("kind") == "code"]
    data_idx = [int(s["index"]) for s in segs if s.get("kind") == "data"]
    entry_seg = (oracle.get("entry") or {}).get("in_segment") or {}
    oracle_entry_idx = entry_seg.get("index")

    emitted = emitted_segments(recon_c_dir)
    b_code = sorted({int(m.group(1)) for s in emitted if (m := _BSEG_RE.match(s))})
    b_fallback = [s for s in emitted if _BX_RE.match(s)]

    rep = report or {}
    chosen_main = (rep.get("roots") or {}).get("chosen_main")
    main_block = _block_of_main(blocks, chosen_main)

    # D1 代码段数: oracle 3 code vs recon 发射的 B<n> 段数
    d1_ok = bool(b_code) and len(b_code) == len(code_idx)
    # D2 段号连续覆盖: B0/B1/B2 == oracle code 0/1/2
    d2_ok = b_code == sorted(code_idx)
    # D3 入口段归属: main 所在 block == oracle entry 段 index
    d3_ok = (main_block is not None and oracle_entry_idx is not None
             and main_block == oracle_entry_idx)
    # D4 数据段假函数过滤: 报告里 dropped_data_funcs > 0 且有 data 段
    dropped = int(rep.get("dropped_data_funcs") or 0)
    d4_ok = bool(data_idx) and dropped > 0
    # D5 单段体积: 优先 wlink map 的真实字节数 (64KB 硬限硬证据),
    # 退回行数代理 (仅当无 map). 两者都不把「单函数体 > 预算」误判为失败.
    seg_stats = rep.get("segments") or []
    max_lines = max((int(s.get("lines") or 0) for s in seg_stats), default=0)
    seg_bytes = map_segments or {}
    LIMIT_64K = 0x10000
    if seg_bytes:
        max_seg_name = max(seg_bytes, key=seg_bytes.get)
        max_seg_byte = seg_bytes[max_seg_name]
        d5_ok = max_seg_byte < LIMIT_64K
        d5_oracle, d5_recon = f"<{LIMIT_64K}", f"{max_seg_name}={max_seg_byte}B"
    else:
        max_seg_byte = None
        d5_ok = bool(seg_stats) and max_lines <= budget_lines
        d5_oracle, d5_recon = f"<={budget_lines}(行代理)", max_lines
    # D6 编译链接闭合
    link = rep.get("link") or {}
    d6_ok = bool(rep.get("compile_ok")) and bool(link.get("ok"))

    dims = [
        {"id": "D1", "name": "代码段数", "oracle": len(code_idx),
         "recon": len(b_code), "pass": d1_ok},
        {"id": "D2", "name": "段号连续覆盖", "oracle": sorted(code_idx),
         "recon": b_code, "pass": d2_ok},
        {"id": "D3", "name": "入口段归属", "oracle": oracle_entry_idx,
         "recon": main_block, "pass": d3_ok},
        {"id": "D4", "name": "数据段假函数过滤", "oracle": "data 段存在",
         "recon": f"drop {dropped}", "pass": d4_ok},
        {"id": "D5", "name": "单段体积<64KB", "oracle": d5_oracle,
         "recon": d5_recon, "pass": d5_ok},
        {"id": "D6", "name": "编译链接闭合", "oracle": "ok",
         "recon": f"compile={bool(rep.get('compile_ok'))} link={bool(link.get('ok'))}",
         "pass": d6_ok},
    ]
    n_pass = sum(1 for d in dims if d["pass"])
    return {
        "oracle_source": "MZ 重定位表 → 段表 (seg_layout.py, 不看源码)",
        "recon_source": "#pragma code_seg 发射段 + blocks.json main 归属 + report 闭合",
        "oracle": {
            "segments": [{"index": s["index"], "name": s["name"], "kind": s["kind"],
                          "start": s["start_linear"], "end": s["end_linear"],
                          "size": s["size"]} for s in segs],
            "code_segments": len(code_idx), "data_segments": len(data_idx),
            "entry_segment": oracle_entry_idx,
            "entry_name": entry_seg.get("name"),
        },
        "recon": {
            "emitted_segments": emitted, "code_segment_ids": b_code,
            "fallback_segments": b_fallback, "chosen_main": chosen_main,
            "main_block": main_block, "dropped_data_funcs": dropped,
            "pruned_count": rep.get("pruned_count"),
            "new_exe_bytes": (Path(str(rep["obj"])).stat().st_size
                              if rep.get("obj") and Path(str(rep["obj"])).exists() else None),
            "segment_stats": seg_stats,
            "map_segment_bytes": seg_bytes,
            "max_segment_bytes": max_seg_byte,
        },
        "dimensions": dims,
        "passed": n_pass, "total": len(dims),
        "verdict": "PASS" if n_pass == len(dims) else "PARTIAL",
        "boundary": ("段表既作 oracle 又被 --seg-layout 用作分块输入, D1/D2 是声明-落地一致性, "
                     "非独立发现; D3 入口归属与 D4 数据段过滤是独立信号; "
                     "D5 有 map 时用 wlink 真实段字节(硬证据), 无 map 时退回行数代理."),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="P12-e 段表 oracle vs recon 段比对")
    ap.add_argument("--oracle", required=True, help="segments.json")
    ap.add_argument("--blocks", required=True, help="blocks.json")
    ap.add_argument("--report", help="p9_generate report.json")
    ap.add_argument("--recon-c-dir", help="含 recon_p*.c 的目录 (扫 #pragma code_seg)")
    ap.add_argument("--map", help="wlink option map 产出的 .map (D5 读真实段字节)")
    ap.add_argument("--budget-lines", type=int, default=2000)
    ap.add_argument("--out", help="写出 seg_eval.json")
    args = ap.parse_args()

    oracle = json.loads(Path(args.oracle).read_text(encoding="utf-8"))
    blocks = json.loads(Path(args.blocks).read_text(encoding="utf-8"))
    report = (json.loads(Path(args.report).read_text(encoding="utf-8"))
              if args.report and Path(args.report).exists() else {})
    result = evaluate(oracle, blocks, report, args.recon_c_dir, args.budget_lines,
                      map_segments=parse_map_segments(args.map))
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"written {args.out}: {result['verdict']} "
              f"({result['passed']}/{result['total']})")
        print("  " + " | ".join(f"{d['id']}:{'OK' if d['pass'] else 'FAIL'}"
                                for d in result["dimensions"]))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
