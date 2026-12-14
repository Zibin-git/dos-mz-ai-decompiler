"""MZ 段布局恢复 —— 从重定位表还原「段」, 不依赖 Ghidra / 不依赖源码.

为什么要有这个工具 (P12-B1)
---------------------------
分块口径必须是**段**, 不是源码里的 .OBJ 模块: MZ 无符号表, TLINK 已按 class 合并,
`e_ovno=0` 时也没有 overlay 分文件, 模块边界不可读。但段边界是**钢性可读**的:

  重定位条目 = (位置偏移, 位置段), 位置 = 装载模块起点 + 段*16 + 偏移;
  该位置上放着一个**段值**(远指针的段部件), 取值即目标段基址(段落单位)。
  统计全部目标段值 → 段基址集合 → 相邻基址之间就是一段的真实跨度。

edit.exe 实测: 4 个目标段 (0x0000/0x0FD5/0x19C4/0x2259)
             → 3 代码段 (64,848 + 40,688 + 35,152 B) + 1 数据段 (31,072 B, 含 "DFLAT")。

入口修正
--------
`CS:IP` 未必是启动代码: edit 实测入口是 `EB 35`(jmp short), 跳过 53 字节内嵌字符串池,
真启动代码在 IP=0x0135 (`sti; mov cx,0x2259; mov es,cx`, 其中的 0x2259 正是数据段)。
Ghidra 从 CS:IP 线性扫描会把字符串当指令 → `Instruction overlaps instruction`(G26)。
本模块把真实入口单独给出 (`entry.true_ip`), 供 p9_generate 建根。

用法
----
    python tools/seg_layout.py samples/oss/edit/bin/edit.exe --out segments.json
    python tools/seg_layout.py x.exe --quiet      # 只打印一行摘要
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parent.parent / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

import mz_parser  # noqa: E402

# 可打印率判定: 32..126 可见字符, 以及 0/CR/LF/^Z (DOS 文本与填充)
_PRINTABLE = frozenset([0, 9, 10, 13, 26])
DATA_RATIO = 0.7          # >= 该比例视为数据段 (edit 数据段 92%, 代码段 35-38%)


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    n = sum(1 for c in b if 32 <= c < 127 or c in _PRINTABLE)
    return round(n / len(b), 3)


def _reloc_targets(data: bytes, mz: dict) -> tuple[dict[int, int], list[int]]:
    """全部重定位条目 → {目标段值: 次数}, 以及越界位置列表."""
    load_off = mz["load_module"]["offset"]
    load_size = mz["load_module"]["size"]
    reloc_off = mz["reloc_offset"]
    targets: dict[int, int] = {}
    oob: list[int] = []
    for i in range(mz["relocation_count"]):
        pos = reloc_off + i * 4
        if pos + 4 > len(data):
            break
        off, seg = struct.unpack_from("<2H", data, pos)
        loc = seg * 16 + off                      # 相对装载模块
        if loc + 1 >= load_size:
            oob.append(loc)
            continue
        val = struct.unpack_from("<H", data, load_off + loc)[0]
        targets[val] = targets.get(val, 0) + 1
    return targets, oob


def _resolve_entry(image: bytes, cs: int, ip: int) -> dict:
    """跟随入口处的跳转, 给出真正的启动代码位置."""
    pos = cs * 16 + ip
    info = {"cs": cs, "ip": ip, "kind": "direct", "jump": None,
            "true_cs": cs, "true_ip": ip}
    if not (0 <= pos < len(image) - 1):
        info["kind"] = "out_of_image"
        return info
    op = image[pos]
    if op == 0xEB:                                # jmp short rel8
        rel = struct.unpack_from("<b", image, pos + 1)[0]
        info.update(kind="jmp_short", jump=image[pos:pos + 2].hex(),
                    true_ip=ip + 2 + rel)
    elif op == 0xE9:                              # jmp near rel16
        rel = struct.unpack_from("<h", image, pos + 1)[0]
        info.update(kind="jmp_near", jump=image[pos:pos + 3].hex(),
                    true_ip=ip + 3 + rel)
    return info


def layout_bytes(data: bytes, name: str = "<mem>") -> dict:
    """从一个 MZ 字节流恢复段布局."""
    mz = mz_parser.parse_mz(data)
    load_off = mz["load_module"]["offset"]
    image = data[load_off:load_off + mz["load_module"]["size"]]
    total_para = len(image) // 16

    targets, oob = _reloc_targets(data, mz)
    bases = {0} | {t for t in targets if 0 <= t < total_para}
    bases = sorted(bases)

    segments = []
    for i, base in enumerate(bases):
        start = base * 16
        end = bases[i + 1] * 16 if i + 1 < len(bases) else len(image)
        chunk = image[start:end]
        if not chunk:
            continue
        ratio = _printable_ratio(chunk)
        segments.append({
            "index": len(segments),
            "base": base,
            "base_hex": f"0x{base:04X}",
            "start_linear": start,
            "end_linear": end,
            "size": len(chunk),
            "printable_ratio": ratio,
            "kind": "data" if ratio >= DATA_RATIO else "code",
            "name": "",                            # 下面按 kind 编号回填
        })
    counters = {"code": 0, "data": 0}
    for s in segments:
        s["name"] = f"{s['kind'].upper()}_{counters[s['kind']]}"
        counters[s["kind"]] += 1

    entry = _resolve_entry(image, mz["entry"]["seg"], mz["entry"]["ip"])
    entry["in_segment"] = _segment_of(segments, entry["cs"] * 16 + entry["ip"])

    return {
        "exe": str(name),
        "sha256": mz["sha256"],
        "file_size": mz["file_size"],
        "header_size": mz["header_size"],
        "image_size": len(image),
        "relocation_count": mz["relocation_count"],
        "relocation_targets": len(targets),
        "overlay_no": mz["overlay_no"],
        "entry": entry,
        "segments": segments,
        "code_segments": sum(1 for s in segments if s["kind"] == "code"),
        "data_segments": sum(1 for s in segments if s["kind"] == "data"),
        "code_bytes": sum(s["size"] for s in segments if s["kind"] == "code"),
        "data_bytes": sum(s["size"] for s in segments if s["kind"] == "data"),
        "notes": ([f"{len(oob)} 个重定位位置越界(已跳过)"] if oob else []),
    }


def _segment_of(segments: list[dict], linear: int) -> dict | None:
    for s in segments:
        if s["start_linear"] <= linear < s["end_linear"]:
            return {"index": s["index"], "name": s["name"], "kind": s["kind"]}
    return None


def layout_file(path: str | Path) -> dict:
    p = Path(path)
    return layout_bytes(p.read_bytes(), name=str(p))


def assign(functions: list[dict], lay: dict, load_base: int = 0) -> dict[str, int]:
    """函数 → 段索引. functions 的 entry 是 Ghidra 线性地址 (含 load_base)."""
    segs = lay["segments"]
    mapping: dict[str, int] = {}
    for f in functions:
        addr = f.get("entry")
        if isinstance(addr, str):
            addr = int(addr, 16)
        if addr is None:
            continue
        pos = int(addr) - int(load_base)
        for s in segs:
            if s["start_linear"] <= pos < s["end_linear"]:
                mapping[f.get("name") or f.get("entry")] = s["index"]
                break
    return mapping


def summary(lay: dict) -> str:
    segs = " + ".join(f"{s['name']}({s['size']}B,{s['kind'][0]})" for s in lay["segments"])
    return (f"{Path(lay['exe']).name}: {lay['code_segments']} code + "
            f"{lay['data_segments']} data = {lay['code_bytes'] + lay['data_bytes']}B | "
            f"{segs} | entry {lay['entry']['kind']} IP=0x{lay['entry']['true_ip']:04X}")


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="MZ 段布局恢复 (重定位表 → 段表)")
    ap.add_argument("exe")
    ap.add_argument("--out", help="写出 segments.json")
    ap.add_argument("--quiet", action="store_true", help="只打印一行摘要")
    args = ap.parse_args(argv)

    lay = layout_file(args.exe)
    if args.out:
        Path(args.out).write_text(
            json.dumps(lay, ensure_ascii=False, indent=2), encoding="utf-8")
    print(summary(lay) if args.quiet or args.out else
          json.dumps(lay, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
