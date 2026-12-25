#!/usr/bin/env python3
"""P14 T1: 症状定位器 + 机器码证据索引最小版.

从症状文字/报警子串出发:
  1. 在 Ghidra 字符串表与原版 MZ 镜像中定位字符串 (Ghidra 地址 + 镜像偏移 + 文件偏移 + 字节);
  2. 线性反汇编已知函数体, 收集 `mov r16,imm16` / `lea r16,[imm16]` 立即数站点;
  3. 从立即数集合反推该字符串所在的段基址 seg (满足 seg*16 + off == 字符串地址),
     再把 off 匹配回机器码站点, 得到可复核的交叉引用 (函数、地址、指令字节);
  4. 全程只依赖机器码 + 导出字符串表, 不信任 Ghidra 伪代码里的字符串绑定.

用法:
  python tools/symptom_locator.py --exe edit.exe --ghidra export.json \
      --symptom "Cannot open printer file" --out facts.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_16
from capstone.x86 import X86_OP_IMM, X86_OP_REG

_TOOLS_DIR = str(Path(__file__).resolve().parent)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)
from dos_vm import PSP_SEG

_MOV_IMM16 = {0xB8: "AX", 0xBB: "BX", 0xB9: "CX", 0xBA: "DX",
              0xBE: "SI", 0xBF: "DI", 0xBD: "BP", 0xBC: "SP"}


def mz_layout(exe: str | Path) -> dict:
    raw = Path(exe).read_bytes()
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise ValueError("not an MZ executable")
    f = struct.unpack_from("<14H", raw, 0)
    cparhdr, cp, cblp, crlc, lfarlc = f[4], f[2], f[1], f[3], f[12]
    hdr = cparhdr * 16
    imagelen = (cp - 1) * 512 + (cblp if cblp else 512) - hdr
    raw_img = bytearray(raw[hdr:hdr + imagelen])
    # Ghidra 地址体系对应重定位后的装载镜像 (与 dos_vm._load_mz 一致):
    # 段常量在文件里是重定位前值, 装载时加 load_seg. 不应用重定位就
    # 找不到段:偏移形式的字符串引用 (如 0x2a7b:0x7dcc).
    load_seg = PSP_SEG + 0x10
    for i in range(crlc):
        off, seg = struct.unpack_from("<2H", raw, lfarlc + i * 4)
        lin = seg * 16 + off
        if 0 <= lin <= len(raw_img) - 2:
            val = struct.unpack_from("<H", raw_img, lin)[0]
            struct.pack_into("<H", raw_img, lin, (val + load_seg) & 0xFFFF)
    return {"raw": raw, "hdr": hdr, "img": bytes(raw_img),
            "raw_img": bytes(raw[hdr:hdr + imagelen]),
            "crlc": crlc, "lfarlc": lfarlc, "load_seg": load_seg,
            "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}


def collect_imm_sites(img: bytes, functions: list[dict], load_base: int) -> list[dict]:
    """精确反汇编每个已知函数体, 收集带 imm16 的指令与偏移."""
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    md.detail = True
    sites = []
    for f in functions:
        entry = int(str(f.get("entry", "0")), 16) - load_base
        size = int(f.get("size") or 0)
        if not (0 <= entry < len(img)):
            continue
        end = min(len(img), entry + max(size, 1))
        for ins in md.disasm(img[entry:end], entry + load_base):
            if ins.mnemonic not in ("mov", "lea"):
                continue
            ops = ins.operands
            if len(ops) != 2 or ops[1].type != X86_OP_IMM:
                continue
            imm = ops[1].imm & 0xFFFF
            reg = ""
            if ops[0].type == X86_OP_REG:
                reg = ins.reg_name(ops[0].reg)
            elif ins.mnemonic == "lea" and ops[0].type == X86_OP_MEM:
                reg = ins.reg_name(ops[0].base) if ops[0].base else "?"
            off = ins.address - load_base
            sites.append({
                "function": f.get("name"), "func_entry": f.get("entry"),
                "site": hex(ins.address), "site_file_off": hex(off + _HDR[0]),
                "insn": f"{ins.mnemonic} {ins.op_str}",
                "insn_bytes": img[off:off + ins.size].hex(),
                "imm16": imm, "reg": reg, "kind": ins.mnemonic,
            })
    return sites


_HDR = [0]


def locate(exe: str | Path, ghidra_json: str | Path, symptom: str) -> dict:
    exe = Path(exe)
    lay = mz_layout(exe)
    _HDR[0] = lay["hdr"]
    export = json.loads(Path(ghidra_json).read_text(encoding="utf-8"))
    load_base = int(str(export.get("program", {}).get("load_base", "0x10000")), 16)
    img = lay["img"]
    pat = re.compile(symptom, re.IGNORECASE) if symptom.startswith("re:") else None
    needle = symptom.lower()
    strings = []
    for s in export.get("strings") or []:
        val = str(s.get("value") or "")
        if not ((pat and pat.search(val)) or (not pat and needle in val.lower())):
            continue
        addr = int(str(s.get("addr", "0")), 16)
        image_off = addr - load_base
        file_off = image_off + lay["hdr"]
        rawbytes = lay["raw"][file_off:file_off + len(val)]
        strings.append({"addr": hex(addr), "image_off": hex(image_off),
                        "file_off": hex(file_off), "value": val,
                        "bytes": rawbytes.hex(), "nul_terminated": True})
    sites = collect_imm_sites(img, export.get("functions") or [], load_base)
    imms = {s["imm16"] for s in sites}
    by_imm: dict[int, list[dict]] = {}
    for s in sites:
        by_imm.setdefault(s["imm16"], []).append(s)

    results = []
    for st in strings:
        addr = int(st["addr"], 16)
        # Ghidra 地址 = load_base + image_off; 运行时线性地址 = load_seg*16 + image_off.
        # 枚举代码里实际存在的段常量 seg, 使 off = 线性地址 - seg*16 也出现在代码立即数中.
        linear = lay["load_seg"] * 16 + (addr - load_base)
        candidates = []
        for seg in imms:
            off = linear - seg * 16
            if 0 <= off <= 0xFFFF and off in imms:
                candidates.append({"seg": f"0x{seg:04x}", "off": f"0x{off:04x}",
                                   "xrefs": by_imm[off]})
        candidates.sort(key=lambda c: len(c["xrefs"]), reverse=True)
        xrefs = candidates[0]["xrefs"] if candidates else []
        results.append({**st, "segment_candidates": candidates[:4],
                        "xrefs": xrefs,
                        "tag": "静态可判" if xrefs else "未发现直接机器码引用"})
    return {
        "exe": str(exe), "sha256": lay["sha256"], "size": lay["size"],
        "mz_header": {"hdr": lay["hdr"], "reloc_count": lay["crlc"],
                      "reloc_table_off": hex(lay["lfarlc"])},
        "load_base": hex(load_base), "symptom": symptom,
        "known_functions": len(export.get("functions") or []),
        "imm_sites_scanned": len(sites),
        "matches": results,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="P14 症状定位器 (字符串 + 机器码 xref)")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--symptom", required=True, help="子串, 或 re:正则")
    ap.add_argument("--out", help="JSON 事实包路径")
    a = ap.parse_args(argv)
    res = locate(a.exe, a.ghidra, a.symptom)
    text = json.dumps(res, ensure_ascii=False, indent=1)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    print(text if not a.out else
          f"matches={len(res['matches'])} xrefs={[len(m['xrefs']) for m in res['matches']]} -> {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
