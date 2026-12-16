#!/usr/bin/env python3
"""G22: bind recovered strings to functions via machine-code immediates.

Ghidra pseudocode often drops `$`-terminated DOS string addresses, leaving the
string table unbound.  This tool scans each exported function's machine-code
range for `MOV reg, imm16` where imm16 equals a recovered string offset, and
writes function-level xrefs.  It is evidence-only: the recon generator adds the
bindings as comments rather than guessing C statements.

G22b additionally recognizes two indirect forms that are common in Watcom 16-bit
code and were missed by the original MOV-only scan:
  * `LEA r16,[imm16]`  (`8D 06|r*8 iw`)
  * a word table referenced by `MOV r16,imm16`, where the word(s) at that address
    hold the string offset (`near_table`) or `seg:off` pair (`far_table`).
All entries carry a `kind` so consumers can weigh the evidence strength.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

# MOV r16, imm16 opcodes: AX, BX, CX, DX, SI, DI, BP, SP
_MOV_IMM16 = {0xB8: "AX", 0xBB: "BX", 0xB9: "CX", 0xBA: "DX",
              0xBE: "SI", 0xBF: "DI", 0xBD: "BP", 0xBC: "SP"}


def mz_image(path: str | Path) -> bytes:
    data = Path(path).read_bytes()
    f = struct.unpack_from("<14H", data, 0)
    if f[0] != 0x5A4D:
        raise ValueError("not MZ")
    hdr = f[4] * 16
    cp, cblp = f[2], f[1]
    imagelen = (cp - 1) * 512 + (cblp if cblp else 512) - hdr
    return data[hdr:hdr + imagelen]


def build_xrefs(export: dict, exe: str | Path) -> dict:
    img = mz_image(exe)
    load_base = int(str(export.get("program", {}).get("load_base", "0x10000")), 16)
    strings = export.get("strings") or []
    by_off: dict[int, list[str]] = {}
    for s in strings:
        addr = int(str(s.get("addr", "0")), 16)
        off = addr - load_base
        if 0 <= off < len(img):
            by_off.setdefault(off, []).append(str(s.get("value") or ""))
    xrefs: list[dict] = []
    for f in export.get("functions") or []:
        entry = int(str(f.get("entry", "0")), 16) - load_base
        size = int(f.get("size") or 0)
        if not (0 <= entry < len(img)):
            continue
        end = min(len(img) - 1, entry + max(size, 1))
        i = entry
        seen: set[tuple[int, str, str]] = set()

        def add(kind: str, reg: str, imm: int) -> None:
            if (imm, reg, kind) in seen or imm not in by_off:
                return
            seen.add((imm, reg, kind))
            for val in by_off[imm]:
                xrefs.append({"function": f.get("name"), "entry": f.get("entry"),
                              "site": hex(load_base + i), "reg": reg, "kind": kind,
                              "string": f"0x{imm:x}", "value": val})

        while i < end - 3:
            op = img[i]
            reg = _MOV_IMM16.get(op)
            if reg:
                imm = struct.unpack_from("<H", img, i + 1)[0]
                add("mov_imm16", reg, imm)
                # G22b: MOV r16,imm16 里 imm16 也可能是字符串指针表地址
                if 0 <= imm < len(img) - 4:
                    near = struct.unpack_from("<H", img, imm)[0]
                    if near in by_off:
                        add("near_table", reg, near)
                    far = struct.unpack_from("<H", img, imm + 2)[0]
                    if far in by_off:
                        add("far_table", reg, far)
            elif op == 0x8D:  # LEA r16,[imm16]: modrm mod=00 rm=110
                modrm = img[i + 1]
                if (modrm & 0xC7) == 0x06:
                    reg = _MOV_IMM16.get(0xB8 + ((modrm >> 3) & 7), "?")
                    add("lea", reg, struct.unpack_from("<H", img, i + 2)[0])
            i += 1
    by_kind: dict[str, int] = {}
    for x in xrefs:
        k = x.get("kind", "mov_imm16")
        by_kind[k] = by_kind.get(k, 0) + 1
    return {"exe": str(exe), "load_base": hex(load_base), "xrefs": xrefs,
            "functions_with_xrefs": sorted({x["function"] for x in xrefs}),
            "strings_bound": len({x["string"] for x in xrefs}),
            "by_kind": by_kind}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="G22: recover function↔string xrefs")
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--exe", required=True)
    ap.add_argument("--json", required=True)
    a = ap.parse_args(argv)
    export = json.loads(Path(a.ghidra).read_text(encoding="utf-8"))
    out = build_xrefs(export, a.exe)
    Path(a.json).write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"G22 xrefs: {len(out['xrefs'])} sites, {out['strings_bound']} strings, "
          f"{len(out['functions_with_xrefs'])} functions")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
