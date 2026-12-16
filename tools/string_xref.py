#!/usr/bin/env python3
"""G22: bind recovered strings to functions via machine-code immediates.

Ghidra pseudocode often drops `$`-terminated DOS string addresses, leaving the
string table unbound.  This tool scans each exported function's machine-code
range for `MOV reg, imm16` where imm16 equals a recovered string offset, and
writes function-level xrefs.  It is evidence-only: the recon generator adds the
bindings as comments rather than guessing C statements.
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
        seen: set[tuple[int, str]] = set()
        while i < end - 2:
            op = img[i]
            reg = _MOV_IMM16.get(op)
            if reg:
                imm = struct.unpack_from("<H", img, i + 1)[0]
                if imm in by_off and (imm, reg) not in seen:
                    seen.add((imm, reg))
                    for val in by_off[imm]:
                        xrefs.append({"function": f.get("name"), "entry": f.get("entry"),
                                      "site": hex(load_base + i), "reg": reg,
                                      "string": f"0x{imm:x}", "value": val})
            i += 1
    return {"exe": str(exe), "load_base": hex(load_base), "xrefs": xrefs,
            "functions_with_xrefs": sorted({x["function"] for x in xrefs}),
            "strings_bound": len({x["string"] for x in xrefs})}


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
