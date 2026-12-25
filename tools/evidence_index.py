#!/usr/bin/env python3
"""P14 统一证据索引 + citation-check.

把「地址 -> 字节 / 字符串 / INT21 事件 / 调用点」建成单一事实源, 供诊断报告
引用与自动复核. 所有地址统一用 Ghidra 线性地址 (load_base + 镜像偏移),
字节取重定位后的装载镜像 (与 Ghidra 地址体系一致), 并附原文件偏移.

校验失败一律返回 ok=False, 调用方据此拒绝展示未验证结论.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from symptom_locator import mz_layout


class EvidenceIndex:
    def __init__(self, exe: str | Path, ghidra_json: str | Path | None = None):
        self.exe = Path(exe)
        self.lay = mz_layout(self.exe)
        self.load_base = 0x10000
        self.records: dict[int, dict] = {}
        export = json.loads(Path(ghidra_json).read_text(encoding="utf-8")) if ghidra_json else {}
        self.load_base = int(str(export.get("program", {}).get("load_base", "0x10000")), 16)
        self._add_functions(export)
        self._add_strings(export)
        self._add_int21(export)
        self._add_calls(export)

    def _put(self, addr: int, kind: str, **fields) -> None:
        off = addr - self.load_base
        if not (0 <= off < len(self.lay["img"])):
            return
        rec = self.records.setdefault(addr, {
            "addr": hex(addr),
            "image_off": hex(off),
            "file_off": hex(off + self.lay["hdr"]),
            "bytes": self.lay["img"][off:off + 8].hex(),
            "kinds": [],
        })
        if kind not in rec["kinds"]:
            rec["kinds"].append(kind)
        for k, v in fields.items():
            rec.setdefault(k, v)

    def _add_functions(self, export: dict) -> None:
        for f in export.get("functions") or []:
            addr = int(str(f.get("entry", "0")), 16)
            self._put(addr, "function", function=f.get("name"), size=f.get("size"))

    def _add_strings(self, export: dict) -> None:
        for s in export.get("strings") or []:
            addr = int(str(s.get("addr", "0")), 16)
            self._put(addr, "string", value=s.get("value"))

    def _add_int21(self, export: dict) -> None:
        for e in export.get("int21_static") or []:
            addr = int(str(e.get("addr", "0")), 16)
            off = addr - self.load_base
            if e.get("ah") is not None:
                # 必须回看机器码: INT 21h 的字节是 cd 21
                if not (0 <= off <= len(self.lay["img"]) - 2
                        and self.lay["img"][off:off + 2] == b"\xcd\x21"):
                    continue
            self._put(addr, "int21", ah=e.get("ah"), function=e.get("function"),
                      dx=e.get("dx"), string=e.get("string"))

    def _add_calls(self, export: dict) -> None:
        for f in export.get("functions") or []:
            for c in f.get("calls") or []:
                at = c.get("at")
                if at is None:
                    continue
                addr = int(str(at), 16) if isinstance(at, str) else int(at)
                self._put(addr, "call", caller=f.get("name"), target=c.get("target"),
                          regs=c.get("regs"))

    def verify(self, citation: dict) -> dict:
        """校验单条引用: {kind, addr, bytes?/value?/ah?}."""
        try:
            addr = int(str(citation.get("addr", "")), 16)
        except ValueError:
            return {"ok": False, "reason": "invalid_addr"}
        off = addr - self.load_base
        if not (0 <= off < len(self.lay["img"])):
            return {"ok": False, "reason": "addr_out_of_range"}
        kind = citation.get("kind")
        actual = self.lay["img"][off:off + 8].hex()
        if kind == "bytes":
            exp = str(citation.get("bytes") or "").replace(" ", "").lower()
            if not exp:
                return {"ok": False, "reason": "missing_expected_bytes"}
            if not actual.startswith(exp):
                return {"ok": False, "reason": "byte_mismatch", "actual": actual[:len(exp)]}
            return {"ok": True, "addr": hex(addr), "bytes": exp}
        rec = self.records.get(addr)
        if rec is None or kind not in (rec.get("kinds") or []):
            return {"ok": False, "reason": "no_such_indexed_evidence"}
        if kind == "string":
            want = citation.get("value")
            if want is not None and rec.get("value") != want:
                return {"ok": False, "reason": "string_mismatch", "actual": rec.get("value")}
            return {"ok": True, "addr": hex(addr), "value": rec.get("value"), "bytes": rec["bytes"]}
        if kind == "int21":
            if self.lay["img"][off:off + 2] != b"\xcd\x21":
                return {"ok": False, "reason": "not_int21"}
            ah = citation.get("ah")
            if ah is not None and rec.get("ah") is not None and int(ah) != int(rec["ah"]):
                return {"ok": False, "reason": "ah_mismatch", "actual": rec.get("ah")}
            return {"ok": True, "addr": hex(addr), "ah": rec.get("ah"), "bytes": "cd21"}
        if kind in ("function", "call"):
            return {"ok": True, "addr": hex(addr), "record": rec}
        return {"ok": False, "reason": "unknown_kind"}

    def to_dict(self) -> dict:
        return {"exe": str(self.exe), "sha256": self.lay["sha256"],
                "load_base": hex(self.load_base),
                "records": [self.records[k] for k in sorted(self.records)]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="P14 统一证据索引")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--out", help="JSON 索引路径")
    a = ap.parse_args(argv)
    idx = EvidenceIndex(a.exe, a.ghidra)
    data = idx.to_dict()
    text = json.dumps(data, ensure_ascii=False, indent=1)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"records={len(data['records'])} -> {a.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
