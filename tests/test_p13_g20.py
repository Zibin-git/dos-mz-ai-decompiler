"""P13 G20: 机器码级 INT 21 语义恢复回归测试.

覆盖:
  - MZ 镜像剥离 e_cparhdr*16;
  - 从 CD 21 向前同基本块回看 MOV AH/AL/AX/CX/DX 立即数装载, 遇 ret 等边界停止;
  - DX 字符串解析 (NUL / '$' / CX 定长字面量);
  - 函数归属: int21_static (Ghidra getFunctionContaining) 优先, 否则最近前驱入口;
    但位点超出该函数 entry+size 近似范围 (Ghidra 未建模的代码空洞) 时标
    (uncovered)/gap_uncovered, 不冒名归到前一个函数;
  - 函数级语义汇总 (ah/kinds/strings/exit_codes) 与 recon 符号映射;
  - trace 交叉核对字段.
"""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import int21_recover as R  # noqa: E402


def make_mz(img: bytes, paras: int = 2) -> bytes:
    hdr = bytearray(paras * 16)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, paras)   # e_cparhdr
    return bytes(hdr) + img


def build_image() -> bytes:
    img = bytearray(0x100)
    # 0x00: mov ah,3d; mov dx,0x10; int 21; ret
    img[0x00:0x08] = bytes([0xB4, 0x3D, 0xBA, 0x10, 0x00, 0xCD, 0x21, 0xC3])
    img[0x10:0x19] = b"FILE.TXT\x00"
    # 0x20: mov ax,0x4c03 (小端: imm16=0x4c03 → ah=4c al=03); int 21; ret
    img[0x20:0x26] = bytes([0xB8, 0x03, 0x4C, 0xCD, 0x21, 0xC3])
    # 0x30: mov cx,2; mov dx,0x40; mov ah,40; int 21; ret  (定长字面量)
    img[0x30:0x3B] = bytes([0xB9, 0x02, 0x00, 0xBA, 0x40, 0x00,
                            0xB4, 0x40, 0xCD, 0x21, 0xC3])
    img[0x40:0x42] = b"\r\n"
    # 0x50: mov ah,3d; ret; int 21  → 回看遇 ret 边界, 不得取到 ah
    img[0x50:0x56] = bytes([0xB4, 0x3D, 0xC3, 0xCD, 0x21, 0xC3])
    # 0x60: mov ah,09; mov dx,0x70; int 21; ret  ('$' 结尾字符串)
    img[0x60:0x68] = bytes([0xB4, 0x09, 0xBA, 0x70, 0x00, 0xCD, 0x21, 0xC3])
    img[0x70:0x76] = b"HELLO$"
    return bytes(img)


def make_export() -> dict:
    lb = 0x10000
    return {
        "program": {"name": "t.exe", "load_base": hex(lb)},
        "functions": [
            {"name": "FUN_1000_0000", "entry": hex(lb + 0x00), "size": 8},
            {"name": "FUN_1000_0020", "entry": hex(lb + 0x20), "size": 6},
            {"name": "FUN_1000_0030", "entry": hex(lb + 0x30), "size": 11},
            {"name": "FUN_1000_0050", "entry": hex(lb + 0x50), "size": 6},
            {"name": "FUN_1000_0060", "entry": hex(lb + 0x60), "size": 8},
        ],
        # Ghidra listing 归属与最近入口不同时, 以 int21_static 为准
        "int21_static": [
            {"addr": hex(lb + 0x05), "ah": 61, "function": "CUSTOM_FN"},
            {"addr": hex(lb + 0x38), "ah": 64, "function": "FUN_1000_0030"},
        ],
        "strings": [],
    }


class MzImageTest(unittest.TestCase):
    def test_header_stripped(self):
        img = build_image()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.exe"
            p.write_bytes(make_mz(img))
            self.assertEqual(R.mz_image(p), img)
            self.assertEqual(R.mz_image(p)[0x00], 0xB4)

    def test_non_mz_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "bad.exe"
            p.write_bytes(b"ZM" + b"\x00" * 32)
            with self.assertRaises(ValueError):
                R.mz_image(p)


class ScanBackTest(unittest.TestCase):
    def test_mov_ah_imm(self):
        img = build_image()
        info = R._scan_back(img, 0x05, 0)
        self.assertEqual(info["ah"], 0x3D)
        self.assertEqual(info["dx"], 0x10)

    def test_mov_ax_imm(self):
        info = R._scan_back(build_image(), 0x23, 0)
        self.assertEqual((info["ah"], info["al"]), (0x4C, 0x03))

    def test_cx_dx_ah(self):
        info = R._scan_back(build_image(), 0x38, 0)
        self.assertEqual((info["ah"], info["cx"], info["dx"]), (0x40, 2, 0x40))

    def test_ret_stops_backscan(self):
        info = R._scan_back(build_image(), 0x53, 0)
        self.assertEqual(info, {})


class StringResolveTest(unittest.TestCase):
    def test_nul_string(self):
        r = R._resolve_string(build_image(), 0x10, {}, 0x10000)
        self.assertEqual(r["string"], "FILE.TXT")
        self.assertEqual(r["string_via"], "image_offset")

    def test_dollar_string(self):
        r = R._resolve_string(build_image(), 0x70, {}, 0x10000)
        self.assertEqual(r["string"], "HELLO")
        self.assertEqual(r["string_via"], "image_dollar")

    def test_cx_literal(self):
        r = R._resolve_string(build_image(), 0x40, {}, 0x10000, cx=2)
        self.assertEqual(r["string"], "\r\n")
        self.assertTrue(r["string_via"].startswith("literal_cx="))


class RecoverAttributionTest(unittest.TestCase):
    def _recover(self, export=None, trace=None):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.exe"
            p.write_bytes(make_mz(build_image()))
            return R.recover(p, export or make_export(), trace)

    def test_site_count_and_ah(self):
        res = self._recover()
        self.assertEqual(res["sites_total"], 5)
        self.assertEqual(res["ah_known"], 4)
        by_off = {s["offset"]: s for s in res["sites"]}
        self.assertEqual(by_off[0x05]["ah"], 0x3D)
        self.assertEqual(by_off[0x05]["name"], "open_file")
        self.assertEqual(by_off[0x23]["ah"], 0x4C)
        self.assertEqual(by_off[0x38]["name"], "write_file")
        self.assertEqual(by_off[0x38]["string"], "\r\n")
        self.assertIsNone(by_off[0x53]["ah"])
        self.assertEqual(by_off[0x65]["name"], "print_string")
        self.assertEqual(by_off[0x65]["string"], "HELLO")

    def test_attribution_prefers_ghidra_static_then_nearest_entry(self):
        res = self._recover()
        by_off = {s["offset"]: s for s in res["sites"]}
        self.assertEqual(by_off[0x05]["function"], "CUSTOM_FN")
        self.assertEqual(by_off[0x05]["attribution"], "ghidra_static")
        self.assertEqual(by_off[0x23]["function"], "FUN_1000_0020")
        self.assertEqual(by_off[0x23]["attribution"], "nearest_entry")
        self.assertEqual(by_off[0x23]["recon_symbol"], "f_0020")
        self.assertEqual(res["attribution_breakdown"],
                         {"ghidra_static": 2, "nearest_entry": 3})

    def test_site_outside_function_size_is_uncovered_gap(self):
        # 最近入口 + size 之外 (Ghidra 未建模的空洞代码) 不归给前一个函数
        exp = make_export()
        for f in exp["functions"]:
            f["size"] = 1
        res = self._recover(export=exp)
        by_off = {s["offset"]: s for s in res["sites"]}
        self.assertEqual(by_off[0x23]["function"], "(uncovered)")
        self.assertEqual(by_off[0x23]["attribution"], "gap_uncovered")
        self.assertFalse(by_off[0x23]["attributed"])
        self.assertEqual(res["uncovered_gap"], 3)
        self.assertEqual(res["attribution_breakdown"],
                         {"ghidra_static": 2, "gap_uncovered": 3})

    def test_function_summary(self):
        res = self._recover()
        fs = res["function_summary"]
        self.assertEqual(fs["FUN_1000_0020"]["ah"], [0x4C])
        self.assertEqual(fs["FUN_1000_0020"]["exit_codes"], [3])
        self.assertEqual(fs["FUN_1000_0020"]["recon_symbol"], "f_0020")
        self.assertIn("write_file", fs["FUN_1000_0030"]["names"])
        self.assertIn("\r\n", fs["FUN_1000_0030"]["strings"])
        self.assertEqual(fs["CUSTOM_FN"]["attribution"], "ghidra_static")

    def test_trace_cross_check(self):
        with tempfile.TemporaryDirectory() as d:
            t = Path(d) / "trace.log"
            t.write_text(
                "Executing interrupt 21, ah=3d, al=00\n"
                "Executing interrupt 21, ah=3d, al=00\n"
                "Executing interrupt 21, ah=02, al=07\n",
                encoding="utf-8")
            res = self._recover(trace=str(t))
        tc = res["trace_check"]
        self.assertEqual(tc["dynamic_int21_calls"], 3)
        self.assertEqual(tc["dynamic_ah_set"], ["0x2", "0x3d"])
        self.assertIn("0x3d", tc["static_ah_covered_by_trace"])
        self.assertEqual(tc["dynamic_ah_missing_in_static"], ["0x2"])


class CliJsonTest(unittest.TestCase):
    def test_json_roundtrip_has_summary(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.exe"
            p.write_bytes(make_mz(build_image()))
            g = Path(d) / "g.json"
            g.write_text(json.dumps(make_export()), encoding="utf-8")
            out = Path(d) / "o.json"
            import subprocess
            rc = subprocess.run(
                [sys.executable, str(ROOT / "tools" / "int21_recover.py"),
                 "--exe", str(p), "--ghidra", str(g), "--out", str(out)],
                capture_output=True, text=True)
            self.assertEqual(rc.returncode, 0, rc.stderr)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertIn("function_summary", data)
            self.assertEqual(data["sites_total"], 5)


if __name__ == "__main__":
    unittest.main()
