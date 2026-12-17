"""P2 regression: register-ABI arity padding, G22 string xrefs, mode symbol map."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import p9_generate as G  # noqa: E402
import string_xref  # noqa: E402


class ArityTest(unittest.TestCase):
    def test_pad_missing_args_preserves_first_register_arguments(self):
        functions = [
            {"name": "callee", "params": "int *p,undefined2 c,int x", "body": "{ return; }"},
            {"name": "caller", "params": "", "body": "{ callee(stream); callee(stream,ch); }"},
        ]
        n = G.pad_missing_args(functions)
        self.assertEqual(n, 2)
        self.assertIn("callee(stream,0,0)", functions[1]["body"])
        self.assertIn("callee(stream,ch,0)", functions[1]["body"])
        G.mark_loose(functions)
        self.assertFalse(functions[1].get("loose"))  # no mismatch after padding

    def test_pad_missing_args_covers_zero_arg_call_sites(self):
        """Ghidra 常把 __regcall 调用反编译成 f() 而 callee 实际有两个形参;
        若跳过 n=0, wcc 会 E1014 → 整个 caller 被桩化 (find f_1d18 实例)."""
        functions = [
            {"name": "callee", "params": "uint size,undefined2 seg", "body": "{ return; }"},
            {"name": "caller", "params": "", "body": "{ callee(); }"},
        ]
        n = G.pad_missing_args(functions, allow_zero_arg={"callee"})
        self.assertEqual(n, 1)
        self.assertIn("callee(0,0)", functions[1]["body"])
        self.assertNotIn("callee(,", functions[1]["body"])
        # 无旋钮时不动 f() 调用: 全局盲补会把 find 基线从正常退出变成死循环.
        plain = [{"name": "callee", "params": "uint size,undefined2 seg", "body": ""},
                 {"name": "caller", "params": "", "body": "{ callee(); }"}]
        self.assertEqual(G.pad_missing_args(plain), 0)
        self.assertIn("callee()", plain[1]["body"])

    def test_symbol_map_handles_ghidra_underscore_prefix(self):
        smap = G.symbol_map([{"name": "DAT_0000_0463"}, {"name": "FUN_1000_08ea"}])
        self.assertEqual(smap["DAT_0000_0463"], "g_0463")
        self.assertEqual(smap["_DAT_0000_0463"], "g_0463")
        self.assertEqual(G.apply_symbols("iVar = _DAT_0000_0463; call FUN_1000_08ea();", smap),
                         "iVar = g_0463; call f_08ea();")


class StringXrefTest(unittest.TestCase):
    def test_binds_mov_ax_imm16_to_string(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "t.exe"
            header = bytearray(32)  # 28-byte MZ fields, cparhdr=2 → image offset 32
            struct.pack_into("<14H", header, 0, 0x5A4D, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            image = bytearray(0x400)
            image[0x100:0x102] = b"hi$"
            # function @0x10; MOV AX,0x100 at 0x10
            image[0x10] = 0xB8
            struct.pack_into("<H", image, 0x11, 0x100)
            exe.write_bytes(bytes(header) + bytes(image))
            export = {"program": {"load_base": "0x10000"},
                      "strings": [{"addr": "0x10100", "value": "hi$"}],
                      "functions": [{"name": "FUN_1000_0010", "entry": "0x10010", "size": 16}]}
            out = string_xref.build_xrefs(export, exe)
            self.assertEqual(out["strings_bound"], 1)
            self.assertEqual(out["xrefs"][0]["function"], "FUN_1000_0010")
            self.assertEqual(out["xrefs"][0]["reg"], "AX")
            self.assertEqual(out["xrefs"][0]["kind"], "mov_imm16")

    def test_binds_lea_and_pointer_table(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "t.exe"
            header = bytearray(32)
            struct.pack_into("<14H", header, 0, 0x5A4D, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0)
            image = bytearray(0x400)
            image[0x100:0x102] = b"hi$"
            # pointer table @0x200: near offset 0x100, then far pair seg 0x12ba / off 0x100
            struct.pack_into("<HHH", image, 0x200, 0x100, 0x12BA, 0x100)
            # LEA DX,[0x100] = 8d 16 00 01
            image[0x10:0x14] = bytes.fromhex("8d160001")
            # MOV AX,0x200 then MOV BX,0x202 (two table styles)
            image[0x20] = 0xB8
            struct.pack_into("<H", image, 0x21, 0x200)
            image[0x24] = 0xBB
            struct.pack_into("<H", image, 0x25, 0x202)
            exe.write_bytes(bytes(header) + bytes(image))
            export = {"program": {"load_base": "0x10000"},
                      "strings": [{"addr": "0x10100", "value": "hi$"}],
                      "functions": [{"name": "FUN_1000_0010", "entry": "0x10010", "size": 0x20}]}
            out = string_xref.build_xrefs(export, exe)
            kinds = {x["kind"] for x in out["xrefs"]}
            self.assertIn("lea", kinds)
            self.assertIn("near_table", kinds)
            self.assertIn("far_table", kinds)
            self.assertEqual(out["by_kind"]["lea"], 1)
            self.assertTrue(all(x["function"] == "FUN_1000_0010" for x in out["xrefs"]))


if __name__ == "__main__":
    unittest.main()
