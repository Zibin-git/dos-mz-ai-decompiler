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


if __name__ == "__main__":
    unittest.main()
