"""P2/G27 regression: 真实 INT 21h thunk 恢复 (Ghidra swi 折叠 AH)."""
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


class RealInt21Test(unittest.TestCase):
    def test_static_map_groups_ah_by_function(self):
        export = {
            "program": {"load_base": "0x10000"},
            "int21_static": [
                {"addr": "0x10100", "ah": 0x4A, "function": "FUN_1000_0100"},
                {"addr": "0x10110", "ah": 0x30, "function": "FUN_1000_0100"},
            ],
        }
        svc = G.int21_service_map(export)
        self.assertEqual(svc["ah_by_fn"]["FUN_1000_0100"], [0x4A, 0x30])
        self.assertEqual(svc["ah_values"], [0x30, 0x4A])

    def test_entry_short_jmp_alias(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "t.exe"
            header = bytearray(32)
            # cparhdr=2, image offset 32; entry file offset 32 (load_base=0x10000)
            struct.pack_into("<14H", header, 0, 0x5A4D, 0, 2, 0, 2, 0, 0, 0, 0,
                             0, 0, 0, 0, 0)
            image = bytearray(0x100)
            image[0] = 0xEB  # jmp rel8 +0x10
            image[1] = 0x10
            exe.write_bytes(bytes(header) + bytes(image))
            export = {
                "program": {"load_base": "0x10000"},
                "functions": [
                    {"name": "entry", "entry": "0x10000", "size": 2},
                    {"name": "FUN_1000_0012", "entry": "0x10012", "size": 32},
                ],
                "int21_static": [
                    {"addr": "0x10020", "ah": 0x4A, "function": "FUN_1000_0012"},
                    {"addr": "0x10030", "ah": 0x4C, "function": "FUN_1000_0012"},
                ],
            }
            svc = G.int21_service_map(export, exe)
            self.assertEqual(svc["aliases"], {"entry": "FUN_1000_0012"})
            self.assertEqual(svc["ah_by_fn"]["entry"], [0x4A, 0x4C])

    def test_explicit_ah_overrides_replace_unknown_static_service(self):
        export = {"program": {"load_base": "0x10000"},
                  "int21_static": [{"addr": "0x10100", "ah": None,
                                    "function": "FUN_1000_0100"}]}
        svc = G.int21_service_map(export, None, {"FUN_1000_0100": [0x4E]})
        self.assertEqual(svc["ah_by_fn"]["FUN_1000_0100"], [0x4E])
        self.assertEqual(svc["overrides_applied"], ["FUN_1000_0100"])
        self.assertIn(0x4E, svc["ah_values"])

    def test_rewrite_uses_ah_thunks_and_records_gap(self):
        svc = {"ah_by_fn": {"FUN_1000_0100": [0x4A, None, 0x30]}}
        functions = [
            {"orig": "FUN_1000_0100",
             "body": "{ pcVar = (code *)swi(0x21); (*pcVar)(); swi(0x21); swi(0x21); }"},
            {"orig": "FUN_1000_0200", "body": "{ swi(0x21); }"},
        ]
        stats = G.rewrite_real_int21(functions, svc)
        self.assertEqual(stats["replaced"], 4)
        self.assertEqual(stats["ah_set"], 2)
        self.assertEqual(stats["raw"], 2)
        self.assertIn("dos_int21_4a()", functions[0]["body"])
        self.assertIn("dos_int21_30()", functions[0]["body"])
        self.assertIn("dos_int21_raw()", functions[0]["body"])
        self.assertEqual(stats["unmapped"][0]["function"], "FUN_1000_0200")
        self.assertNotIn("swi(0x21)", functions[0]["body"])
        # 关键回归: 不能留下 (*pcVar)() —— 否则 AX 返回值被当函数指针, 跳到 DS:AX
        self.assertNotIn("(*pcVar)", functions[0]["body"])

    def test_shadow_asm_emits_one_thunk_per_ah(self):
        lay = {"init_bytes": b"\x01\x02", "stack_top": 0x200, "window": 0x300}
        svc = {"ah_values": [0x30, 0x4A]}
        asm = G.emit_shadow_asm(lay, svc)
        self.assertIn("dos_int21_30_ proc near", asm)
        self.assertIn("mov ah,30h", asm)
        self.assertIn("dos_int21_4a_ proc near", asm)
        self.assertIn("int 21h", asm)
        self.assertLess(asm.index("dos_int21_30_ proc near"), asm.index("_TEXT ends"))
        decls = G.real_int21_decls(svc)
        self.assertIn("extern long dos_int21_30();", decls)


if __name__ == "__main__":
    unittest.main()
