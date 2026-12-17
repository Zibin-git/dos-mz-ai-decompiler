"""P13 G28: 编译器指纹识别 + 机器码证据恢复调用实参.

目标 (用户要求): 不再硬编码"所有样本都是 Watcom"的假设, 而是按实际 .exe
机器码/横幅证据识别编译器, 输出 ABI 供生成器消除降级。所有判据基于证据,
不针对具体文件名/地址硬编码结论。
"""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import compiler_fingerprint as cfp  # noqa: E402
import p9_generate as pg  # noqa: E402


def _mz(entry_ip: int = 0x100, entry_cs: int = 0, cparhdr: int = 4,
        body: bytes = b"") -> bytes:
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 0x08, cparhdr)
    struct.pack_into("<H", hdr, 0x14, entry_ip)
    struct.pack_into("<H", hdr, 0x16, entry_cs)
    struct.pack_into("<I", hdr, 0x3C, 0)
    # 保证 body 从入口偏移 (cparhdr*16 + cs*16 + ip) 开始, 便于入口字节证据匹配
    ep = cparhdr * 16 + entry_cs * 16 + entry_ip
    pad = max(0, ep - len(hdr))
    return bytes(hdr) + (b"\x00" * pad) + body


class EntryOffsetTest(unittest.TestCase):
    def test_entry_uses_ip_at_0x14_cs_at_0x16(self):
        # 回归: 旧实现误读 0x16/0x18, 把 e_lfarlc 当 e_cs
        data = _mz(entry_ip=0x110e, entry_cs=0x10, cparhdr=4)
        self.assertEqual(cfp.entry_offset(data), 4 * 16 + 0x10 * 16 + 0x110e)

    def test_non_mz_returns_none(self):
        self.assertIsNone(cfp.entry_offset(b"NOTMZ" + b"\x00" * 60))


class PatternTest(unittest.TestCase):
    def test_compile_pattern_wildcards(self):
        pat, mask = cfp.compile_pattern("AA$$BB??CC")
        self.assertEqual(pat.hex().upper(), "AA0000BB00CC")
        self.assertEqual(mask.hex().upper(), "FF00 00FF00FF".replace(" ", ""))

    def test_dollar_matches_any_two_bytes(self):
        pat, mask = cfp.compile_pattern("E9$$FB")
        self.assertTrue(cfp._match_at(b"\x00\xE9\x12\x34\xFB\x00", 1, pat, mask))
        self.assertFalse(cfp._match_at(b"\x00\xE9\x12\x34\xFA\x00", 1, pat, mask))


class IdentifyTest(unittest.TestCase):
    def test_watcom_banner_high_confidence(self):
        banner = b"Open Watcom C/C++16 Run-Time system. Copyright (c) Open Watcom"
        nullmsg = b"*** NULL assignment detected"
        body = nullmsg + b"\x00" * 8 + banner
        data = _mz(entry_ip=0x100, body=body)
        r = cfp.identify(data)
        self.assertEqual(r["conclusion"]["compiler"], "Watcom C/C++ (16-bit DOS)")
        # 本用例只构造了字符串证据 (单一 kind) → medium; 真实样本有入口字节+字符串 → high
        self.assertIn(r["conclusion"]["confidence"], ("medium", "high"))
        abi = cfp.abi_for_ghidra(r)
        self.assertTrue(abi["enabled"])
        self.assertTrue(abi["cspec_watcom"])
        self.assertTrue(abi["varargs_on_stack"])
        self.assertEqual(abi["reg_args"], ["AX", "DX", "BX", "CX"])

    def test_watcom_entry_bytes_evidence(self):
        # 入口 jmp + NULL 检查串 = 两类独立证据之一
        entry = bytes.fromhex("EB3703002A2A2A204E554C4C2061737369676E6D656E7420646574656374656400")
        data = _mz(entry_ip=0x100, body=entry + b"Open Watcom")
        r = cfp.identify(data)
        kinds = {h["kind"] for d in r["details"] if d["id"] == "watcom16"
                 for h in d["checks"] if h["matched"]}
        self.assertIn("entry_bytes", kinds)
        self.assertIn("string", kinds)

    def test_unknown_when_no_evidence(self):
        r = cfp.identify(_mz(body=b"hello world, no compiler banner here"))
        self.assertEqual(r["conclusion"]["compiler"], "unknown")
        self.assertFalse(cfp.abi_for_ghidra(r)["enabled"])

    def test_djgpp_go32stub_at_512(self):
        data = bytearray(0x200 + 16)  # 512+ 字节
        data[0:2] = b"MZ"
        struct.pack_into("<H", data, 0x08, 4)
        data[0x200:0x208] = b"go32stub"
        r = cfp.identify(bytes(data))
        self.assertEqual(r["conclusion"]["compiler"], "DJGPP (GCC for DOS, 32-bit COFF)")


class MachineArgRecoveryTest(unittest.TestCase):
    """G28b: 调用点寄存器证据恢复实参 (通用, 不针对具体函数)."""

    def test_parse_regs_evidence(self):
        self.assertEqual(pg._parse_regs_evidence("AX=DX;BX=AX"),
                         {"AX": "DX", "BX": "AX"})
        self.assertEqual(pg._parse_regs_evidence(""), {})

    def test_recover_single_arg_from_dx_slot(self):
        # 调用者第2形参(param_2)在 Watcom ABI 的 DX 槽; 被调 f_leaf 单参。
        # 机器证据 AX=DX → f_leaf(param_2)。
        functions = [
            {"orig": "FUN_1000_0aea", "name": "f_0aea", "params": "uint param_1",
             "body": "{ return param_1; }", "loose": False, "calls": []},
            {"orig": "FUN_1000_0b01", "name": "f_0b01",
             "params": "int *param_1,undefined1 param_2",
             "body": "{ f_0aea(); return; }", "loose": False,
             "calls": [{"at": "0x10b0b", "target": "1000:0aea", "regs": "AX=DX;BX=AX"}]},
        ]
        export = {"functions": [
            {"name": "FUN_1000_0aea", "entry": "0x10aea"},
            {"name": "FUN_1000_0b01", "entry": "0x10b01"},
        ]}
        abi = {"enabled": True, "reg_args": ["AX", "DX", "BX", "CX"]}
        n = pg.recover_args_from_machine(functions, export, abi)
        self.assertEqual(n, 1)
        self.assertIn("f_0aea(param_2)", functions[1]["body"])

    def test_no_recovery_without_abi(self):
        functions = [{"orig": "FUN_x", "name": "f_leaf", "params": "uint param_1",
                      "body": "{ return param_1; }", "loose": False, "calls": []}]
        self.assertEqual(pg.recover_args_from_machine(functions, {}, None), 0)

    def test_promote_stack_param_and_call_site(self):
        # cdecl/varargs 包装: Ghidra 漏标形参, body 读 in_stack_00000002;
        # 调用点前 push AX 且 mov ax,0x87 → f_printf((byte*)0x87)。
        functions = [
            {"orig": "FUN_1000_0c1f", "name": "f_0c1f",
             "params": "undefined2 param_1,byte *param_2,uint *param_3",
             "body": "{ return; }", "loose": False, "calls": []},
            {"orig": "FUN_1000_0bab", "name": "f_0bab", "params": "void",
             "body": "{ undefined2 in_stack_00000002; f_0c1f(0,in_stack_00000002,&uStack0004); return; }",
             "loose": False, "entry": "0x10bab", "calls": []},
            {"orig": "FUN_1000_028a", "name": "f_028a", "params": "void",
             "body": "{ f_0bab(); return; }", "loose": False,
             "calls": [{"at": "0x10291", "target": "1000:0bab",
                        "regs": "AX=0x87", "stack": "AX"}]},
        ]
        export = {"functions": [{"name": "FUN_1000_0bab", "entry": "0x10bab"}]}
        abi = {"enabled": True, "reg_args": ["AX", "DX", "BX", "CX"]}
        n = pg.promote_stack_args(functions, export, abi)
        self.assertGreaterEqual(n, 1)
        # 类型推断: in_stack 作为 f_0c1f 的 byte* 形参 → 提升为 byte*, 常量加强转
        self.assertIn("(byte *)0x87", functions[2]["body"])
        self.assertIn("param_1", functions[1]["body"])


if __name__ == "__main__":
    unittest.main()
