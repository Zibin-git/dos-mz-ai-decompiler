"""P12 G29: main 入口识别 (CRT 字节签名 + 二进制调用图) 测试."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from tools import main_entry as me

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "samples/oss/edit/bin/edit.exe"
GHIDRA = ROOT / "data/analysis_out/edit_p12/ghidra_export.json"
SEGMENTS = ROOT / "data/analysis_out/edit_p12/segments.json"


class TestLoadBase(unittest.TestCase):
    def test_program_load_base_wins(self):
        """seg_layout 的 start_linear 是段内相对值(含 0), 不能当线性地址."""
        g = {"program": {"load_base": "0x10000"},
             "memory_blocks": [{"name": "C", "start": "0x10000"}]}
        self.assertEqual(me.load_base_from(g, None), 0x10000)

    def test_fallback_to_memory_blocks(self):
        g = {"memory_blocks": [{"name": "C", "start": "0x10000"},
                               {"name": "D", "start": "0x39ef4"}]}
        self.assertEqual(me.load_base_from(g, None), 0x10000)

    def test_default_psp(self):
        self.assertEqual(me.load_base_from(None, None), 0x10000)


class TestMZ(unittest.TestCase):
    def test_real_edit_header(self):
        mz = me.load_mz(str(EXE))
        self.assertEqual(mz["header_size"], 0x19C0)
        self.assertGreater(mz["image_size"], 170000)
        self.assertEqual(mz["nrel"], 1637)


class TestCRTMainSignature(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not GHIDRA.exists():
            raise unittest.SkipTest("edit_p12 导出未生成")
        cls.mz = me.load_mz(str(EXE))
        cls.g = json.loads(GHIDRA.read_text(encoding="utf-8"))
        cls.lb = me.load_base_from(cls.g, None)
        cls.hit = me.crt_main_signature(cls.mz, cls.lb, cls.g)

    def test_found(self):
        self.assertIsNotNone(self.hit)
        self.assertEqual(self.hit["entry_hex"], "0x2a2eb")
        self.assertEqual(self.hit["call_target_hex"], "0x2a287")

    def test_byte_pattern(self):
        # push si / xor si,si / push si / push cs / call / pop si / retf
        self.assertEqual(self.hit["bytes"], "5631f6560ee894ff5ecb")

    def test_body_compiled(self):
        self.assertEqual(self.hit["main_body_name"], "FUN_29c4_0647")
        self.assertTrue(self.hit["body_ok"])

    def test_no_false_positive_on_clrs(self):
        """clrs 无此 CRT 签名 -> 不硬套 edit 的结论."""
        clrs = ROOT / ("data/analysis_out/1b1726b2458611273222b8c357a7e946f3c6cebd6d2a2b40d76d14106577cd71/"
                       "dyn_run1/c_drive/clrs.exe")
        gj = ROOT / ("data/analysis_out/1b1726b2458611273222b8c357a7e946f3c6cebd6d2a2b40d76d14106577cd71/"
                     "ghidra_export.json")
        if not clrs.exists() or not gj.exists():
            raise unittest.SkipTest("clrs 样本未生成")
        mz = me.load_mz(str(clrs))
        g = json.loads(gj.read_text(encoding="utf-8"))
        lb = me.load_base_from(g, None)
        self.assertIsNone(me.crt_main_signature(mz, lb, g))


class TestMainChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not GHIDRA.exists():
            raise unittest.SkipTest("edit_p12 导出未生成")
        cls.g = json.loads(GHIDRA.read_text(encoding="utf-8"))
        cls.callers, cls.callees = me.scan_calls(me.load_mz(str(EXE)), 0x10000)
        cls.chain = me.trace_chain(cls.g, "FUN_29c4_0647")

    def test_chain_head(self):
        self.assertEqual(self.chain[0]["name"], "FUN_29c4_0647")
        self.assertIn("FUN_29c4_0445", self.chain[0]["calls"])
        self.assertIn("FUN_29c4_0555", self.chain[0]["calls"])

    def test_main_body_is_decompiled(self):
        self.assertTrue(all(x["decompiled"] for x in self.chain[:3]))

    def test_candidate_has_pseudocode(self):
        """main 主体必须是真实伪代码, 不是失败占位."""
        body = next(f for f in self.g["functions"] if f["name"] == "FUN_29c4_0647")
        self.assertFalse(body["pseudocode"].startswith("//"))
        self.assertIn("FUN_29c4_0445", body["pseudocode"])
        self.assertIn("FUN_29c4_0555", body["pseudocode"])


if __name__ == "__main__":
    unittest.main()
