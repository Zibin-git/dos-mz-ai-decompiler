"""P12 G29: main 入口识别 (CRT 字节签名 + 二进制调用图) 测试."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from tools import main_entry as me
from tools import p9_generate as gen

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


class TestP12APruneRoot(unittest.TestCase):
    """P12-a 收尾: user main 作裁剪根 + main thunk 实参补零."""

    MAIN_ENTRY = ROOT / "data/analysis_out/edit_p12/main_entry.json"

    def test_load_main_entry_chosen(self):
        if not self.MAIN_ENTRY.exists():
            raise unittest.SkipTest("main_entry.json 未生成")
        self.assertEqual(gen.load_main_entry(str(self.MAIN_ENTRY)), "FUN_29c4_0647")

    def test_load_main_entry_missing_returns_none(self):
        self.assertIsNone(gen.load_main_entry(str(self.MAIN_ENTRY) + ".nope"))

    def test_main_invocation_pads_params(self):
        # f_0647 有 1 个形参 -> main() 必须传 1 个实参, 否则 E1151
        f = {"name": "f_0647", "params": "undefined2 param_1", "loose": False}
        self.assertEqual(gen._main_invocation(f), "f_0647(0)")
        f2 = {"name": "f_x", "params": "int a,int b", "loose": False}
        self.assertEqual(gen._main_invocation(f2), "f_x(0,0)")

    def test_main_invocation_void_and_loose(self):
        f = {"name": "f_v", "params": "void", "loose": False}
        self.assertEqual(gen._main_invocation(f), "f_v()")
        f2 = {"name": "f_l", "params": "int a", "loose": True}
        self.assertEqual(gen._main_invocation(f2), "f_l()")

    def test_reachable_from_user_main_is_small(self):
        """user main 可达闭包远小于全量 -> 裁剪真正生效 (原 jmp 根反编译失败无出边)."""
        if not GHIDRA.exists() or not self.MAIN_ENTRY.exists():
            raise unittest.SkipTest("edit_p12 产物未生成")
        export = json.loads(GHIDRA.read_text(encoding="utf-8"))
        raw = gen.split_functions(export)
        smap = gen.symbol_map(export.get("functions", []))
        functions = [t for t in (gen.translate_function(n, i["pc"], smap)
                                 for n, i in raw.items()) if t]
        root_sym = "f_" + gen.load_main_entry(str(self.MAIN_ENTRY)).split("_")[-1]
        keep = gen.reachable_from([f["name"] for f in functions], functions, [root_sym])
        self.assertIn(root_sym, keep)
        self.assertLess(len(keep), len(functions) // 3)  # 8% << 1/3


if __name__ == "__main__":
    unittest.main()
