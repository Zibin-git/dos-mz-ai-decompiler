"""P12 G23: recon 关键函数存活 (无名全局/指针全局补声明) 测试.

根因链: Ghidra 无名 RAM (iRam*/UNK_->u_*) 与指针型 DAT 全局未声明
→ 关键函数 f_0445/f_376e 编译失败被降级成 return 0 → main 空转.
这些修复基于用法证据 (下标/解引用), 推广到其他样本, 非地址特化.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT / "tools"),):
    if p not in sys.path:
        sys.path.insert(0, p)

import p9_generate as p9  # noqa: E402

REPORT = ROOT / "data/analysis_out/edit_p12_pruned/report.json"


class TestPointerGlobalDetection(unittest.TestCase):
    def test_detect_subscript_and_deref(self):
        funcs = [
            {"body": "x = g_8ba0[3]; y = *g_8ba0;"},
            {"body": "g_8ba0 = (undefined2 *)0;"},
        ]
        extra = ["g_8ba0", "g_other"]
        got = p9.detect_pointer_globals(funcs, extra)
        self.assertEqual(got, {"g_8ba0"})
        self.assertNotIn("g_other", got)

    def test_scalar_global_not_pointerized(self):
        funcs = [{"body": "if (g_044a == 1) { g_044a = 0; }"}]
        got = p9.detect_pointer_globals(funcs, ["g_044a"])
        self.assertEqual(got, set())


class TestRealEditCoreChainLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not REPORT.exists():
            raise unittest.SkipTest("edit_p12 裁剪产物未生成")
        cls.rep = json.loads(REPORT.read_text(encoding="utf-8"))

    def test_core_chain_not_stubbed(self):
        """main → 参数解析 → 环境初始化 → 主循环 全存活, 不再空转."""
        stub = set(self.rep["stubbed"])
        for fn in ["f_0647", "f_0445", "f_376e", "f_0555", "f_1a9c"]:
            self.assertNotIn(fn, stub, f"{fn} 被降级成桩 -> main 会空转")

    def test_pointer_globals_detected(self):
        self.assertIn("g_8ba0", self.rep.get("pointer_globals", []))

    def test_compile_and_link_ok(self):
        self.assertTrue(self.rep["compile_ok"])
        self.assertTrue((self.rep.get("link") or {}).get("ok"))

    def test_stub_count_reduced(self):
        """G23 修复后桩数应显著低于此前基线 14."""
        self.assertLessEqual(self.rep["stub_count"], 9)


class WatcomPathTest(unittest.TestCase):
    """WATCOM_HOME 环境变量应覆盖默认 D:/WATCOM (fork 用户自装工具路径)."""

    def test_watcom_home_override(self):
        import os
        import p9_generate as pg
        old = os.environ.get("WATCOM_HOME")
        try:
            os.environ.pop("WATCOM_HOME", None)
            self.assertEqual(pg.watcom_root(), Path("D:/WATCOM"))
            os.environ["WATCOM_HOME"] = "E:/ow2"
            self.assertEqual(pg.watcom_root(), Path("E:/ow2"))
            self.assertTrue(pg.wcc_env()["PATH"].startswith(str(Path("E:/ow2") / "binnt")))
        finally:
            if old is None:
                os.environ.pop("WATCOM_HOME", None)
            else:
                os.environ["WATCOM_HOME"] = old


if __name__ == "__main__":
    unittest.main()
