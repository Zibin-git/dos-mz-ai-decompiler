"""P12-e: 段表 oracle vs recon 段比对评测测试."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tools import seg_eval as se

ROOT = Path(__file__).resolve().parent.parent
ORACLE = ROOT / "data/analysis_out/edit_p12/segments.json"
PRUNED = ROOT / "data/analysis_out/edit_p12_pruned"


class TestParseMapSegments(unittest.TestCase):
    def test_extract_code_segment_bytes(self):
        txt = """Segment                Class          Group          Address         Size
B0_TEXT                CODE           AUTO           0000:0026       00000a1f
B1_TEXT                CODE           AUTO           0000:0a45       0000294d
_DATA                  DATA           DGROUP         05f4:0000       0000007a
"""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.map"
            p.write_text(txt, encoding="utf-8")
            got = se.parse_map_segments(p)
        self.assertEqual(got, {"B0_TEXT": 0xA1F, "B1_TEXT": 0x294D})

    def test_missing_map_returns_empty(self):
        self.assertEqual(se.parse_map_segments("/no/such/map.map"), {})


class TestEmittedSegments(unittest.TestCase):
    def test_scan_pragma_code_seg(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "recon_p1.c").write_text(
                '#pragma code_seg ("B0_TEXT")\n#pragma code_seg("BX_TEXT")\n',
                encoding="utf-8")
            (Path(d) / "recon_p2.c").write_text('#pragma code_seg ("B1_TEXT")\n',
                                                encoding="utf-8")
            got = se.emitted_segments(d)
        self.assertEqual(got, ["B0_TEXT", "BX_TEXT", "B1_TEXT"])


class TestEvaluateRealArtifacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (ORACLE.exists() and (PRUNED / "report.json").exists()):
            raise unittest.SkipTest("edit_p12 裁剪产物未生成")
        cls.oracle = json.loads(ORACLE.read_text(encoding="utf-8"))
        cls.blocks = json.loads((PRUNED / "blocks.json").read_text(encoding="utf-8"))
        cls.report = json.loads((PRUNED / "report.json").read_text(encoding="utf-8"))

    def test_all_six_dimensions_pass(self):
        mp = PRUNED / "build/mapprobe.map"
        segs = se.parse_map_segments(mp) if mp.exists() else None
        r = se.evaluate(self.oracle, self.blocks, self.report, str(PRUNED),
                        map_segments=segs)
        self.assertEqual(r["passed"], 6)
        self.assertEqual(r["verdict"], "PASS")
        self.assertTrue(all(d["pass"] for d in r["dimensions"]))

    def test_entry_segment_attribution(self):
        """独立信号: main 段号 == oracle 入口段 (CODE_2=2)."""
        r = se.evaluate(self.oracle, self.blocks, self.report, str(PRUNED))
        d3 = next(d for d in r["dimensions"] if d["id"] == "D3")
        self.assertEqual(d3["oracle"], 2)
        self.assertEqual(d3["recon"], 2)
        self.assertTrue(d3["pass"])

    def test_without_map_falls_back_to_line_proxy(self):
        r = se.evaluate(self.oracle, self.blocks, self.report, str(PRUNED),
                        map_segments=None)
        d5 = next(d for d in r["dimensions"] if d["id"] == "D5")
        self.assertIn("行代理", str(d5["oracle"]))


if __name__ == "__main__":
    unittest.main()
