"""P12-B1 段布局 + P12-a 入口/分块 单元测试 (标准库 unittest).

覆盖:
  seg_layout.layout_bytes / assign / summary   —— 重定位表 → 段表 (纯二进制证据)
  p9_generate.plan_block_chunks / reachable_from / _c_ident —— 段级分块与裁剪
运行: python -m unittest tests/test_p12_seg_layout.py -v
"""
from __future__ import annotations

import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "backend"), str(ROOT / "analysis")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import seg_layout as sl          # noqa: E402
import p9_generate as p9         # noqa: E402

EDIT = ROOT / "samples" / "oss" / "edit" / "bin" / "edit.exe"
CLRS_CANDIDATES = (
    ROOT / "data" / "analysis_out"
    / "1b1726b2458611273222b8c357a7e946f3c6cebd6d2a2b40d76d14106577cd71"
    / "dyn_run1" / "c_drive" / "clrs.exe",
    ROOT / "samples" / "bin" / "clrs.exe",
)
CLRS = next((p for p in CLRS_CANDIDATES if p.exists()), CLRS_CANDIDATES[0])
CLRS_MISSING = ("缺少 clrs.exe 样本 (data/analysis_out 未入库, samples/bin/clrs.exe 也被 gitignore); "
                "本地由 samples/src/clrs_algo_suite.c 重新编译或跑流水线生成")


def _mz(image: bytes, relocs: list[tuple[int, int]], cs: int = 0, ip: int = 0) -> bytes:
    """构造最小 MZ: 64 字节头 + 图像 + 重定位表 (表在图之后, e_lfarlc 指向它)."""
    hdr_par = 4
    hdr_size = hdr_par * 16
    table = b"".join(struct.pack("<HH", off, seg) for off, seg in relocs)
    total = hdr_size + len(image) + len(table)
    pages = (total + 511) // 512
    last = total - (pages - 1) * 512
    h = bytearray(hdr_size)
    struct.pack_into("<2s13H", h, 0, b"MZ", last, pages, len(relocs), hdr_par,
                     0, 0xFFFF, 0, 0, 0, ip, cs, hdr_size + len(image), 0)
    return bytes(h) + image + table


class TestSegLayout(unittest.TestCase):
    def test_edit_four_segments(self):
        """edit: 3 代码段 + 1 数据段, 与 Ghidra memory_blocks 逐字节吻合."""
        lay = sl.layout_file(EDIT)
        self.assertEqual(lay["code_segments"], 3)
        self.assertEqual(lay["data_segments"], 1)
        self.assertEqual([s["size"] for s in lay["segments"]],
                         [64848, 40688, 35152, 31076])
        self.assertEqual(lay["code_bytes"], 140688)
        self.assertEqual([s["name"] for s in lay["segments"]],
                         ["CODE_0", "CODE_1", "CODE_2", "DATA_0"])

    def test_edit_relocations_not_truncated(self):
        """回归: 旧版 parse_mz 把重定位截到 1024 条, edit(1637) 段表会失真."""
        lay = sl.layout_file(EDIT)
        self.assertEqual(lay["relocation_count"], 1637)

    def test_edit_entry_follows_short_jmp(self):
        """edit 入口是 EB 35, 真启动代码在 IP=0x0135 (G26 的定位依据)."""
        lay = sl.layout_file(EDIT)
        e = lay["entry"]
        self.assertEqual(e["kind"], "jmp_short")
        self.assertEqual(e["jump"], "eb35")
        self.assertEqual(e["ip"], 0x00FE)
        self.assertEqual(e["true_ip"], 0x0135)
        self.assertEqual(e["in_segment"]["name"], "CODE_2")

    @unittest.skipUnless(CLRS.exists(), CLRS_MISSING)
    def test_clrs_matches_ghidra_blocks(self):
        """clrs: 段表读数 == Ghidra memory_blocks (CODE_0 1824 / CODE_1 198)."""
        lay = sl.layout_file(CLRS)
        self.assertEqual([s["size"] for s in lay["segments"]], [1824, 198])
        self.assertEqual(lay["entry"]["kind"], "jmp_short")

    @unittest.skipUnless(CLRS.exists(), CLRS_MISSING)
    def test_assign_functions_to_segments(self):
        """函数地址 → 段号: load_base 偏移要正确扣除 (clrs CODE_1 起于镜像 1824)."""
        lay = sl.layout_file(CLRS)
        fns = [{"name": "a", "entry": "0x10008"}, {"name": "b", "entry": "0x10720"}]
        self.assertEqual(sl.assign(fns, lay, load_base=0x10000), {"a": 0, "b": 1})

    def test_synthetic_two_segment(self):
        """合成用例: 目标段值决定段边界, 不依赖 Ghidra."""
        img = bytearray(b"\x90" * 0x300)
        struct.pack_into("<H", img, 0x10, 0x0010)      # 段0:0x10 处放远指针 → 段 0x10
        struct.pack_into("<H", img, 0x100, 0x0020)     # 段0x10:0 处放远指针 → 段 0x20
        mz = _mz(bytes(img), [(0x10, 0x0000), (0x00, 0x0010)])
        lay = sl.layout_bytes(mz)
        self.assertEqual([s["base"] for s in lay["segments"]], [0, 0x10, 0x20])
        self.assertEqual(lay["segments"][0]["size"], 0x10 * 16)
        self.assertTrue(all(s["kind"] == "code" for s in lay["segments"]))

    def test_summary_line(self):
        lay = sl.layout_file(EDIT)
        s = sl.summary(lay)
        self.assertIn("3 code + 1 data", s)
        self.assertIn("IP=0x0135", s)


class TestBlockChunks(unittest.TestCase):
    @staticmethod
    def _fns(spec):
        return [{"name": n, "body": "{\n" + "\n".join(["  x=1;"] * ln) + "\n}"}
                for n, ln in spec]

    def test_grouped_by_block_not_by_lines(self):
        """同段函数必须留在同一 TU: 分块依据是段号而非累计行数."""
        fns = self._fns([("f_a", 5), ("f_b", 5), ("f_c", 5)])
        order = ["f_a", "f_b", "f_c"]
        blocks = {"f_a": 0, "f_b": 1, "f_c": 0}
        groups, segs = p9.plan_block_chunks(order, fns, blocks, budget_lines=100)
        self.assertEqual(len(groups), 2)
        self.assertEqual(segs, ["B0_TEXT", "B1_TEXT"])
        self.assertEqual(sorted(groups[0]), ["f_a", "f_c"])
        self.assertEqual(groups[1], ["f_b"])

    def test_split_inside_block_keeps_unique_seg(self):
        """段内超预算时细分, 段名递减为 B0_b2_TEXT, 不得同名 (同名会合并回一段)."""
        fns = self._fns([("f_a", 60), ("f_b", 60), ("f_c", 60)])
        groups, segs = p9.plan_block_chunks(["f_a", "f_b", "f_c"], fns,
                                           {"f_a": 0, "f_b": 0, "f_c": 0},
                                           budget_lines=100)
        self.assertEqual(len(groups), 3)
        self.assertEqual(len(set(segs)), 3)
        self.assertTrue(segs[1].endswith("_b2_TEXT"))

    def test_unmapped_functions_get_fallback_segment(self):
        groups, segs = p9.plan_block_chunks(["f_a"], self._fns([("f_a", 1)]), {})
        self.assertEqual(segs, ["BX_TEXT"])


class TestReachability(unittest.TestCase):
    def test_prune_keeps_only_reachable(self):
        fns = [{"name": "main", "body": "{ f_a(); f_c(); }"},
               {"name": "f_a", "body": "{ f_b(); }"},
               {"name": "f_b", "body": "{ return; }"},
               {"name": "f_dead", "body": "{ return; }"},
               {"name": "f_c", "body": "{ return; }"}]
        keep = p9.reachable_from([f["name"] for f in fns], fns, ["main"])
        self.assertEqual(keep, {"main", "f_a", "f_b", "f_c"})
        self.assertNotIn("f_dead", keep)

    def test_cycle_is_safe(self):
        fns = [{"name": "a", "body": "{ b(); }"}, {"name": "b", "body": "{ a(); }"}]
        self.assertEqual(p9.reachable_from(["a", "b"], fns, ["a"]), {"a", "b"})


class TestNameDecoration(unittest.TestCase):
    def test_strip_one_trailing_underscore(self):
        """WATCOM 16 位链接名 = C 名 + '_'; 补桩必须去掉恰好一个, 否则定义 LOCK__."""
        self.assertEqual(p9._c_ident("LOCK_"), "LOCK")
        self.assertEqual(p9._c_ident("f_2b23_"), "f_2b23")
        self.assertEqual(p9._c_ident("_small_code_"), "_small_code")

    def test_predecorated_symbol_not_guessed(self):
        """`__CHP` 这类库内部已修饰符号不能用 C 复现, 应交 libpath 解析."""
        self.assertIsNone(p9._c_ident("__CHP"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
