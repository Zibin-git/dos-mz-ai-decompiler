#!/usr/bin/env python3
"""QAS 套件与 G13 生成器的单元测试 (标准库 unittest, 无外部依赖).

覆盖本轮新增逻辑:
  - 差分探针: 退出码守卫 / 中断 / 端口 (含 Ghidra out()in()) / 字符串
  - 去注释防刷分
  - 题目集构建自检 (每个锚点必须能在源码上解析出期望值)
  - G13: WARNING 净化 / thunk 符号兜底 / 参数降级 / 字符串表转义 / 小样本编译
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (str(ROOT / "tools"), str(ROOT / "analysis")):
    if p not in sys.path:
        sys.path.insert(0, p)

import p9_generate as p9  # noqa: E402
import qas_suite as qs  # noqa: E402


SRC_SNIPPET = r"""
int main(int argc, char **argv) {
  if (argc < 2) { print_help(); exit(4); }
  if (!file_found) { exit(1); }
  outp(0x70, 0x0a);
  return 0;
}
"""


class TestQASProbes(unittest.TestCase):
    def test_strip_comments_blocks_cheating(self):
        text = '/* exit(4) Memory Type */ int x = 1; // B800'
        clean = qs.strip_comments(text)
        self.assertNotIn("exit(4)", clean)
        self.assertNotIn("B800", clean)
        self.assertIn("int x = 1;", clean)

    def test_exit_for_guard(self):
        self.assertEqual(qs.p_exit_for_guard(SRC_SNIPPET, "<", 2), 4)

    def test_exit_after(self):
        self.assertEqual(qs.p_exit_after(SRC_SNIPPET, r"!\s*file_found"), 1)

    def test_ports_supports_ghidra_out_in(self):
        text = "out(0x70, 1); x = in(0x71); outp(0x3d4, 0x0e);"
        self.assertEqual(qs.p_ports(text), [0x70, 0x71, 0x3D4])

    def test_port_dir(self):
        self.assertEqual(qs.p_port_dir("outp(0x70,1);", 0x70), "OUT")
        self.assertEqual(qs.p_port_dir("inp(0x71);", 0x71), "IN")
        self.assertEqual(qs.p_port_dir("outp(0x61,1); inp(0x61);", 0x61), "IN+OUT")

    def test_ints_supports_swi(self):
        text = "p = (code *)swi(0x21); q = (code *)swi(0x67);"
        self.assertEqual(qs.p_ints(text), [0x21, 0x67])

    def test_vram(self):
        self.assertEqual(qs.p_vram("*(char *)0xb800 = 'x';"), "B800")
        self.assertEqual(qs.p_vram("0xa000"), "A000")
        self.assertEqual(qs.p_vram("nothing"), "none")


class TestQASBuild(unittest.TestCase):
    def test_all_samples_build_without_problems(self):
        for name in qs.SAMPLE_SPECS:
            built = qs.build_sample(name)
            self.assertEqual(built["build_problems"], [], f"{name} 锚点解析失败")
            layers = {}
            for q in built["questions"]:
                layers[q["layer"]] = layers.get(q["layer"], 0) + 1
            for layer in ("L1", "L2", "L3", "L4"):
                self.assertEqual(layers.get(layer), 8, f"{name}/{layer} 题目数不是 8")

    def test_stub_scores_low(self):
        stub = ROOT / "samples" / "oss" / "mem" / "bin" / "p4_recon.c"
        if not stub.exists():
            self.skipTest("P4 空壳不存在")
        r = qs.score_sample("mem", [str(stub)])
        self.assertLess(r["QAS"], 0.2)
        self.assertFalse(r["pass"])


class TestP9Generator(unittest.TestCase):
    def test_normalize_strips_ghidra_noise(self):
        pc = ("/* WARNING: Removing unreachable block */\n"
              "undefined4 __cdecl16near FUN_1000_0010(void)\n{\n  halt_baddata();\n}\n")
        out = p9.normalize(pc)
        self.assertNotIn("WARNING", out)
        self.assertNotIn("__cdecl16near", out)
        self.assertIn("while (1)", out)
        self.assertIn("undefined4", out)

    def test_symbol_fallback_thunk_and_trailing(self):
        text = "thunk_FUN_1000_1e68(); FUN_1000_1e68_(); DAT_1000_8c30;"
        out = p9.apply_symbols(text, {})
        self.assertIn("f_1e68", out)
        self.assertIn("g_8c30", out)
        self.assertNotIn("thunk_", out)

    def test_split_params(self):
        self.assertEqual(p9.split_params("void"), [])
        self.assertEqual(p9.split_params("int a, char *b"), ["int a", "char *b"])

    def test_collect_call_args(self):
        counts = p9.collect_call_args("f(1,2); f(); g(a,(b,c));")
        self.assertEqual(counts["f"], [2, 0])
        self.assertEqual(counts["g"], [2])

    def test_loose_param_degradation(self):
        f = {"orig": "FUN_1", "name": "f_1", "ret": "long", "params": "int a",
             "body": "{ }", "loose": False}
        p9.mark_loose([f, {"orig": "FUN_2", "name": "f_2", "ret": "long", "params": "",
                           "body": "{ f_1(1, 2); }", "loose": False}])
        self.assertTrue(f["loose"])

    def test_string_table_escaping(self):
        export = {"strings": [{"addr": "0x1112", "value": 'say "hi"\\n'},
                              {"addr": "0x1113", "value": "ab"}]}
        rows = p9.string_table(export)
        self.assertEqual(len(rows), 1)          # 短串被过滤
        self.assertIn('s_1112', rows[0])
        self.assertIn('\\"hi\\"', rows[0])

    def test_end_to_end_compile_small_fixture(self):
        wcc = Path("D:/WATCOM/binnt/wcc.exe")
        if not wcc.exists():
            self.skipTest("OpenWatcom 未安装")
        export = {
            "functions": [
                {"name": "FUN_1000_0000", "entry": "0x1000", "size": 10,
                 "pseudocode": "int __cdecl16near FUN_1000_0000(int x)\n{\n  return x + 1;\n}\n"},
                {"name": "entry", "entry": "0x1010", "size": 8,
                 "pseudocode": "void __cdecl16near entry(void)\n{\n  FUN_1000_0000(1);\n}\n"},
            ],
            "strings": [{"addr": "0x1200", "value": "hello world"}],
        }
        tmp = Path(tempfile.mkdtemp(prefix="p9test_"))
        try:
            gj = tmp / "g.json"
            gj.write_text(json.dumps(export), encoding="utf-8")
            rep = p9.build(str(gj), str(tmp / "recon.c"), max_rounds=4)
            self.assertTrue(rep["compile_ok"], rep.get("errors_tail"))
            self.assertGreater(rep["body_lines_live"], 0)
            self.assertTrue(Path(rep["recon_c"]).exists())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
