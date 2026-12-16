"""P13 G21: Watcom 跳表 switch 伪代码补丁回归测试.

覆盖:
  - _parse_c_int / _find_switch_blocks (花括号/字符串配对, 替换区间只含块内部) /
    _switch_case_lines (行首 case 标签);
  - apply_switch_recovery 下标模式: 表尾重复目标丢 case -> 按同目标锚点补 case 标签,
    default 覆盖 (default_covers) 与无锚点无 default (partial/unresolved);
  - 地址标签模式 (JumpBasicOverride trivial 回退): flat 地址重标为段内偏移;
  - 多 switch 块时按 override_jmp_<seg>_<off>_case_ 精确定位;
  - function_not_found / empty_table / no_switch_block / switch_block_ambiguous /
    unrecognized 等边界保持伪代码不变.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import p9_generate as G  # noqa: E402

LOAD_BASE = 0x10000


def make_export(pc: str, meta: dict, fname: str = "FUN_1000_0c1f") -> dict:
    return {
        "program": {"name": "t.exe", "load_base": hex(LOAD_BASE)},
        "functions": [{"name": fname, "entry": hex(LOAD_BASE + 0xc1f),
                       "size": 0x300, "pseudocode": pc}],
        "switch_recovery": [dict(meta, function=fname)],
    }


def run(pc: str, meta: dict, fname: str = "FUN_1000_0c1f") -> tuple[dict, dict, list[dict]]:
    export = make_export(pc, meta, fname=fname)
    raw = G.split_functions(export)
    res = G.apply_switch_recovery(raw, export)
    return export, raw, res


class ParseHelperTest(unittest.TestCase):
    def test_parse_c_int(self):
        self.assertEqual(G._parse_c_int("13"), 13)
        self.assertEqual(G._parse_c_int("0x1F"), 31)
        self.assertEqual(G._parse_c_int("0X20"), 32)
        self.assertIsNone(G._parse_c_int("foo"))
        self.assertIsNone(G._parse_c_int(""))

    def test_find_switch_blocks_excludes_braces(self):
        pc = ("long f()\n{\n  switch (iVar4) {\n    case 0:\n"
              "      x = '{';\n      break;\n  }\n  return x;\n}\n")
        blocks = G._find_switch_blocks(pc)
        self.assertEqual(len(blocks), 1)
        b = blocks[0]
        self.assertTrue(b["text"].startswith("\n    case 0:"))
        self.assertTrue(b["text"].endswith("\n  "))
        self.assertEqual(pc[b["open"]], "{")
        self.assertEqual(pc[b["close"]], "}")
        # 替换区间 [open+1, close) 恰好是块内部文本
        self.assertEqual(pc[b["open"] + 1:b["close"]], b["text"])

    def test_case_lines_only_anchored(self):
        txt = ("\n    case 0:\n      x = 1;\n    case 0xa:\n"
               "      // case 3: 注释不算\n    default:\n")
        cs = G._switch_case_lines(txt)
        self.assertEqual([c["value"] for c in cs], [0, 10])
        self.assertEqual(cs[1]["indent"], "    ")

    def test_fix_dangling_labels(self):
        # override switch 尾部空 case 紧贴 '}' -> WATCOM E1084, 补空语句 ';'
        src = ("    switch (iVar2) {\n    case 1:\n      break;\n"
               "    case 0x11:\n    }\n")
        out = G.fix_dangling_labels(src)
        self.assertIn("    case 0x11: ;\n", out)
        self.assertEqual(out.count("{"), out.count("}"))
        # 有后续语句的标签不改
        ok = "    case 1:\n      break;\n    }\n"
        self.assertEqual(G.fix_dangling_labels(ok), ok)
        # 紧跟另一个标签不算悬空 (C 合法)
        chain = "    case 1:\n    default:\n      x = 0;\n    }\n"
        self.assertEqual(G.fix_dangling_labels(chain), chain)
        # CRLF 保留
        crlf = "    case 2:\r\n}\r\n"
        self.assertEqual(G.fix_dangling_labels(crlf), "    case 2: ;\r\n}\r\n")


class IndexModeTest(unittest.TestCase):
    PC = (
        "long FUN_1000_0c1f(undefined2 param_1)\n{\n  int iVar4;\n"
        "  switch(iVar4) {\n"
        "  case 0:\n    x = 1;\n    break;\n"
        "  case 1:\n    x = 2;\n    break;\n"
        "  case 2:\n    x = 3;\n    break;\n"
        "  default:\n    x = 9;\n    break;\n"
        "  }\n  return x;\n}\n"
    )
    META = {"jump": hex(LOAD_BASE + 0xcc3), "table": hex(LOAD_BASE + 0xc03),
            "entries": 4, "words": [0x100, 0x200, 0x300, 0x200]}

    def test_missing_tail_case_patched_on_same_target(self):
        _, raw, res = run(self.PC, self.META)
        self.assertEqual(len(res), 1)
        r = res[0]
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["mode"], "index")
        self.assertEqual(r["last_emitted"], 2)
        self.assertEqual(r["patched_cases"], [3])
        self.assertEqual(r["default_covers"], [])
        self.assertEqual(r["unresolved"], [])
        out = raw["FUN_1000_0c1f"]["pc"]
        # 缺失 case 3 与 case 1 同目标 -> 紧跟在 case 1 标签后
        self.assertIn("  case 1:\n  case 3:\n    x = 2;", out)
        # 块结构未被破坏
        self.assertEqual(out.count("{"), out.count("}"))
        self.assertNotIn("{{", out)

    def test_default_covers_when_anchor_label_missing(self):
        pc = (
            "long FUN_1000_0c1f()\n{\n  switch(iVar4) {\n"
            "  case 1:\n    x = 2;\n    break;\n"
            "  case 2:\n    x = 3;\n    break;\n"
            "  default:\n    x = 9;\n    break;\n"
            "  }\n  return x;\n}\n"
        )
        meta = {"jump": hex(LOAD_BASE + 0xcc3), "table": hex(LOAD_BASE + 0xc03),
                "entries": 4, "words": [0x100, 0x200, 0x300, 0x100]}
        _, raw, res = run(pc, meta)
        r = res[0]
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["default_covers"], [3])
        self.assertEqual(r["patched_cases"], [])
        self.assertEqual(raw["FUN_1000_0c1f"]["pc"], pc)

    def test_unresolved_without_default_is_partial(self):
        pc = (
            "long FUN_1000_0c1f()\n{\n  switch(iVar4) {\n"
            "  case 1:\n    x = 2;\n    break;\n"
            "  case 2:\n    x = 3;\n    break;\n"
            "  }\n  return x;\n}\n"
        )
        meta = {"jump": hex(LOAD_BASE + 0xcc3), "table": hex(LOAD_BASE + 0xc03),
                "entries": 4, "words": [0x100, 0x200, 0x300, 0x100]}
        _, raw, res = run(pc, meta)
        r = res[0]
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["unresolved"], [3])
        self.assertEqual(raw["FUN_1000_0c1f"]["pc"], pc)

    def test_multiple_blocks_selected_by_override_label(self):
        pc = (
            "long FUN_1000_0c1f()\n{\n"
            "  switch(a) {\n  case 0:\n    y = 0;\n    break;\n  }\n"
            "/* WARNING: Switch is manually overridden */\n"
            "  switch(iVar4) {\n"
            "  case 0:\n    goto override_jmp_1000_0cc3_case_0;\n"
            "  case 1:\n    x = 2;\n    break;\n"
            "  }\n"
            "override_jmp_1000_0cc3_case_0:\n  return x;\n}\n"
        )
        meta = {"jump": hex(LOAD_BASE + 0xcc3), "table": hex(LOAD_BASE + 0xc03),
                "entries": 3, "words": [0x100, 0x200, 0x200]}
        _, raw, res = run(pc, meta)
        r = res[0]
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["mode"], "index")
        self.assertEqual(r["patched_cases"], [2])
        out = raw["FUN_1000_0c1f"]["pc"]
        # 第一个 switch 不应被修改
        self.assertIn("switch(a) {\n  case 0:\n    y = 0;", out)
        self.assertIn("  case 1:\n  case 2:\n    x = 2;", out)


class AddressModeTest(unittest.TestCase):
    def test_flat_address_labels_relabeled_to_offsets(self):
        pc = (
            "long FUN_1000_1772()\n{\n  switch(puVar10[0x11]) {\n"
            "  case 0x119cd:\n    x = 1;\n    break;\n"
            "  case 0x11a02:\n    x = 2;\n    break;\n"
            "  default:\n    x = 9;\n    break;\n"
            "  }\n  return x;\n}\n"
        )
        meta = {"function": "FUN_1000_1772",
                "jump": hex(LOAD_BASE + 0x19cb), "table": hex(LOAD_BASE + 0x174c),
                "entries": 2, "words": [0x19cd, 0x1a02]}
        export = make_export(pc, meta, fname="FUN_1000_1772")
        raw = G.split_functions(export)
        res = G.apply_switch_recovery(raw, export)
        r = res[0]
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["mode"], "address")
        self.assertEqual(sorted(c["to"] for c in r["relabeled"]), [0x19cd, 0x1a02])
        out = raw["FUN_1000_1772"]["pc"]
        self.assertIn("  case 0x19cd:\n", out)
        self.assertIn("  case 0x1a02:\n", out)
        self.assertNotIn("0x119cd", out)
        self.assertNotIn("0x11a02", out)
        self.assertEqual(out.count("{"), out.count("}"))


class EdgeCaseTest(unittest.TestCase):
    def test_missing_function(self):
        export = {"program": {"load_base": hex(LOAD_BASE)},
                  "functions": [],
                  "switch_recovery": [{"jump": hex(LOAD_BASE + 0xcc3),
                                       "function": "FUN_1000_0c1f",
                                       "table": "0x10c03", "entries": 1,
                                       "words": [0x100]}]}
        raw = G.split_functions(export)
        res = G.apply_switch_recovery(raw, export)
        self.assertEqual(res[0]["status"], "function_not_found")

    def test_empty_table(self):
        pc = "long FUN_1000_0c1f()\n{\n  switch(x) {\n  case 0:\n    break;\n  }\n}\n"
        _, raw, res = run(pc, {"jump": hex(LOAD_BASE + 0xcc3),
                               "table": "0x10c03", "entries": 0, "words": []})
        self.assertEqual(res[0]["status"], "empty_table")
        self.assertEqual(raw["FUN_1000_0c1f"]["pc"], pc)

    def test_no_switch_block(self):
        pc = "long FUN_1000_0c1f()\n{\n  return 1;\n}\n"
        _, raw, res = run(pc, {"jump": hex(LOAD_BASE + 0xcc3),
                               "table": "0x10c03", "entries": 1, "words": [0x100]})
        self.assertEqual(res[0]["status"], "no_switch_block")
        self.assertEqual(raw["FUN_1000_0c1f"]["pc"], pc)

    def test_ambiguous_switch_blocks(self):
        pc = ("long FUN_1000_0c1f()\n{\n  switch(a) {\n  case 0:\n    x=1;\n  }\n"
              "  switch(b) {\n  case 0:\n    x=2;\n  }\n}\n")
        _, raw, res = run(pc, {"jump": hex(LOAD_BASE + 0xcc3),
                               "table": "0x10c03", "entries": 1, "words": [0x100]})
        self.assertEqual(res[0]["status"], "switch_block_ambiguous")
        self.assertEqual(res[0]["switch_blocks"], 2)
        self.assertEqual(raw["FUN_1000_0c1f"]["pc"], pc)

    def test_unrecognized_labels_untouched(self):
        pc = ("long FUN_1000_0c1f()\n{\n  switch(iVar4) {\n"
              "  case 100:\n    x = 1;\n    break;\n"
              "  case 200:\n    x = 2;\n    break;\n"
              "  }\n}\n")
        _, raw, res = run(pc, {"jump": hex(LOAD_BASE + 0xcc3),
                               "table": "0x10c03", "entries": 2,
                               "words": [0x100, 0x200]})
        r = res[0]
        self.assertEqual(r["status"], "unrecognized")
        self.assertEqual(r["labels"], [100, 200])
        self.assertEqual(raw["FUN_1000_0c1f"]["pc"], pc)

    def test_no_metas_returns_empty(self):
        export = make_export("long f()\n{\n}\n", {})
        export["switch_recovery"] = []
        raw = G.split_functions(export)
        self.assertEqual(G.apply_switch_recovery(raw, export), [])


if __name__ == "__main__":
    unittest.main()
