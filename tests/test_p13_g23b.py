"""P13 G23b: recon 编译存活修复 (E1052/E1032/E1011/E1029) 回归测试.

背景 (详见 docs/WORK_PLAN.md §9):
  find 的 entry 与 19 个函数因 4 类 Ghidra 伪代码语法在 WATCOM C89 下编译失败,
  被降级成 return 0 桩 → recon 启动即空转 (G23). 修复均基于语法证据, 不针对地址:
  1. typedef void(*code)() 使 cVar = (*pcVar)() 报 E1052 → code 返回 long;
  2. local_8._0_1_ = expr; (字节字段写入) 报 E1032 → 改写为字节偏移写;
  3. 声明 puStack_10 而正文写 _puStack_10 报 E1011/E1029 → 别名归一;
  4. register0x00000010 (栈指针伪符号) 未声明报 E1011 → 补全局声明.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import p9_generate as pg  # noqa: E402


class CodeTypedefTest(unittest.TestCase):
    def test_code_returns_long(self):
        # G31b: 必须是函数类型 `typedef long __near code();`, 不能是函数指针
        # `typedef long (*code)();` —— 后者让 Watcom 生成多一次解引用, 间接
        # 调用跳到目标首字(0) → 重入 _cstart_ 形成假死循环。
        # G48: medium(-mm) 模型下裸 `code *` 是 far 指针, 必须显式 __near 才能
        # 保持 Ghidra 的 near 调用语义; 真正的 far 回调由 CALL_FAR_PTR 处理。
        self.assertIn("typedef long __near code();", pg.PRELUDE)
        # 注释里会解释"不能写成 typedef long (*code)()", 故只检查实际定义行
        typedef_lines = [ln for ln in pg.PRELUDE.splitlines()
                         if ln.strip().startswith("typedef") and " code" in ln]
        self.assertFalse(any("(*code)" in ln for ln in typedef_lines))

    def test_swi_returns_valid_code_ptr(self):
        # G20/P13: swi 必须返回合法 code* 占位, 不能是 0 (否则 (*pcVar)() 跳 0 崩)
        self.assertIn("static code *__dos_swi_ptr = __dos_swi_stub;", pg.PRELUDE)
        self.assertIn("#define swi(n) (&__dos_swi_ptr)", pg.PRELUDE)


class ByteFieldTest(unittest.TestCase):
    def test_byte_assign_rewritten(self):
        out = pg.normalize("  local_8._0_1_ = (undefined1)uVar3;")
        self.assertIn("(*((undefined1 *)((char *)&local_8 + 0))) = (undefined1)uVar3;", out)

    def test_word_read_rewritten(self):
        out = pg.normalize("  if (local_14._2_2_ == 0) x = 1;")
        self.assertIn("(*((undefined2 *)((char *)&local_14 + 2))) == 0", out)

    def test_other_dots_untouched(self):
        src = "  p->field = 1;"
        self.assertEqual(pg.normalize(src), src)


class StackAliasTest(unittest.TestCase):
    def test_underscore_alias_fixed(self):
        body = (
            "{\n  undefined2 *puStack_10;\n  _puStack_10 = (undefined2 *)x;\n"
            "  *_puStack_10 = 1;\n}\n"
        )
        out = pg.fix_stack_alias(body)
        self.assertNotIn("_puStack_10", out)
        self.assertIn("puStack_10 = (undefined2 *)x;", out)
        self.assertIn("*puStack_10 = 1;", out)

    def test_undeclared_underscore_left(self):
        body = "{\n  y = _zzz;\n}\n"
        self.assertEqual(pg.fix_stack_alias(body), body)


class RegisterPseudoTest(unittest.TestCase):
    def test_register0_pattern_is_identifier(self):
        import re
        body = "bVar4 = (int)register0x00000010 + -6;"
        self.assertEqual(re.findall(r"\bregister0x[0-9a-fA-F]+\b", body),
                         ["register0x00000010"])


if __name__ == "__main__":
    unittest.main()
