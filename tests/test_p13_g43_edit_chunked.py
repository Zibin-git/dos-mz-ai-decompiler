"""任务1: edit 分段构建桩化回归修复 (G43).

两条系统性成因 (证据来自 edit round1 667 错误分布):
  G43a: `(code)((char)x+y)` 误增强转 → WATCOM E1037 (92 处), code 是函数类型非标量.
  G43b: emit_parts 分段路径漏声明 dos_flags → E1011 (60 处), emit_c 单段路径有.
两条均为通用修复, 不针对具体样本/函数名.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import p9_generate as P  # noqa: E402


def test_g43a_code_cast_becomes_char():
    # Ghidra 字节写误译: 裸 (code)( 是非法强转 (code 是函数类型), 应降为标量 (char)(
    src = "  unaff_SI[param_3] = (code)((char)unaff_SI[param_3] + param_1);"
    out = P.normalize(src)
    assert "(code)(" not in out
    assert "(char)((char)unaff_SI[param_3] + param_1)" in out


def test_g43a_keeps_function_pointer_code_star():
    # 合法间接调用形态 (code *) 不能被误改, 否则破坏 call [bx] 语义
    src = "  (*(code *)*p)();"
    out = P.normalize(src)
    assert "(code *)" in out
    assert out == src


def test_g43b_emit_parts_declares_dos_flags_in_every_part():
    # 分段构建: 首片定义实体, 其余片 extern, 链接期共享; 每片都可见 dos_flags.
    fns = [{"name": "f_a", "orig": "FUN_a", "ret": "long", "params": "",
            "body": "{ return dos_flags; }", "loose": False, "decl_ret": "long",
            "entry": "0x1000", "calls": []}]
    parts = P.emit_parts(fns, ["f_a"], {}, set(), None,
                         groups=[["f_a"], ["f_a"]], seg_names=["SEG_A", "SEG_B"])
    assert len(parts) == 2
    assert "unsigned short dos_flags = 0;" in parts[0]
    assert "extern unsigned short dos_flags;" in parts[1]
    assert "extern unsigned short dos_flags = 0;" not in parts[1]


def test_g43b_emit_c_still_defines_dos_flags():
    # 单段路径保持原有定义, 不受影响
    fns = [{"name": "f_a", "orig": "FUN_a", "ret": "long", "params": "",
            "body": "{ return dos_flags; }", "loose": False, "decl_ret": "long",
            "entry": "0x1000", "calls": []}]
    text = P.emit_c(fns, ["f_a"], {}, set(), None)
    assert "unsigned short dos_flags = 0;" in text
