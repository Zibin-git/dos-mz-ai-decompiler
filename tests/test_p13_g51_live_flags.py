"""G51: 跨 CALL 存活的 CPU 标志位测试.

Ghidra 把「call 前 test/cmp 设置的 ZF 被被调函数首条 jne 使用」写成被调函数
的未赋值 `in_ZF` 输入变量。上一轮把这些变量统一绑到 INT21 thunk 捕获的
dos_flags，普通 CALL 边界拿到的是过期值。本轮判据: 未赋值输入标志函数的所有
直接调用点前插入 asm 只读助手 capture_flags_()，不改寄存器/FLAGS。
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from p9_generate import (bind_input_flags, capture_live_flags_at_calls,  # noqa: E402
                         collect_code_segment_reps, emit_parts, emit_shadow_asm,
                         relocate_code_segment_stores)


def _func(name: str, body: str) -> dict:
    return {"name": name, "body": body, "ret": "long", "params": "void",
            "orig": name}


def test_g51_capture_disabled_is_noop():
    funcs = [_func("f_callee", "{\n  bool in_ZF;\n  if (in_ZF) x();\n}"),
             _func("f_caller", "{\n  f_callee();\n}")]
    res = capture_live_flags_at_calls(funcs, enabled=False)
    assert res["enabled"] is False
    assert res["sites"] == 0
    assert "capture_flags_" not in funcs[1]["body"]


def test_g51_insert_capture_before_every_direct_call():
    funcs = [_func("f_callee", "{\n  bool in_ZF;\n  if (in_ZF) x();\n}"),
             _func("f_caller", "{\n  f_callee();\n  f_callee(1,2);\n  f_other();\n}")]
    res = capture_live_flags_at_calls(funcs)
    assert [s["function"] for s in res["sensitive"]] == ["f_callee"]
    assert res["sensitive"][0]["flags"] == ["in_ZF"]
    assert res["sites"] == 2
    body = funcs[1]["body"]
    assert body.count("(capture_flags_(), f_callee(") == 2
    assert "f_other();" in body and "capture_flags_(), f_other" not in body
    # 表达式语境里的调用也必须合法: 逗号表达式保留返回值
    expr = _func("f_expr", "{\n  x = f_callee(1) + 2;\n}")
    capture_live_flags_at_calls([funcs[0], expr])
    assert "x = (capture_flags_(), f_callee(1)) + 2;" in expr["body"]
    # 捕获后仍由 bind_input_flags 把入口标志绑到 dos_flags
    assert bind_input_flags(funcs) == 1
    assert "((dos_flags) >> 6) & 1" in funcs[0]["body"]


def test_g51_assigned_flag_is_local_not_live_in():
    """函数体内自己赋值的 in_ZF 是 Ghidra 模拟比较的局部变量，不能捕获."""
    funcs = [_func("f_local", "{\n  bool in_ZF;\n  in_ZF = (x == 1);\n}"),
             _func("f_caller", "{\n  f_local();\n}")]
    res = capture_live_flags_at_calls(funcs)
    assert res["sensitive"] == []
    assert res["sites"] == 0
    assert "capture_flags_" not in funcs[1]["body"]


def test_g51_shadow_asm_has_flag_helper_and_parts_declare_it():
    lay = {"init_bytes": b"\x00" * 16, "window": 32, "stack_top": 0x1000}
    text = emit_shadow_asm(lay, svc=None, large_code=False)
    assert "public capture_flags_" in text
    assert "capture_flags_ proc near" in text
    # 只读助手: pushf/pop ax 不写寄存器/FLAGS，mov ds:_dos_flags 不写 FLAGS
    seg = text.split("capture_flags_ proc near", 1)[1].split("capture_flags_ endp", 1)[0]
    assert "pushf" in seg and "pop ax" in seg
    assert "mov word ptr ds:_dos_flags, ax" in seg
    assert "pop ax" in seg  # 恢复调用者的 AX

    parts = emit_parts([_func("f_a", "{\n  return;\n}")], ["f_a"], {}, set(), None)
    assert any("extern void capture_flags_(void);" in p for p in parts)


def test_g51b_code_segment_reps_from_ghidra_names():
    funcs = [_func("f_03dc", "{\n  return;\n}"),
             _func("f_4211", "{\n  return;\n}")]
    funcs[0]["orig"] = "FUN_29c4_03dc"
    funcs[1]["orig"] = "FUN_29c4_4211"
    reps = collect_code_segment_reps(funcs, {f["orig"]: f["name"] for f in funcs})
    assert reps == {0x29c4: "f_03dc"}


def test_g51b_rewrite_only_memory_stores_of_code_segments():
    funcs = [_func("f_entry", """
  *(undefined2 *)0x76fd = 0x3b4;
  *(undefined2 *)(puVar + -4) = 0x29c4;
  uVar7 = 0x29c4;
  f_4211(0x29c4,0);
""")]
    res = relocate_code_segment_stores(funcs, {0x29c4: "f_03dc", 0x3b4: "f_0010"})
    assert res["rewritten"] == 2
    body = funcs[0]["body"]
    assert "*(undefined2 *)0x76fd = code_seg_03b4();" in body
    assert "*(undefined2 *)(puVar + -4) = code_seg_29c4();" in body
    # 局部/实参同值常量不动
    assert "uVar7 = 0x29c4;" in body
    assert "f_4211(0x29c4,0);" in body
