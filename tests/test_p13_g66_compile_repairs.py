"""G66: 分片路径参数声明冲突 + 栈参提升旧声明 + RAM 指针全局检测 (通用规则)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import p9_generate as P


def test_g66_emit_parts_strips_param_shadow_declaration():
    """emit_parts 与 emit_c 一样剔除与形参同名的局部声明行 (E1034)."""
    fn = {"orig": "FUN_1000_0010", "name": "f_0010", "entry": "0x10010",
          "ret": "long", "decl_ret": "long __regcall", "params": "undefined2 param_1",
          "body": "{\n  uint param_1;\n  return param_1;\n}"}
    parts = P.emit_parts([fn], ["f_0010"], {"FUN_1000_0010": "f_0010"},
                         set(), None)
    assert "uint param_1;" not in parts[0]
    assert "return param_1;" in parts[0]
    assert "long f_0010(undefined2 param_1)" in parts[0]


def test_g66_promote_stack_args_drops_old_in_stack_decl():
    """in_stack_* 提升为 param_* 时删掉旧声明行, 不产生 E1034 重复定义."""
    f = {"orig": "FUN_29c4_7570", "name": "f_7570", "entry": "0x311b0",
         "ret": "long", "params": "undefined2 param_1",
         "body": "{\n  uint in_stack_00000004;\n  return (ulong)in_stack_00000004 << 0x10;\n}"}
    P.promote_stack_args([f], {"functions": [
        {"name": "FUN_29c4_7570", "entry": "0x311b0", "size": 4,
         "pseudocode": "long __regcall FUN_29c4_7570(void) { return 0; }"}],
        "program": {"load_base": "0x10000"}}, {"enabled": True})
    assert "uint param_1;" not in f["body"]
    assert "return (ulong)param_1 << 0x10;" in f["body"]
    assert "param_1" in f["params"]


def test_g66_detect_pointer_globals_covers_ram_pseudopointers():
    """puRam*/pcRam* 全局若被 *g 解引用, 同样须声明为指针型 (E1029)."""
    fns = [{"body": "{\n  puRam0003b1d6 = (undefined2 *)f_20e0();\n"
                    "  *puRam0003b1d6 = 0;\n}"}]
    extra = ["puRam0003b1d6", "iRam00000010", "g_7574"]
    assert "puRam0003b1d6" in P.detect_pointer_globals(fns, extra)
    assert "iRam00000010" not in P.detect_pointer_globals(fns, extra)


def _deep_write_frame_functions():
    """G66/G67: 调用方局部标量组传给被调方按 param_3[9] 深写的指针形参."""
    caller = {
        "name": "f_29c4_0000",
        "params": "undefined2 param_1",
        "body": "{\n"
                "  undefined2 local_1c;\n"
                "  undefined2 local_1a;\n"
                "  undefined2 local_18;\n"
                "  undefined2 local_16;\n"
                "  undefined2 local_12;\n"
                "  undefined2 local_10;\n"
                "  undefined2 local_e;\n"
                "  undefined2 local_c;\n"
                "  byte local_a;\n"
                "  local_1c = *param_3;\n"
                "  (capture_flags_(), f_2bca(param_1,0,(undefined2 *)(&local_1c),0));\n"
                "  puVar1[6] = (uint)((local_a & 1) != 0);\n"
                "  return CONCAT22(param_2,local_1c);\n"
                "}",
    }
    callee = {
        "name": "f_2bca",
        "params": "undefined2 param_1,undefined2 param_2,undefined2 *param_3,undefined2 param_4",
        "body": "{\n  param_3[0] = param_1;\n  param_3[9] = 0x44;\n  return;\n}",
    }
    return [caller, callee]


def test_g66_expand_local_frame_buffers_finds_deep_pointer_write():
    """从被调方 [9] 下标的写推断调用方需 20 字节连续帧 (纯结构证据)."""
    fns = _deep_write_frame_functions()
    assert P.expand_local_frame_buffers(fns) == {"f_29c4_0000": 20}


def test_g67_apply_frame_layout_without_frame_callees_rewrites_deep_write_frame():
    """无寄存器帧助手时, 仅凭 extra_frames 也要把标量局部组改写成连续字节帧."""
    fns = _deep_write_frame_functions()
    extra = P.expand_local_frame_buffers(fns)
    st = P.apply_frame_layout(fns, set(), extra_frames=extra)
    assert [w["function"] for w in st["rewritten"]] == ["f_29c4_0000"]
    body = fns[0]["body"]
    assert "undefined1 frame[20] = {0};" in body
    assert "(undefined2 *)(&frame[0])" in body
    assert "frame[18]" in body
    assert "undefined2 local_1c;" not in body
