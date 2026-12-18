"""P13-G33: 寄存器帧字节布局恢复 (`apply_frame_layout`) 单元测试.

不跑 Ghidra / wcc: 用与 find FUN_1000_0ace 同形的合成函数验证:
  * 相对偏移来自 local_XX 后缀 (内存低地址后缀大: 位置 = 基址后缀 - 变量后缀)
  * 帧内标量读写 -> 显式 frame[p]; 取地址 -> (type *)(&frame[p])
  * 帧外相邻局部保持原声明与引用
  * 未知大小/越界/多基址时保守跳过, 不破坏函数
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import p9_generate as pg  # noqa: E402


def _fn(body: str, name: str = "caller") -> dict:
    return {"name": name, "orig": name, "body": body}


def test_rewrites_byte_frame_like_find_0ace():
    body = (
        "{\n"
        "  undefined1 local_12;\n"
        "  undefined1 local_11;\n"
        "  undefined1 local_c;\n"
        "  \n"
        "  local_11 = 2;\n"
        "  local_c = param_1;\n"
        "  f_1976(&local_12);\n"
        "  return;\n"
        "}"
    )
    fns = [_fn(body)]
    stats = pg.apply_frame_layout(fns, {"f_1976"})
    out = fns[0]["body"]
    assert stats["rewritten"][0]["function"] == "caller"
    assert stats["rewritten"][0]["fields"] == {"local_12": 0, "local_11": 1, "local_c": 6}
    assert "undefined1 frame[14] = {0};" in out
    assert "frame[1] = 2;" in out
    assert "frame[6] = param_1;" in out
    assert "f_1976((undefined1 *)(&frame[0]));" in out
    assert "local_12" not in out and "local_11" not in out and "local_c" not in out


def test_rewrites_word_field_and_keeps_outside_locals():
    body = (
        "{\n"
        "  undefined2 local_10;\n"
        "  undefined1 local_0e;\n"
        "  undefined1 local_0d;\n"
        "  undefined1 local_20;\n"
        "  int local_30;\n"
        "  \n"
        "  local_10 = 0x1234;\n"
        "  local_0e = 7;\n"
        "  local_20 = local_30;\n"
        "  f_1976(&local_10);\n"
        "  return;\n"
        "}"
    )
    fns = [_fn(body)]
    stats = pg.apply_frame_layout(fns, {"f_1976"})
    out = fns[0]["body"]
    assert stats["rewritten"][0]["fields"] == {"local_10": 0, "local_0e": 2, "local_0d": 3}
    assert "(*( undefined2 *)(&frame[0])) = 0x1234;" in out
    assert "frame[2] = 7;" in out
    # 帧外相邻局部 (位置 -6 与 +18) 原样保留
    assert "undefined1 local_20;" in out and "int local_30;" in out
    assert "local_20 = local_30;" in out


def test_skips_unknown_size_field_inside_frame():
    body = (
        "{\n"
        "  undefined1 local_12;\n"
        "  undefined1 *local_11;\n"
        "  \n"
        "  f_1976(&local_12);\n"
        "  return;\n"
        "}"
    )
    fns = [_fn(body)]
    stats = pg.apply_frame_layout(fns, {"f_1976"})
    assert stats["rewritten"] == []
    assert stats["skipped"][0]["why"].startswith("unknown_size_in_frame:local_11")
    assert fns[0]["body"] == body


def test_skips_multiple_frame_bases():
    body = (
        "{\n"
        "  undefined1 local_12;\n"
        "  undefined1 local_11;\n"
        "  undefined1 local_22;\n"
        "  \n"
        "  f_1976(&local_12);\n"
        "  f_1976(&local_22);\n"
        "  return;\n"
        "}"
    )
    fns = [_fn(body)]
    stats = pg.apply_frame_layout(fns, {"f_1976"})
    assert stats["rewritten"] == []
    assert stats["skipped"][0]["why"] == "multiple_frame_bases"


def test_ignores_unrelated_callers_and_callees():
    wrapped = _fn("{\n  dos_frame_int21(param_1);\n  return;\n}", name="f_1976")
    other = _fn(
        "{\n"
        "  undefined1 local_12;\n"
        "  \n"
        "  f_1976(&local_12);\n"
        "  return;\n"
        "}",
        name="f_1976",
    )
    caller = _fn(
        "{\n"
        "  undefined1 local_12;\n"
        "  \n"
        "  f_other(&local_12);\n"
        "  return;\n"
        "}",
        name="f_other",
    )
    fns = [wrapped, other, caller]
    stats = pg.apply_frame_layout(fns, {"f_1976"})
    assert stats["rewritten"] == []
    # 被改写的助手自身与其他被调函数都不动
    assert "dos_frame_int21(param_1)" in wrapped["body"]
    assert "f_other(&local_12)" in caller["body"]


def test_skips_boundary_overlap():
    body = (
        "{\n"
        "  undefined1 local_12;\n"
        "  undefined2 local_11;\n"
        "  undefined2 local_05;\n"
        "  \n"
        "  f_1976(&local_12);\n"
        "  return;\n"
        "}"
    )
    fns = [_fn(body)]
    stats = pg.apply_frame_layout(fns, {"f_1976"})
    assert stats["rewritten"] == []
    assert stats["skipped"][0]["why"].startswith("frame_boundary_overlap")


def test_build_survives_missing_open_watcom(tmp_path):
    """Tier-0 fork 用户没装 Open Watcom: build 应产出 recon.c 并报 compile_ok=False, 不抛异常."""
    import json
    from unittest.mock import patch

    exp = tmp_path / "export.json"
    exp.write_text(json.dumps({"functions": [
        {"name": "entry", "entry": "0x10000", "size": 8, "isThunk": False,
         "signature": "undefined entry(void)",
         "pseudocode": "undefined entry(void){ return 0; }"},
    ], "compiler_fingerprint": {"conclusion": {"compiler": "unknown", "confidence": "low"},
                                "abi_decision": None}}), encoding="utf-8")
    out = tmp_path / "recon.c"
    with patch.object(pg.penv, "watcom_bin", side_effect=FileNotFoundError("wcc not found")):
        rep = pg.build(str(exp), str(out), max_rounds=1)
    assert out.exists()
    assert rep["compile_ok"] is False
    assert rep["frame_layout"] is None
