"""A 支: 调用约定机器码指纹 (ret imm16 = callee 清栈 = 栈参数字节数).

资料依据: Agner Fog calling conventions Table 5 (16-bit); dyncall.
  C2 imm16 / CA imm16 -> callee 清栈, 立即数 = 栈参数字节数
  C3 / CB            -> caller 清栈, 不编码栈字节数
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import machine_flow as MF  # noqa: E402

pytestmark = pytest.mark.skipif(not MF._HAVE_CAPSTONE, reason="capstone unavailable")


def test_callee_clean_ret_imm16():
    # push bp; mov bp,sp; ... ; ret 8  (callee 清 8 字节 = 4 个 word 参数)
    img = bytes([0x55, 0x89, 0xE5, 0x90, 0xC2, 0x08, 0x00])
    r = MF.callee_stack_arg_bytes(img, 0, len(img))
    assert r["callee_cleans"] is True
    assert r["stack_arg_bytes"] == 8
    assert r["c2"] == 1 and r["c3"] == 0
    assert r["ret_off"] == 4


def test_caller_clean_ret():
    # ret (C3): caller 清栈, 不编码栈参数字节数
    img = bytes([0x55, 0x89, 0xE5, 0x5D, 0xC3])
    r = MF.callee_stack_arg_bytes(img, 0, len(img))
    assert r["callee_cleans"] is False
    assert r["stack_arg_bytes"] is None
    assert r["c3"] == 1 and r["c2"] == 0


def test_far_callee_clean_retf_imm16():
    # retf 4 (CA 04 00): far callee 清 4 字节
    img = bytes([0xCA, 0x04, 0x00])
    r = MF.callee_stack_arg_bytes(img, 0, len(img))
    assert r["callee_cleans"] is True
    assert r["stack_arg_bytes"] == 4
    assert r["ca"] == 1


def test_no_ret_is_unknown():
    img = bytes([0x90, 0x90, 0xEB, 0xFE])  # nop; nop; jmp self (no ret reached)
    r = MF.callee_stack_arg_bytes(img, 0, len(img), max_ins=4)
    assert r["callee_cleans"] is None
    assert r["stack_arg_bytes"] is None


def test_bad_range():
    r = MF.callee_stack_arg_bytes(b"\xC3", 99, 1)
    assert r["note"] == "bad range"


def test_profile_aggregates():
    # 两个函数: 入口 0x00 是 ret 8 (callee), 入口 0x10 是 ret (caller).
    img = bytearray(0x20)
    img[0:7] = bytes([0x55, 0x89, 0xE5, 0x90, 0xC2, 0x08, 0x00])
    img[0x10:0x15] = bytes([0x55, 0x5D, 0xC3, 0x90, 0x90])
    fns = [
        {"name": "f_callee", "entry": "0x10000", "size": 7},
        {"name": "f_caller", "entry": "0x10010", "size": 5},
    ]
    prof = MF.call_convention_profile(bytes(img), fns, load_base=0x10000)
    assert prof["convention"] == "mixed"
    assert prof["c2"] == 1 and prof["c3"] == 1
    assert len(prof["callee_clean_funcs"]) == 1
    assert prof["callee_clean_funcs"][0]["stack_arg_bytes"] == 8
    assert prof["coverage"] == 2


def test_real_find_export():
    """真机旁证: find v4 导出应有 callee-clean 函数 (C2 imm16), 且栈字节为偶数 word."""
    exe = ROOT / "samples/oss/find/bin/find.exe"
    exp = Path("D:/tmp/p13_export_v4/find/ghidra_export.json")
    if not exe.exists() or not exp.exists():
        pytest.skip("find sample or v4 export absent")
    import json
    g = json.loads(exp.read_text(encoding="utf-8"))
    img = MF.read_mz_image(exe)
    lb = int((g.get("program") or {}).get("load_base", "0x10000"), 16)
    prof = MF.call_convention_profile(img, g.get("functions") or [], lb)
    assert prof["c3"] > 0  # 大量 caller-clean (全寄存器参数函数)
    assert prof["c2"] > 0  # 至少 1 个 callee-clean (带栈参数函数)
    for row in prof["callee_clean_funcs"]:
        assert row["stack_arg_bytes"] is not None
        assert row["stack_arg_bytes"] % 2 == 0  # 16 位 word 对齐
