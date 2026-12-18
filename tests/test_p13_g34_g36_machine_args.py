"""G34/G36: 机器码驱动的实参恢复单测 (不依赖外部样本)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import p9_generate as pg  # noqa: E402


def test_promote_register_inputs_consistent_args():
    """原型写 void 但所有调用点都传 1 个实参 -> 提升寄存器入参槽."""
    functions = [
        {"name": "f_callee", "params": "void", "body": "{ return; }"},
        {"name": "f_caller", "params": "void",
         "body": "{ f_callee(local_4); f_callee(local_8); }"},
    ]
    res = pg.promote_register_inputs(functions)
    assert res["enabled"] is True
    assert [(p["func"], p["n"]) for p in res["promoted"]] == [("f_callee", 1)]
    assert functions[0]["params"] == "undefined2 mach_in_1"
    assert "mach_in_1" not in functions[0]["body"]  # 不污染函数体


def test_promote_register_inputs_skips_inconsistent_and_zero():
    functions = [
        {"name": "f_mix", "params": "void",
         "body": "{ f_mix(1); f_mix(); }"},
        {"name": "f_zero", "params": "void", "body": "{ f_zero(); }"},
    ]
    res = pg.promote_register_inputs(functions)
    assert res["enabled"] is False
    assert functions[0]["params"] == "void"
    assert functions[1]["params"] == "void"


def test_promote_register_inputs_avoids_local_name_collision():
    functions = [
        {"name": "f_callee", "params": "void",
         "body": "{ int mach_in_1; mach_in_1 = 0; }"},
        {"name": "f_caller", "params": "void", "body": "{ f_callee(1); }"},
    ]
    res = pg.promote_register_inputs(functions)
    assert res["enabled"] is True
    assert functions[0]["params"] == "undefined2 mach_in_1_"


def test_machine_flow_records_tail_call_site(tmp_path):
    """函数末尾 `jmp <已知函数入口>` 记为尾调用站点, 保留寄存器实参."""
    pytest.importorskip("capstone")
    from machine_flow import ImageFlow

    img = bytearray(64)
    img[0:3] = b"\xb8\x34\x12"          # mov ax,0x1234
    img[3:5] = b"\xeb\x0b"              # jmp 0x10 (from 5 -> 16)
    img[16] = 0xC3                      # ret
    exe = tmp_path / "tail.exe"
    hdr = bytearray(16)
    hdr[0:2] = b"MZ"
    hdr[8:10] = (1).to_bytes(2, "little")   # 头长 1 段 = 16 字节
    exe.write_bytes(bytes(hdr) + bytes(img) + b"\x00" * 64)

    fl = ImageFlow(exe, known_entries={0x10})
    r = fl.analyze(0)
    assert r["tails"] == {3: 0x10}
    assert r["sites"][3]["AX"] == ("c", 0x1234)


def test_machine_flow_without_entries_has_no_tails(tmp_path):
    pytest.importorskip("capstone")
    from machine_flow import ImageFlow

    img = bytearray(32)
    img[0:2] = b"\xeb\x0e"
    img[16] = 0xC3
    exe = tmp_path / "plain.exe"
    hdr = bytearray(16)
    hdr[0:2] = b"MZ"
    hdr[8:10] = (1).to_bytes(2, "little")
    exe.write_bytes(bytes(hdr) + bytes(img) + b"\x00" * 64)

    fl = ImageFlow(exe)
    assert fl.analyze(0)["tails"] == {}
