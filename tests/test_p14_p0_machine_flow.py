"""P0-1: 机器流分支选路精度与字节/掩码符号化单测 (不依赖外部样本)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


def _mz(tmp_path, code: bytes, name: str = "flow.exe") -> Path:
    raw = bytearray(0x40)
    raw[0:2] = b"MZ"
    raw[8:10] = (1).to_bytes(2, "little")   # 头 1 段 = 16 字节
    raw[16:16 + len(code)] = code
    p = tmp_path / name
    p.write_bytes(bytes(raw))
    return p


def test_p0_static_cmp_prunes_infeasible_branch(tmp_path):
    """常量 cmp 后的 jcc 只探索可行后继, 不把未走分支混入出口状态."""
    pytest.importorskip("capstone")
    from machine_flow import ImageFlow

    # mov ax,0x1000; cmp ax,0x2000; jbe +6 -> 0x0e
    # 0x08: mov bx,0x1111; ret
    # 0x0e: mov bx,0x2222; ret
    code = bytes([
        0xB8, 0x00, 0x10,
        0x3D, 0x00, 0x20,
        0x76, 0x06,
        0xBB, 0x11, 0x11, 0xC3, 0x90, 0x90,
        0xBB, 0x22, 0x22, 0xC3,
    ])
    fl = ImageFlow(_mz(tmp_path, code))
    r = fl.analyze(0)
    assert len(r["exits"]) == 1
    assert r["exits"][0]["BX"] == ("c", 0x2222)


def test_p0_static_cmp_not_taken_keeps_fallthrough(tmp_path):
    pytest.importorskip("capstone")
    from machine_flow import ImageFlow

    # mov ax,0x3000; cmp ax,0x1000; jbe +6 -> 0x0e (不成立)
    code = bytes([
        0xB8, 0x00, 0x30,
        0x3D, 0x00, 0x10,
        0x76, 0x06,
        0xBB, 0x11, 0x11, 0xC3, 0x90, 0x90,
        0xBB, 0x22, 0x22, 0xC3,
    ])
    fl = ImageFlow(_mz(tmp_path, code))
    r = fl.analyze(0)
    assert len(r["exits"]) == 1
    assert r["exits"][0]["BX"] == ("c", 0x1111)


def test_p0_trace_edges_disambiguate_symbolic_branch(tmp_path):
    """符号比较无法静态判定时, 实测 trace 边选择实际走的那条路."""
    pytest.importorskip("capstone")
    from machine_flow import ImageFlow

    # 0x00 cmp dx,0x1000
    # 0x04 jbe +6 -> 0x0c (mov ax,0x2000)
    # 0x06 mov ax,0x1000; 0x09 jmp +4 -> 0x0f (int 21h)
    # 0x0c mov ax,0x2000; 0x0f int 21h; 0x11 retf
    code = bytes([
        0x81, 0xFA, 0x00, 0x10,
        0x76, 0x06,
        0xB8, 0x00, 0x10,
        0xEB, 0x04,
        0x90,
        0xB8, 0x00, 0x20,
        0xCD, 0x21,
        0xCB,
    ])
    exe = _mz(tmp_path, code)

    fl_taken = ImageFlow(exe, trace_edges={(4, 12)})
    assert fl_taken.analyze(0)["int21"][0][1]["AX"] == ("c", 0x2000)

    fl_fall = ImageFlow(exe, trace_edges={(4, 6)})
    assert fl_fall.analyze(0)["int21"][0][1]["AX"] == ("c", 0x1000)

    fl_none = ImageFlow(exe)
    assert len(fl_none.analyze(0)["int21"]) == 1  # 保守双路也无异常


def test_p0_and_mask_and_byte_projection_stay_symbolic(tmp_path):
    """`and bl,0xf` 与字节投影不能被丢弃, 否则后续 sub dx,bx 退化为 UNK."""
    pytest.importorskip("capstone")
    from machine_flow import ImageFlow
    import p9_generate as pg

    # mov ax,0x2259; mov ds,ax; mov bx,[0x76ec]; xor bh,bh;
    # and bl,0xf; sub dx,bx; mov ah,0x4a; int 0x21; retf
    code = bytes([
        0xB8, 0x59, 0x22,
        0x8E, 0xD8,
        0x8B, 0x1E, 0xEC, 0x76,
        0x30, 0xFF,
        0x80, 0xE3, 0x0F,
        0x29, 0xDA,
        0xB4, 0x4A,
        0xCD, 0x21,
        0xCB,
    ])
    fl = ImageFlow(_mz(tmp_path, code), seg_mode=True, dseg_para=0x2259)
    rg = fl.analyze(0)["int21"][0][1]
    dx = rg["DX"]
    assert dx[0] == "lin", dx
    want = ("and", ("lb", ("g", 0x76EC, 2)), 0xF)
    assert any(term == want and coef == -1 for term, coef in dx[2])
    cexpr = pg._val_cexpr(dx, ["param_1", "param_2", "param_3", "param_4"], 0x2259)
    assert cexpr is not None and "0xf" in cexpr and "0x76ec" in cexpr


@pytest.mark.parametrize("mn,a,b,expect", [
    ("je", 0x1000, 0x1000, True),
    ("jne", 0x1000, 0x1000, False),
    ("ja", 0x2000, 0x1000, True),
    ("jbe", 0x2000, 0x1000, False),
    ("jb", 0x1000, 0x2000, True),
    ("jge", 0xFFFF, 0x0001, False),   # 16 位有符号 -1 < 1
    ("jl", 0xFFFF, 0x0001, True),
])
def test_p0_cond_true_signed_unsigned(mn, a, b, expect):
    from machine_flow import _cond_true

    assert _cond_true(mn, ("cmp", ("c", a), ("c", b), 2)) is expect
    # 符号值不可静态判定
    assert _cond_true(mn, ("cmp", ("s", 0, "w"), ("c", b), 2)) is None


def test_p0_cond_true_test_and_8bit_signed_guard():
    from machine_flow import _cond_true

    assert _cond_true("jz", ("test", ("c", 0x10), ("c", 0x0F), 2)) is True
    assert _cond_true("jnz", ("test", ("c", 0x10), ("c", 0x10), 2)) is True
    # 8 位有符号条件保守不猜
    assert _cond_true("jg", ("cmp", ("c", 0x10), ("c", 0x0F), 1)) is None
    assert _cond_true("ja", ("cmp", ("c", 0x10), ("c", 0x0F), 1)) is True


def test_p0_edit_f21eb_trace_selects_real_path():
    """真实样本验收: trace 消歧后 f_21eb 的 AX/DX 可符号化 (非死路径)."""
    pytest.importorskip("capstone")
    root = Path(__file__).resolve().parents[1]
    exe = root / "samples/oss/edit/bin/edit.exe"
    if not exe.exists():
        pytest.skip("edit.exe sample not present")
    from machine_flow import ImageFlow
    import p9_generate as pg

    # 0x1fd3d jbe 未走 (BX>0x1000), 0x1fd1e ja 走向 0x1fd41
    edges = {(0x1FD3D, 0x1FD3F), (0x1FD1E, 0x1FD41)}
    fl = ImageFlow(exe, seg_mode=True, dseg_para=0x2259, trace_edges=edges)
    s = fl.analyze(0x1FCFB)["sites"][0x1FD5D]
    cax = pg._val_cexpr(s["AX"], ["param_1", "param_2", "param_3", "param_4"], 0x2259)
    cdx = pg._val_cexpr(s["DX"], ["param_1", "param_2", "param_3", "param_4"], 0x2259)
    assert cax is not None and "0x1000" in cax
    assert cdx is not None and "0xf" in cdx and "0x76ec" in cdx
    # 无 trace 时不能证明走了 0x1000 分支
    fl0 = ImageFlow(exe, seg_mode=True, dseg_para=0x2259)
    cax0 = pg._val_cexpr(fl0.analyze(0x1FCFB)["sites"][0x1FD5D]["AX"],
                         ["param_1", "param_2", "param_3", "param_4"], 0x2259)
    assert cax0 is None or "0x1000" not in cax0
