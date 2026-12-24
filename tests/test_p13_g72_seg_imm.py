"""G72: 通用寄存器装载 DGROUP 段常量时归一为 dgroup_seg 符号."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


def _mz(tmp_path, code: bytes) -> Path:
    raw = bytearray(0x40)
    raw[0:2] = b"MZ"
    raw[8:10] = (1).to_bytes(2, "little")   # 头 1 段 = 16 字节
    raw[16:16 + len(code)] = code
    p = tmp_path / "segimm.exe"
    p.write_bytes(bytes(raw))
    return p


def test_g72_mov_reg_dseg_para_becomes_symbol(tmp_path):
    from machine_flow import ImageFlow

    # mov ax,0x2259; mov ds,ax; mov ah,0x4a; int 0x21; retf
    exe = _mz(tmp_path, bytes([0xB8, 0x59, 0x22, 0x8E, 0xD8,
                               0xB4, 0x4A, 0xCD, 0x21, 0xCB]))
    fl = ImageFlow(exe, seg_mode=True, dseg_para=0x2259)
    r = fl.analyze(0)
    assert len(r["int21"]) == 1
    rg = r["int21"][0][1]
    assert rg["DS"] == ("sym", "dgroup_seg")
    # AX = (dgroup_seg 低字节) 拼上 AH=0x4a, 不能是常量 0x4a59
    assert rg["AX"][0] == "b" and rg["AX"][1] == ("lb", ("sym", "dgroup_seg"))
    assert rg["AX"][2] == ("c", 0x4A)


def test_g72_without_seg_mode_keeps_constant(tmp_path):
    from machine_flow import ImageFlow

    exe = _mz(tmp_path, bytes([0xB8, 0x59, 0x22, 0x8E, 0xD8,
                               0xB4, 0x4A, 0xCD, 0x21, 0xCB]))
    fl = ImageFlow(exe)
    rg = fl.analyze(0)["int21"][0][1]
    assert rg["AX"] == ("c", 0x4A59)
