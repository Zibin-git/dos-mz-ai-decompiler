"""G52: 伪代码直接函数名指向错误实体 (低 16 位相同 ±0x10000) 的机器码纠错."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from p9_generate import resolve_call_name_refs  # noqa: E402


def _mz(image: bytes) -> bytes:
    hdr = bytearray(0x20)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 2)  # 2 段 = 32 字节头
    return bytes(hdr) + image


def _near(at: int, seg: int, target: int) -> bytes:
    nxt_ip = ((at - seg * 16) + 3) & 0xFFFF
    tgt_ip = (target - seg * 16) & 0xFFFF
    rel = (tgt_ip - nxt_ip) & 0xFFFF
    return b"\xe8" + struct.pack("<H", rel)


def _far(off: int, imm_seg: int) -> bytes:
    return b"\x9a" + struct.pack("<HH", off, imm_seg)


def _write(tmp_path: Path, image: bytearray) -> str:
    p = tmp_path / "t.exe"
    p.write_bytes(_mz(bytes(image)))
    return str(p)


def _fn(name: str, entry: int, size: int, calls=None, pc: str = "") -> dict:
    return {"name": name, "entry": hex(entry), "size": size,
            "calls": calls or [], "pseudocode": pc}


def test_g52_resolves_near_call_off_by_0x10000(tmp_path):
    img = bytearray(0x600)
    at = 0x10120
    img[at - 0x10000:at - 0x10000 + 3] = _near(at, 0x1000, 0x1f200)
    exe = _write(tmp_path, img)
    export = {"functions": [
        _fn("FUN_1000_f200", 0x1f200, 10, pc="void f(){ }"),
        _fn("FUN_2000_f200", 0x2f200, 10, pc="void f(){ }"),
        _fn("FUN_1000_0100", 0x10100, 0x40, calls=[{"at": "0x10120"}],
            pc="void g(){ FUN_2000_f200(); }"),
    ]}
    res = resolve_call_name_refs(export, exe)
    assert res == {"FUN_1000_0100": {"FUN_2000_f200": "FUN_1000_f200"}}


def test_g52_resolves_far_call_9a(tmp_path):
    img = bytearray(0x600)
    at = 0x10124
    img[at - 0x10000:at - 0x10000 + 5] = _far(0x2345, 0x0010)
    exe = _write(tmp_path, img)
    export = {"functions": [
        _fn("FUN_1200_0445", 0x12445, 8, pc="void f(){ }"),
        _fn("FUN_2200_0445", 0x22445, 8, pc="void f(){ }"),
        _fn("FUN_1000_0100", 0x10100, 0x40, calls=[{"at": "0x10124"}],
            pc="void g(){ FUN_2200_0445(); }"),
    ]}
    res = resolve_call_name_refs(export, exe)
    assert res == {"FUN_1000_0100": {"FUN_2200_0445": "FUN_1200_0445"}}


def test_g52_no_rename_when_two_targets_share_low16(tmp_path):
    img = bytearray(0x600)
    a = 0x10120
    b = 0x10130
    # 用 far call 让同一函数拥有两个低 16 位相同的不同目标
    img[a - 0x10000:a - 0x10000 + 5] = _far(0xf200, 0x0000)
    img[b - 0x10000:b - 0x10000 + 5] = _far(0xf200, 0x1000)
    exe = _write(tmp_path, img)
    export = {"functions": [
        _fn("FUN_1000_f200", 0x1f200, 8, pc="void f(){ }"),
        _fn("FUN_2000_f200", 0x2f200, 8, pc="void f(){ }"),
        _fn("FUN_3000_f200", 0x3f200, 8, pc="void f(){ }"),
        _fn("FUN_1000_0100", 0x10100, 0x40,
            calls=[{"at": "0x10120"}, {"at": "0x10130"}],
            pc="void g(){ FUN_3000_f200(); }"),
    ]}
    res = resolve_call_name_refs(export, exe)
    assert res == {}


def test_g52_no_rename_when_name_matches_target(tmp_path):
    img = bytearray(0x600)
    at = 0x10120
    img[at - 0x10000:at - 0x10000 + 3] = _near(at, 0x1000, 0x1f200)
    exe = _write(tmp_path, img)
    export = {"functions": [
        _fn("FUN_1000_f200", 0x1f200, 8, pc="void f(){ }"),
        _fn("FUN_1000_0100", 0x10100, 0x40, calls=[{"at": "0x10120"}],
            pc="void g(){ FUN_1000_f200(); }"),
    ]}
    assert resolve_call_name_refs(export, exe) == {}


def test_g52_no_rename_when_target_not_exported(tmp_path):
    img = bytearray(0x600)
    at = 0x10120
    img[at - 0x10000:at - 0x10000 + 3] = _near(at, 0x1000, 0x1f200)
    exe = _write(tmp_path, img)
    export = {"functions": [
        _fn("FUN_1000_0100", 0x10100, 0x40, calls=[{"at": "0x10120"}],
            pc="void g(){ FUN_2000_f200(); }"),
    ]}
    assert resolve_call_name_refs(export, exe) == {}


def test_g52_borrows_calls_from_adjacent_chunk(tmp_path):
    """Ghidra 把函数切成相邻两块时, 首块缺 calls 证据, 应沿连续块借用."""
    img = bytearray(0x600)
    at = 0x10120
    img[at - 0x10000:at - 0x10000 + 3] = _near(at, 0x1000, 0x1f200)
    exe = _write(tmp_path, img)
    export = {"functions": [
        _fn("FUN_1000_f200", 0x1f200, 8, pc="void f(){ }"),
        _fn("FUN_2000_f200", 0x2f200, 8, pc="void f(){ }"),
        _fn("FUN_1000_0100", 0x10100, 0x14, calls=[],
            pc="void g(){ FUN_2000_f200(); }"),
        _fn("FUN_1000_0114", 0x10114, 0x40, calls=[{"at": "0x10120"}],
            pc="void h(){ }"),
    ]}
    res = resolve_call_name_refs(export, exe)
    assert res == {"FUN_1000_0100": {"FUN_2000_f200": "FUN_1000_f200"}}
