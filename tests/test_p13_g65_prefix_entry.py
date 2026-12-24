"""G65: func_0x 目标落在导出入口的寄存器保存前缀时解析到该入口 (通用规则)."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import p9_generate as P


def _make_exe(path: Path, img: bytes):
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)
    path.write_bytes(bytes(hdr) + img)


def test_g65_resolves_push_reg_prefix_entry(tmp_path):
    """FUN_1000_0000 调用 func_0x00010020, 该地址是 FUN_29c4_0024 的 push 前缀."""
    img = bytearray(0x100)
    # 0x20..0x24: push bx; push cx; push si; push di  (包装入口, 共享尾声)
    img[0x20:0x24] = bytes.fromhex("53515657")
    # 0x24: int 0x21 占位 (真实入口的机器体, 伪代码里 0 参)
    img[0x24:0x26] = bytes.fromhex("cd21")
    _make_exe(tmp_path / "g65.exe", bytes(img))
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_1000_0000", "entry": "0x10000", "size": 4,
         "pseudocode": "long FUN_1000_0000(void) { func_0x00010020(); return 0; }",
         "calls": []},
        {"name": "FUN_29c4_0024", "entry": "0x10024", "size": 12,
         "pseudocode": "undefined4 __regcall FUN_29c4_0024(void) { return 0; }",
         "calls": []},
    ]}
    rep = P.resolve_func0x_refs(export, str(tmp_path / "g65.exe"))
    assert rep.get("FUN_1000_0000") == {0x10020: "FUN_29c4_0024"}


def test_g65_rejects_non_push_prefix_and_param_callee(tmp_path):
    """前缀必须是纯 push reg/seg, 且被解析入口须为 0 参, 否则保持未解析走空桩."""
    img = bytearray(0x100)
    img[0x20:0x24] = bytes.fromhex("53515657")   # 纯 push 前缀 -> 0 参入口
    img[0x24:0x26] = bytes.fromhex("cd21")
    img[0x40:0x44] = bytes.fromhex("b8010050")   # 含 mov ax,1 -> 非纯 push 前缀
    img[0x44:0x46] = bytes.fromhex("cd21")
    img[0x60:0x64] = bytes.fromhex("53515657")   # 纯 push 前缀 -> 带参入口
    img[0x64:0x66] = bytes.fromhex("cd21")
    _make_exe(tmp_path / "g65_neg.exe", bytes(img))
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_1000_0000", "entry": "0x10000", "size": 4,
         "pseudocode": "long FUN_1000_0000(void) { func_0x00010020(); func_0x00010040(); func_0x00010060(); }",
         "calls": []},
        {"name": "FUN_29c4_0024", "entry": "0x10024", "size": 12,
         "pseudocode": "undefined4 __regcall FUN_29c4_0024(void) { return 0; }",
         "calls": []},
        {"name": "FUN_29c4_0044", "entry": "0x10044", "size": 12,
         "pseudocode": "undefined4 __regcall FUN_29c4_0044(void) { return 0; }",
         "calls": []},
        {"name": "FUN_29c4_0064", "entry": "0x10064", "size": 12,
         "pseudocode": "void __regcall FUN_29c4_0064(undefined2 param_1) { return; }",
         "calls": []},
    ]}
    rep = P.resolve_func0x_refs(export, str(tmp_path / "g65_neg.exe"))
    assert rep.get("FUN_1000_0000") == {0x10020: "FUN_29c4_0024"}
