"""G70: DGROUP 槽被 Ghidra 误判成指针型全局时, 按机器码宽度回落为 word.

背景: f_21eb 的 `uVar3 = g_76ec + 0x10U >> 4;` 在 g_76ec 被声明为 char * 时
报 E1079 (Expression must be integral), 整个 f_21eb 被桩化, 初始化表 2fb0 的
复位/退出项失效. 但机器码只把 0x76ec 当 16 位字读写, 生成 C 里也没有任何
直接指针消费 (解引用/下标/->/强转符号自身), ptr 类型只是 Ghidra 把整数与
(T *)0xNNNN 比较或经指针临时变量中转造成的误判.
"""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import p9_generate as P


def _mk_exe(path: Path, code: bytes):
    hdr = bytearray(0x40)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 4)          # e_cparhdr = 4 paragraphs
    path.write_bytes(bytes(hdr) + code)


def _call(path: Path, body: str, pseudo: str):
    export = {"program": {"load_base": "0x10000"}, "functions": [
        {"name": "FUN_test", "entry": "0x10000", "size": 3, "pseudocode": pseudo}]}
    funcs = [{"name": "f_x", "body": body}]
    lay = {"dseg_off": 0x22590, "window": 0x8000}   # dseg_seg = 0x3259
    return P.shadow_global_aliases(export, funcs, {}, lay, {"g_76ec"}, str(path))


def test_g70_ptr_global_without_direct_use_falls_back_to_word(tmp_path):
    # mov ax, word ptr [0x76ec] -> 机器码证明该槽按 word 访问
    _mk_exe(tmp_path / "g70.exe", bytes.fromhex("a1ec76"))
    out = _call(tmp_path / "g70.exe",
                "uVar3 = g_76ec + 0x10U >> 4;\n  if (g_76ec != (uint *)0xfffe) uVar3 = 0;",
                "x = DAT_3259_76ec + 0x10U >> 4;")
    assert out["g_76ec"]["width"] == "word", out.get("g_76ec")
    assert out["g_76ec"]["ctype"] == "unsigned short"


def test_g70_ptr_global_with_direct_deref_stays_ptr(tmp_path):
    _mk_exe(tmp_path / "g70_neg.exe", bytes.fromhex("a1ec76"))
    out = _call(tmp_path / "g70_neg.exe",
                "puVar1 = *(undefined2 *)g_76ec;\n  *g_76ec = 0;",
                "x = DAT_3259_76ec;")
    assert out["g_76ec"]["width"] == "ptr", out.get("g_76ec")
