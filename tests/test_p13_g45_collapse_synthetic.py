"""G45: 数据假函数折叠 (根治 wlink E2120 DOS 映像膨胀).

判据必须是纯机器证据, 不硬编码具体样本/函数:
  1) body>5000 字符, size<64, 膨胀比>200;
  2) 入口机器码前 2 字节 = 00 00 (数据模式);
  3) 入口符号 (entry/main) 不折叠.
"""
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import p9_generate as P


def _fake_export(img: bytes, funcs: dict) -> dict:
    """funcs: name -> (entry_hex, size, pc)."""
    fns = []
    for name, (entry, size, pc) in funcs.items():
        fns.append({"name": name, "entry": entry, "size": size, "pseudocode": pc})
    return {"program": {"load_base": "0x10000"}, "functions": fns}


def _mz_exe(payload: bytearray) -> bytes:
    """构造最小 MZ: header 0x20 段 (=512B), 装载镜像 = payload."""
    hdr = bytearray(0x20)
    hdr[0:2] = b"MZ"
    hdr[2:4] = (0x20 % 512).to_bytes(2, "little")   # e_cblp
    hdr[4:6] = (0x20 // 512 + 1).to_bytes(2, "little")  # e_cp
    hdr[8:10] = (0x20 // 16).to_bytes(2, "little")  # e_cparhdr = 2
    return bytes(hdr) + bytes(payload)


def test_collapse_data_fake_function(tmp_path):
    # 入口 00 00 (数据字节), size=6, 伪代码 3000 字符 -> ratio 500
    img = bytearray(0x200)
    img[0x100:0x102] = b"\x00\x00"
    exe = tmp_path / "a.exe"
    exe.write_bytes(_mz_exe(img))
    pc = "{\n" + "  x += 1;\n" * 700 + "}\n"
    exp = _fake_export(bytes(img), {"FUN_x": ("0x10100", 6, pc)})
    fns = [{"name": "f_x", "orig": "FUN_x", "body": pc}]
    res = P.collapse_synthetic_funcs(fns, exp, str(exe))
    assert res["enabled"] is True
    assert len(res["collapsed"]) == 1
    assert fns[0]["body"].strip() == "{\n  return 0;\n}"
    assert res["est_saved_chars"] > 3000


def test_keep_real_function_with_nonzero_entry(tmp_path):
    # 入口是 0x55 (push bp) 真代码 -> 不折叠
    img = bytearray(0x200)
    img[0x100:0x102] = b"\x55\x8b"
    exe = tmp_path / "a.exe"
    exe.write_bytes(_mz_exe(img))
    pc = "{\n" + "  x += 1;\n" * 700 + "}\n"
    exp = _fake_export(bytes(img), {"FUN_x": ("0x10100", 6, pc)})
    fns = [{"name": "f_x", "orig": "FUN_x", "body": pc}]
    res = P.collapse_synthetic_funcs(fns, exp, str(exe))
    assert res["collapsed"] == []
    assert len(res["kept"]) == 1
    assert "x += 1;" in fns[0]["body"]


def test_keep_entry_symbol_even_if_data_bytes(tmp_path):
    # entry 的 size 小但伪代码是真逻辑 -> 即使入口 00 00 也不折叠
    img = bytearray(0x200)
    img[0x100:0x102] = b"\x00\x00"
    exe = tmp_path / "a.exe"
    exe.write_bytes(_mz_exe(img))
    pc = "{\n" + "  x += 1;\n" * 700 + "}\n"
    exp = _fake_export(bytes(img), {"entry": ("0x10100", 2, pc)})
    fns = [{"name": "f_entry", "orig": "entry", "body": pc}]
    res = P.collapse_synthetic_funcs(fns, exp, str(exe))
    assert res["collapsed"] == []
    assert "x += 1;" in fns[0]["body"]


def test_keep_small_body_even_if_data_bytes(tmp_path):
    # 伪代码短 (<5000) -> 不折叠 (可能是真的小函数)
    img = bytearray(0x200)
    img[0x100:0x102] = b"\x00\x00"
    exe = tmp_path / "a.exe"
    exe.write_bytes(_mz_exe(img))
    pc = "long f_x(void) { return 1; }\n"
    exp = _fake_export(bytes(img), {"FUN_x": ("0x10100", 6, pc)})
    fns = [{"name": "f_x", "orig": "FUN_x", "body": pc}]
    res = P.collapse_synthetic_funcs(fns, exp, str(exe))
    assert res["collapsed"] == []


def test_no_orig_exe_disables(tmp_path):
    fns = [{"name": "f_x", "orig": "FUN_x", "body": "x" * 9000}]
    res = P.collapse_synthetic_funcs(fns, {}, str(tmp_path / "missing.exe"))
    assert res["enabled"] is False
    assert res["note"] == "no orig_exe"


def test_find_export_has_no_collapse_targets():
    """find (小样本) 不应命中任何假函数 -> 无误伤."""
    exp_path = Path(__file__).resolve().parents[1] / "D:/tmp/p13_export_v4/find/ghidra_export.json"
    # 用绝对路径 (Windows 环境)
    exp_path = Path("D:/tmp/p13_export_v4/find/ghidra_export.json")
    if not exp_path.exists():
        pytest.skip("find export not available")
    import json
    exp = json.loads(exp_path.read_text(encoding="utf-8"))
    hits = 0
    for f in exp.get("functions", []):
        pc = f.get("pseudocode") or ""
        sz = int(f.get("size") or 0)
        if sz > 0 and len(pc) > 5000 and sz < 64 and len(pc) / sz > 200:
            hits += 1
    assert hits == 0, f"find should have no synthetic fake functions, got {hits}"


def test_val_cexpr_param_name_only():
    """G45c: _val_cexpr 的 ('s',k) 分支必须返回纯形参名, 不含类型声明.

    recover_switch_call_args 之前把完整声明 'undefined2 *param_1' 当 pnames 传入,
    生成的实参 `f(undefined2 *param_1)` 触 WATCOM E1058. 修复后调用方提取形参名.
    """
    # 直接验证 _val_cexpr 用纯形参名时返回干净表达式
    assert P._val_cexpr(("s", 0, "w"), ["param_1", "param_2"]) == "param_1"
    assert P._val_cexpr(("s", 1, "w"), ["param_1", "param_2"]) == "param_2"

    # 模拟调用方提取形参名的 regex (与 recover_switch_call_args / bind_extraout 一致)
    params = ["undefined2 *param_1", "int param_2", "uint param_3"]
    names = []
    for p in params:
        mm = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p.strip())
        names.append(mm.group(1) if mm else f"param_{len(names) + 1}")
    assert names == ["param_1", "param_2", "param_3"]
    # 用提取后的名字, _val_cexpr 不会吐出类型名
    assert P._val_cexpr(("s", 0, "w"), names) == "param_1"
    assert "undefined2" not in P._val_cexpr(("s", 0, "w"), names)


def test_val_cexpr_param_name_only():
    """G45c: _val_cexpr 的 ('s',k) 分支必须返回纯形参名, 不含类型声明.

    recover_switch_call_args 之前把完整声明 'undefined2 *param_1' 当 pnames 传入,
    生成的实参 `f(undefined2 *param_1)` 触 WATCOM E1058. 修复后调用方提取形参名.
    """
    # 直接验证 _val_cexpr 用纯形参名时返回干净表达式
    assert P._val_cexpr(("s", 0, "w"), ["param_1", "param_2"]) == "param_1"
    assert P._val_cexpr(("s", 1, "w"), ["param_1", "param_2"]) == "param_2"

    # 模拟调用方提取形参名的 regex (与 recover_switch_call_args / bind_extraout 一致)
    params = ["undefined2 *param_1", "int param_2", "uint param_3"]
    names = []
    for p in params:
        mm = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p.strip())
        names.append(mm.group(1) if mm else f"param_{len(names) + 1}")
    assert names == ["param_1", "param_2", "param_3"]
    # 用提取后的名字, _val_cexpr 不会吐出类型名
    assert P._val_cexpr(("s", 0, "w"), names) == "param_1"
    assert "undefined2" not in P._val_cexpr(("s", 0, "w"), names)
