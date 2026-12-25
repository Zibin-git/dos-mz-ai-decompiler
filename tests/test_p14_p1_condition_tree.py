"""P1-3: 触发条件树 (支配节点路径切片) 单测."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


def _mz(tmp_path, code: bytes) -> Path:
    img = bytearray(0x200)
    img[:len(code)] = code
    raw = bytearray(0x40 + len(img))
    raw[0:2] = b"MZ"
    raw[2:4] = (len(raw)).to_bytes(2, "little")
    raw[4:6] = (1).to_bytes(2, "little")
    raw[8:10] = (4).to_bytes(2, "little")
    raw[0x40:] = img
    p = tmp_path / "ct.exe"
    p.write_bytes(bytes(raw))
    return p


def test_p1_condition_tree_synthetic(tmp_path):
    pytest.importorskip("capstone")
    from condition_tree import build_condition_tree

    # mov al,[0x200]; cmp al,0x42; je +4 (-> alarm+?); mov ax,0x17d; ret; ret
    # 0x00 a0 00 02       mov al,[0x200]
    # 0x03 3c 42          cmp al,0x42
    # 0x05 74 03          je 0x0a (skip alarm)
    # 0x07 b8 7d 01       mov ax,0x17d   (alarm)
    # 0x0a c3             ret
    code = bytes([0xA0, 0x00, 0x02, 0x3C, 0x42, 0x74, 0x03,
                  0xB8, 0x7D, 0x01, 0xC3])
    exe = _mz(tmp_path, code)
    exp = tmp_path / "exp.json"
    exp.write_text(json.dumps({
        "program": {"load_base": "0x10000"},
        "functions": [{"name": "FUN_main", "entry": "0x10000", "size": 11}],
    }), encoding="utf-8")
    res = build_condition_tree(exe, exp, "0x10000", "0x10007")
    assert len(res["required_conditions"]) == 1
    c = res["required_conditions"][0]
    assert c["branch"]["addr"] == "0x10005"
    assert c["test"]["insn"] == "cmp al, 0x42"
    assert c["tag"] == "静态可判"
    assert res["function"]["fired_instruction"]["insn"] == "mov ax, 0x17d"


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] /
                         "samples/oss/edit/bin/edit.exe").exists(),
                    reason="edit.exe sample not present")
def test_p1_condition_tree_edit_invalid_parameter():
    pytest.importorskip("capstone")
    from condition_tree import build_condition_tree

    root = Path(__file__).resolve().parents[1]
    exp = Path("D:/tmp/g55_ghidra/ghidra_export.json")
    if not exp.exists():
        pytest.skip("ghidra export not present")
    res = build_condition_tree(root / "samples/oss/edit/bin/edit.exe", exp,
                               "0x10105", "0x102cf")
    req = {c["branch"]["addr"]: c for c in res["required_conditions"]}
    # 9 个合法开关的排除条件都必须出现在必经条件中
    for addr in ("0x101da", "0x1023c", "0x10261", "0x10265", "0x1027d",
                 "0x10281", "0x1028d", "0x10291", "0x102c1"):
        assert addr in req, addr
        assert req[addr]["test"] is not None
        assert req[addr]["branch"]["bytes"]
    assert "0x101c6" in req  # 参数遍历未结束
