"""P1-1/P1-2: 症状定位器与统一证据索引单测 (合成镜像 + 真实样本校验)."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))


def _synthetic_exe(tmp_path) -> Path:
    """构造 MZ: 代码含 mov ax,0x822 (段常量) 与 mov ax,0x17d (串偏移); 串在 img 0x17d."""
    img = bytearray(0x200)
    img[0:9] = bytes([0xB8, 0x22, 0x08,   # mov ax,0x822
                      0xB8, 0x7D, 0x01,   # mov ax,0x17d
                      0xC3])
    img[0x17D:0x17D + 10] = b"BAD PARAM\n"
    raw = bytearray(0x40 + len(img))
    raw[0:2] = b"MZ"
    raw[2:4] = (len(raw)).to_bytes(2, "little")   # cblp
    raw[4:6] = (1).to_bytes(2, "little")          # cp
    raw[8:10] = (4).to_bytes(2, "little")         # cparhdr = 4 -> hdr 64
    raw[0x40:] = img
    p = tmp_path / "symptom.exe"
    p.write_bytes(bytes(raw))
    return p


def test_p1_symptom_locator_synthetic_xref(tmp_path):
    pytest.importorskip("capstone")
    from symptom_locator import locate

    exe = _synthetic_exe(tmp_path)
    export = tmp_path / "export.json"
    export.write_text(json.dumps({
        "program": {"load_base": "0x10000"},
        "strings": [{"addr": "0x1017d", "value": "BAD PARAM\n"}],
        "functions": [{"name": "FUN_test", "entry": "0x10000", "size": 9}],
    }), encoding="utf-8")
    res = locate(exe, export, "BAD PARAM")
    assert len(res["matches"]) == 1
    m = res["matches"][0]
    assert m["addr"] == "0x1017d"
    assert m["tag"] == "静态可判"
    assert len(m["xrefs"]) == 1
    assert m["xrefs"][0]["function"] == "FUN_test"
    assert m["xrefs"][0]["site"] == "0x10003"
    assert m["xrefs"][0]["insn_bytes"] == "b87d01"


@pytest.mark.skipif(not (Path(__file__).resolve().parents[1] /
                         "samples/oss/edit/bin/edit.exe").exists(),
                    reason="edit.exe sample not present")
def test_p1_symptom_locator_edit_alarm():
    pytest.importorskip("capstone")
    from symptom_locator import locate

    root = Path(__file__).resolve().parents[1]
    exe = root / "samples/oss/edit/bin/edit.exe"
    exp = Path("D:/tmp/g55_ghidra/ghidra_export.json")
    if not exp.exists():
        pytest.skip("ghidra_export.json not present")
    a = locate(exe, exp, "Invalid parameter")
    assert len(a["matches"]) == 1
    x = a["matches"][0]["xrefs"]
    assert len(x) == 1
    assert x[0]["function"] == "FUN_1000_0105"
    assert x[0]["site"] == "0x102cf"
    assert x[0]["insn_bytes"] == "b87d01"
    assert a["matches"][0]["file_off"] == "0x240cd"

    b = locate(exe, exp, "Cannot open printer file")
    assert b["matches"][0]["tag"] == "未发现直接机器码引用"
    assert b["matches"][0]["xrefs"] == []


def test_p1_evidence_index_citation_check():
    from evidence_index import EvidenceIndex

    root = Path(__file__).resolve().parents[1]
    exe = root / "samples/oss/edit/bin/edit.exe"
    exp = Path("D:/tmp/g55_ghidra/ghidra_export.json")
    if not exe.exists() or not exp.exists():
        pytest.skip("sample or ghidra export not present")
    idx = EvidenceIndex(exe, exp)
    assert idx.verify({"kind": "bytes", "addr": "0x102cf", "bytes": "b87d01"})["ok"]
    assert idx.verify({"kind": "string", "addr": "0x3270d",
                       "value": "Invalid parameter - /%s\n"})["ok"]
    assert idx.verify({"kind": "int21", "addr": "0x29dee", "ah": 74})["ok"]
    assert not idx.verify({"kind": "bytes", "addr": "0x102cf", "bytes": "deadbeef"})["ok"]
    assert not idx.verify({"kind": "int21", "addr": "0x102cf", "ah": 74})["ok"]
    assert not idx.verify({"kind": "string", "addr": "0x3270d", "value": "wrong"})["ok"]
