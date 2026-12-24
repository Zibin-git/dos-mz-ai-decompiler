"""G71: raw INT21 thunk 的 AH 由机器流证明时改调 dos_int21_XX 服务 thunk."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import p9_generate as pg  # noqa: E402


def _make_exe(tmp_path, code: bytes) -> Path:
    raw = bytearray(0x40)
    raw[0:2] = b"MZ"
    raw[8:10] = (1).to_bytes(2, "little")   # 头 1 段 = 16 字节
    raw[16:16 + len(code)] = code
    p = tmp_path / "svc.exe"
    p.write_bytes(bytes(raw))
    return p


def test_g71_raw_thunk_gets_ah_from_machine_flow(tmp_path):
    exe = _make_exe(tmp_path, bytes([0xB4, 0x4A, 0xCD, 0x21, 0xCB]))  # mov ah,4a; int 21; retf
    export = {"program": {"load_base": "0x10000"},
              "functions": [{"name": "FUN_1000_0000", "entry": "0x10000", "size": 5}]}
    functions = [{"name": "f_0", "orig": "FUN_1000_0000", "entry": "0x10000",
                  "params": "undefined2 param_1",
                  "body": "{ dos_int21_raw(); return; }"}]
    res = pg.rewrite_int21_args(functions, export, str(exe), known_ahs={0x4A})
    assert res["enabled"] is True
    assert [r["to"] for r in res["renamed"]] == ["dos_int21_4a"]
    assert "dos_int21_4a(" in functions[0]["body"]
    assert "dos_int21_raw(" not in functions[0]["body"]


def test_g71_raw_thunk_stays_when_ah_unknown(tmp_path):
    exe = _make_exe(tmp_path, bytes([0xCD, 0x21, 0xCB]))  # int 21 (AX 来自入口, AH 未知)
    export = {"program": {"load_base": "0x10000"},
              "functions": [{"name": "FUN_1000_0000", "entry": "0x10000", "size": 3}]}
    functions = [{"name": "f_0", "orig": "FUN_1000_0000", "entry": "0x10000",
                  "params": "undefined2 param_1",
                  "body": "{ dos_int21_raw(); return; }"}]
    res = pg.rewrite_int21_args(functions, export, str(exe), known_ahs={0x4A})
    assert res["renamed"] == []
    assert "dos_int21_raw(" in functions[0]["body"]


def test_g71_raw_thunk_stays_when_service_thunk_not_emitted(tmp_path):
    exe = _make_exe(tmp_path, bytes([0xB4, 0x4A, 0xCD, 0x21, 0xCB]))
    export = {"program": {"load_base": "0x10000"},
              "functions": [{"name": "FUN_1000_0000", "entry": "0x10000", "size": 5}]}
    functions = [{"name": "f_0", "orig": "FUN_1000_0000", "entry": "0x10000",
                  "params": "undefined2 param_1",
                  "body": "{ dos_int21_raw(); return; }"}]
    res = pg.rewrite_int21_args(functions, export, str(exe), known_ahs={0x48})
    assert res["renamed"] == []
    assert "dos_int21_raw(" in functions[0]["body"]
