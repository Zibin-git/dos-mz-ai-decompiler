"""G67: 循环内 extraout_* 丢失中间寄存器状态时, 用机器保留证据恢复.

原版 FUN_29c4_2fb0 在循环回边有 `mov al, dl` 重载循环变量; Ghidra 将其表达为
`uVar1 = extraout_DX_01;`. ImageFlow 在循环合并处可能丢失中间站点状态, 但如果
其间所有可解析调用都被 `preserves(callee, reg)` 证明保留该寄存器, 就应沿用此前
同寄存器已定表达式, 而不是退化为 `uVar1 = uVar1` (会令优先级循环提前结束).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import p9_generate as P


class _FakeFlow:
    def __init__(self, preserve: bool):
        self.preserve = preserve
        self.img = b"\x00" * 0x100000

    def regs_at_call(self, entry_off: int, call_off: int):
        # 仅首个调用点可定 DX = 形参槽 0; 循环内调用点状态丢失
        if call_off == 0x100:
            return {"DX": ("s", 0, "w")}
        return None

    def regs_at_int21(self, entry_off: int, ordinal: int):
        return None

    def preserves(self, callee_off: int, reg: str) -> bool:
        return self.preserve and reg == "DX"


def _make_case(monkeypatch, preserve: bool):
    monkeypatch.setitem(sys.modules, "machine_flow", type(
        "M", (), {"ImageFlow": lambda self, path: _FakeFlow(preserve), "UNK": ("u",)})())
    body = ("{\n"
            "  f_callee();\n"
            "  uVar1 = extraout_DX;\n"
            "  while (true) {\n"
            "    f_step();\n"
            "    uVar1 = extraout_DX_01;\n"
            "    if (uVar1 == 0) break;\n"
            "  }\n"
            "  return;\n"
            "}")
    f = {"name": "f_loop", "orig": "FUN_1000_0100", "entry": "0x10100",
         "params": "undefined2 param_1", "body": body,
         "calls": [{"at": "0x10100", "target": "0x20000", "regs": ""},
                   {"at": "0x10104", "target": "0x30000", "regs": ""}]}
    callers = [f,
               {"name": "f_callee", "orig": "FUN_1000_0200", "body": "{}"},
               {"name": "f_step", "orig": "FUN_1000_0300", "body": "{}"}]
    export = {"program": {"load_base": "0x10000"},
              "functions": [{"name": "FUN_1000_0100", "entry": "0x10100", "size": 16},
                            {"name": "FUN_1000_0200", "entry": "0x20000", "size": 4},
                            {"name": "FUN_1000_0300", "entry": "0x30000", "size": 4}]}
    real_exe = Path(__file__).resolve().parents[1] / "samples/oss/edit/bin/edit.exe"
    res = P.bind_extraout_regs(callers, export, str(real_exe))
    return f, res


def test_g67_extraout_uses_preserved_register_expression(monkeypatch):
    f, res = _make_case(monkeypatch, preserve=True)
    assert "uVar1 = param_1;" in f["body"]
    assert "uVar1 = uVar1;" not in f["body"]
    assert any("preserved_reg:DX:param_1" == u.get("fallback")
               for u in res["unknown"] if u.get("func") == "f_loop")


def test_g67_extraout_keeps_self_fallback_when_call_clobbers_reg(monkeypatch):
    f, _res = _make_case(monkeypatch, preserve=False)
    assert f["body"].count("uVar1 = param_1;") == 1
    assert "uVar1 = uVar1;" in f["body"]
