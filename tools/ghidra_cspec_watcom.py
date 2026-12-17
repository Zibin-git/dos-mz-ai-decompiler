#!/usr/bin/env python3
"""校准 Ghidra x86-16 的 __regcall 调用约定 → Watcom 16 位真实 ABI.

为什么需要
----------
Ghidra 自带 x86-16.cspec 的 `__regcall` 定义 (Ghidra 12.2):
    input 顺序: AX, BX, CX, DX
    unaffected: SP, BP, CX, DX, SI, DI, DS, CS, ES, SS, DF
但 Open Watcom 16 位默认 "register calling convention" 实测 (wcc -0 -ms
编译 `add4(a,b,c,d)` 反汇编 add ax,dx / add ax,bx / add ax,cx) 的真实顺序是:
    AX, DX, BX, CX        (第 1/2/3/4 个参数)
且 CX/DX 是 caller-saved (会被调用破坏), 不能被当成 "unaffected".

不校准的后果 (find 实测):
- 生成 C 的形参按 Watcom 槽位 [AX,DX,BX,CX] 落位, 但 Ghidra 按
  [AX,BX,CX,DX] 起名/分配 ⇒ 第 2/3/4 参数系统性错位 (char 参数变成 0,
  指针参数变成别的寄存器值);
- Ghidra 认为 CX/DX 跨调用不变 ⇒ 调用点丢实参 (`FUN_1000_0aea()` 无参,
  `FUN_1000_0b01(param_1)` 丢字符) 并产生大量 `unaff_DX/unaff_DL`;
- 对寄存器帧 INT 21 包装 (如 f_1976) 的调用者寄存器装载完全对不上.

本模块把 GHIDRA_HOME 下的 x86-16.cspec 的 __regcall 段改成 Watcom 真实
顺序; 首次修改前备份为 x86-16.cspec.orig (幂等, 已改过则跳过).
"""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

OLD_INPUT = """      <pentry minsize="1" maxsize="2">
        <register name="AX"/>
      </pentry>
      <pentry minsize="1" maxsize="2">
        <register name="BX"/>
      </pentry>
      <pentry minsize="1" maxsize="2">
        <register name="CX"/>
      </pentry>
      <pentry minsize="1" maxsize="2">
        <register name="DX"/>
      </pentry>"""

NEW_INPUT = """      <pentry minsize="1" maxsize="2">
        <register name="AX"/>
      </pentry>
      <pentry minsize="1" maxsize="2">
        <register name="DX"/>
      </pentry>
      <pentry minsize="1" maxsize="2">
        <register name="BX"/>
      </pentry>
      <pentry minsize="1" maxsize="2">
        <register name="CX"/>
      </pentry>"""

OLD_UNAFF = """    <unaffected>
      <register name="SP"/>
      <register name="BP"/>
      <register name="CX"/>
      <register name="DX"/>
      <register name="SI"/>
      <register name="DI"/>
      <register name="DS"/>
      <register name="CS"/>
      <register name="ES"/>
      <register name="SS"/>
      <register name="DF"/>
    </unaffected>
  </prototype>"""

NEW_UNAFF = """    <unaffected>
      <register name="SP"/>
      <register name="BP"/>
      <register name="SI"/>
      <register name="DI"/>
      <register name="DS"/>
      <register name="CS"/>
      <register name="ES"/>
      <register name="SS"/>
      <register name="DF"/>
    </unaffected>
  </prototype>"""


def find_cspec(ghidra_home: str | Path) -> Path:
    home = Path(ghidra_home)
    p = home / "Ghidra" / "Processors" / "x86" / "data" / "languages" / "x86-16.cspec"
    if not p.exists():
        raise FileNotFoundError(f"未找到 {p}")
    return p


def is_watcom_regcall(text: str) -> bool:
    i = text.find('<prototype name="__regcall"')
    if i < 0:
        return False
    j = text.find("</prototype>", i)
    seg = text[i:j if j > 0 else len(text)]
    return NEW_INPUT in seg and OLD_UNAFF not in seg


def ensure_watcom_regcall(ghidra_home: str | Path) -> dict:
    """把 Ghidra 的 __regcall 校准为 Watcom 16 位 ABI. 返回状态字典."""
    p = find_cspec(ghidra_home)
    text = p.read_text(encoding="utf-8")
    i = text.find('<prototype name="__regcall"')
    if i < 0:
        raise RuntimeError("x86-16.cspec 中未找到 __regcall 原型")
    j = text.find("</prototype>", i)
    seg = text[i:j + len("</prototype>")]
    if NEW_INPUT in seg and OLD_UNAFF not in seg:
        return {"changed": False, "path": str(p), "status": "already_watcom"}
    backup = p.with_suffix(".cspec.orig")
    if not backup.exists():
        shutil.copy2(p, backup)
    if OLD_INPUT not in seg:
        # 若 Ghidra 版本不同导致段文本有差异, 明确失败而不是盲目替换
        raise RuntimeError("x86-16.cspec 的 __regcall input 段与本工具预期不符, 请人工核对")
    new_seg = seg.replace(OLD_INPUT, NEW_INPUT, 1)
    if OLD_UNAFF in new_seg:
        new_seg = new_seg.replace(OLD_UNAFF, NEW_UNAFF, 1)
    else:
        raise RuntimeError("x86-16.cspec 的 __regcall unaffected 段与本工具预期不符")
    p.write_text(text[:i] + new_seg + text[j + len("</prototype>"):], encoding="utf-8")
    return {"changed": True, "path": str(p), "backup": str(backup), "status": "patched"}


def restore(ghidra_home: str | Path) -> dict:
    p = find_cspec(ghidra_home)
    backup = p.with_suffix(".cspec.orig")
    if not backup.exists():
        return {"restored": False, "path": str(p), "why": "no backup"}
    shutil.copy2(backup, p)
    return {"restored": True, "path": str(p)}


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="校准 Ghidra __regcall 为 Watcom ABI")
    ap.add_argument("--ghidra-home", default=None)
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args()
    if a.ghidra_home:
        home = a.ghidra_home
    else:
        root = Path(__file__).resolve().parent.parent
        sys.path.insert(0, str(root / "tools"))
        import platform_env as penv
        home = str(penv.ghidra_home())
    print(restore(home) if a.restore else ensure_watcom_regcall(home))
