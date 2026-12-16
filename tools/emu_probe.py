#!/usr/bin/env python3
"""emu_probe —— 无头 16 位 DOS EXE 探针 (unicorn), DOSBox-X 不可用时的替代观测.

为什么需要它
------------
`tools/rerun_parity.py` 依赖 DOSBox-X 子进程；在部分受限/无显示环境里 DOSBox-X
会被沙箱拦截或卡死。本探针用 unicorn x86-16 真实模式加载 MZ 镜像, 只做三件事:
  1. 按 DOS 规则装载 MZ (load seg = PSP+0x10, 应用重定位, 初始化 PSP 字段);
  2. 记录对低地址 (线性 < 0x1000: IVT/BDA/DOS 低区) 的写入 —— G23 的
     large-model far 指针 (段 0) 事故会在这里暴露;
  3. 拦截 INT 21h: AH=4C 退出、AH=30 版本号、AH=4A 改内存; 其余记为未实现.
受保护/未实现的 DOS 服务一律不模拟 (探针只判「是否破坏低内存 / 是否走到退出 /
  是否非法指令 / 是否在预算内空转」), 不是 parity 替代品.

用法:
    python tools/emu_probe.py <prog.exe> [--max-insn 300000]
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

try:
    from unicorn import (UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_WRITE,
                         UC_MEM_WRITE, UC_MODE_16, Uc, UcError)
    from unicorn.x86_const import (
        UC_X86_REG_AX, UC_X86_REG_BP, UC_X86_REG_BX, UC_X86_REG_CS,
        UC_X86_REG_CX, UC_X86_REG_DI, UC_X86_REG_DS, UC_X86_REG_DX,
        UC_X86_REG_ES, UC_X86_REG_IP, UC_X86_REG_SI, UC_X86_REG_SP,
        UC_X86_REG_SS,
    )
    _HAS_UC = True
except Exception:  # pragma: no cover - unicorn 是可选依赖
    _HAS_UC = False

PSP_SEG = 0x0812
LOW_MEM_LIMIT = 0x1000  # IVT(0x0-0x400) + BDA(0x400-0x500) + DOS 低区


def load_mz(mu, data: bytes) -> dict:
    """按 DOS EXE 装载规则把 MZ 写入已映射的 unicorn 内存, 返回装载信息."""
    f = struct.unpack_from("<14H", data, 0)
    magic, cblp, cp, crlc, cparhdr, minalloc, maxalloc, ss, sp, csum, ip, cs, lfarlc, ovno = f
    if magic != 0x5A4D:
        raise ValueError("not MZ")
    hdr = cparhdr * 16
    imagelen = (cp - 1) * 512 + (cblp if cblp else 512) - hdr
    img = data[hdr:hdr + imagelen]
    load_seg = PSP_SEG + 0x10
    mu.mem_write(load_seg * 16, img)
    for i in range(crlc):
        off, seg = struct.unpack_from("<2H", data, lfarlc + i * 4)
        lin = load_seg * 16 + seg * 16 + off
        val = struct.unpack_from("<H", mu.mem_read(lin, 2))[0]
        mu.mem_write(lin, struct.pack("<H", (val + load_seg) & 0xFFFF))
    # PSP 最小字段: 可用内存顶 / 环境段 / 空命令行
    mu.mem_write(PSP_SEG * 16 + 0x2, struct.pack("<H", 0x9FFF))
    mu.mem_write(PSP_SEG * 16 + 0x2C, struct.pack("<H", 0))
    mu.mem_write(PSP_SEG * 16 + 0x80, bytes([0, 0x0D]))
    return {"hdr": hdr, "imagelen": imagelen, "load_seg": load_seg,
            "cs": (load_seg + cs) & 0xFFFF, "ip": ip,
            "ss": (load_seg + ss) & 0xFFFF, "sp": sp}


def _dos_string(uc, seg: int, off: int, limit: int = 256) -> str:
    """读 DS:DX 的 DOS '$' 终止串 (失败时返回空串, 不抛异常)."""
    base = (seg & 0xFFFF) * 16 + (off & 0xFFFF)
    out = bytearray()
    for i in range(limit):
        try:
            c = bytes(uc.mem_read(base + i, 1))[0]
        except Exception:
            break
        if c in (0x24, 0x00):
            break
        out.append(c)
    return out.decode("latin-1")


def run_exe(exe_path: str | Path, max_insn: int = 300_000,
            dos_services: bool = False) -> dict:
    """在 unicorn 中执行 exe, 返回 {done, exit, error, low_writes, intrs, regs}.

    dos_services=False (默认) 保持旧探针语义: 未实现的服务号立即停机, 只做
    G23 低区写/非法指令观测. dos_services=True 追加最小 DOS 服务模拟
    (4A 改内存 / 30 版本 / 09 打印串 / 02,06,0E 打印字符), 用于 G27 真实
    INT21 thunk 的深入验证; 未知服务记入 unimplemented 后继续执行.
    """
    if not _HAS_UC:
        raise RuntimeError("unicorn 未安装: pip install unicorn")
    data = Path(exe_path).read_bytes()
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    info = load_mz(mu, data)
    res = {"done": None, "exit": None, "error": None, "low_writes": [],
           "intrs": [], "stdout": "", "unimplemented": [],
           "max_insn": max_insn, "insn_count": 0}

    def hook_code(uc, addr, size, ud):
        res["insn_count"] += 1

    def hook_mem(uc, access, addr, size, value, ud):
        if access == UC_MEM_WRITE and addr < LOW_MEM_LIMIT and len(res["low_writes"]) < 8:
            res["low_writes"].append({"addr": addr, "size": size, "value": value})

    def hook_intr(uc, intno, ud):
        ax = uc.reg_read(UC_X86_REG_AX)
        ent = {"intno": intno, "ax": ax, "bx": uc.reg_read(UC_X86_REG_BX),
               "cx": uc.reg_read(UC_X86_REG_CX), "dx": uc.reg_read(UC_X86_REG_DX),
               "cs": uc.reg_read(UC_X86_REG_CS), "ip": uc.reg_read(UC_X86_REG_IP),
               "sp": uc.reg_read(UC_X86_REG_SP)}
        res["intrs"].append(ent)
        if len(res["intrs"]) > 64:
            uc.emu_stop()
            res["done"] = "too_many_intrs"
            return
        if intno == 0x21:
            ah = ax >> 8
            if ah == 0x4C:
                res["exit"] = ax & 0xFF
                res["done"] = "exit"
                uc.emu_stop()
            elif ah == 0x30:
                uc.reg_write(UC_X86_REG_AX, 0x0003)   # DOS 3.0
            elif dos_services and ah == 0x4A:
                # 改内存块: 返回请求大小表示成功 (CF 保持 0), 否则程序走错误分支
                uc.reg_write(UC_X86_REG_AX, uc.reg_read(UC_X86_REG_BX) & 0xFFFF)
            elif dos_services and ah == 0x09:
                res["stdout"] += _dos_string(uc, uc.reg_read(UC_X86_REG_DS),
                                             ent["dx"])
                uc.reg_write(UC_X86_REG_AX, (ax & 0xFF00) | 0x24)
            elif dos_services and ah in (0x01, 0x08):
                # 控制台读入: 固定返回回车, 让等待输入的程序能继续 (非 parity 模拟)
                uc.reg_write(UC_X86_REG_AX, (ax & 0xFF00) | 0x0D)
            elif dos_services and ah == 0x0A:
                base = (uc.reg_read(UC_X86_REG_DS) & 0xFFFF) * 16 + ent["dx"]
                uc.mem_write(base + 1, b"\x0d\x00")
            elif dos_services and ah in (0x4E, 0x4F):
                # findfirst/findnext: 返回 0x12 (无匹配), 让找不到文件的程序能退出
                uc.reg_write(UC_X86_REG_AX, 0x0012)
            elif dos_services and ah in (0x02, 0x06, 0x0E):
                ch = (ax & 0xFF) if ah == 0x0E else (ent["dx"] & 0xFF)
                res["stdout"] += chr(ch)
            elif dos_services:
                res["unimplemented"].append(ah)
                uc.reg_write(UC_X86_REG_AX, 0)
            else:
                res["done"] = f"int21_{ah:02x}"
                uc.emu_stop()
        elif intno == 0x20:
            res["exit"] = 0
            res["done"] = "exit20"
            uc.emu_stop()
        else:
            res["done"] = f"int{intno:02x}"
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_code)
    mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem)
    mu.hook_add(UC_HOOK_INTR, hook_intr)
    mu.reg_write(UC_X86_REG_CS, info["cs"])
    mu.reg_write(UC_X86_REG_IP, info["ip"])
    mu.reg_write(UC_X86_REG_SS, info["ss"])
    mu.reg_write(UC_X86_REG_SP, info["sp"])
    mu.reg_write(UC_X86_REG_DS, PSP_SEG)
    mu.reg_write(UC_X86_REG_ES, PSP_SEG)
    start = info["cs"] * 16 + info["ip"]
    try:
        mu.emu_start(start, 0, count=max_insn)
        if res["done"] is None:
            res["done"] = "limit"   # 预算内没退出/没异常: 多为空转
    except UcError as e:
        res["error"] = str(e)
        res["done"] = res["done"] or "cpu_error"
        res["error_at"] = {"cs": mu.reg_read(UC_X86_REG_CS),
                           "ip": mu.reg_read(UC_X86_REG_IP)}
    regs = {}
    for name, reg in (("ax", UC_X86_REG_AX), ("bx", UC_X86_REG_BX),
                      ("cx", UC_X86_REG_CX), ("dx", UC_X86_REG_DX),
                      ("si", UC_X86_REG_SI), ("di", UC_X86_REG_DI),
                      ("bp", UC_X86_REG_BP), ("sp", UC_X86_REG_SP),
                      ("ds", UC_X86_REG_DS), ("es", UC_X86_REG_ES),
                      ("ss", UC_X86_REG_SS), ("cs", UC_X86_REG_CS),
                      ("ip", UC_X86_REG_IP)):
        regs[name] = mu.reg_read(reg)
    res["regs"] = regs
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="无头 16 位 DOS EXE 探针 (unicorn)")
    ap.add_argument("exe")
    ap.add_argument("--max-insn", type=int, default=300_000)
    ap.add_argument("--dos-services", action="store_true",
                    help="最小模拟 INT21 服务 (4A/30/09/02/06/0E), 未知服务继续执行")
    a = ap.parse_args(argv)
    r = run_exe(a.exe, max_insn=a.max_insn, dos_services=a.dos_services)
    print(json.dumps(r, ensure_ascii=False, indent=2))
    return 0 if r["done"] == "exit" and not r["low_writes"] else 1


if __name__ == "__main__":
    sys.exit(main())
