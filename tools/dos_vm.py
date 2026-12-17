#!/usr/bin/env python3
"""dos_vm —— 进程内 16 位 DOS 执行环境 (Unicorn x86-16 + INT 21h 服务层).

为什么需要它
------------
`rerun_parity.py` / `probe_service.py` 的“同环境双跑”原本依赖外部 DOSBox-X
子进程。但在受限沙箱、无显示的 CI 容器里，启动外部模拟器进程会被拦截或挂起，
“真机双跑”（原 exe 与 recon exe 在同一 DOS 配置下各跑一遍，对比真实输出文件
字节 / SHA256 / 退出码）因此无法验收。

本模块不启动任何外部进程：在 Python 进程内用 unicorn 执行原生的 16 位 x86
MZ 机器码，并用 Python 实现程序真正用到的那部分 DOS INT 21h 服务：

  - PSP / 命令行尾（PSP:0x80 长度 + 参数 + CR）/ 环境块；
  - 命令行解析与重定向：`prog.exe ARG ... > out.txt`、`< in.txt`、`>> out.txt`；
  - 虚拟 C: 盘文件（8.3 大写名）：打开/创建/读写/关闭/删除/定位/属性；
  - DTA 与 findfirst(4E)/findnext(4F)，DOS 通配符（* / ?）；
  - 控制台输入输出（01/02/06/07/08/09/0A/40）、设备信息(44)、内存块(48/49/4A)；
  - 退出：4C / 00 / 20；低区写（<0x1000）与未实现服务全部如实记录。

定位与诚实边界
--------------
* 这是“真执行”而不是“最小探针”：CPU 逐条执行原 MZ 机器码，文件/重定向/通配符
  都走 DOS 服务语义；对 `find.exe` 的 4 个 QAS 场景（hit/miss/no_args/bad_switch）
  输出字节、长度、SHA256、退出码与 DOSBox-X 采样的 ground truth
  (`samples/oss/find/qas_evidence.json`) 逐字节一致（见
  `tests/test_p1b_dos_vm.py`）。
* 它不实现全屏 TUI 的 BIOS 视频/键盘中断与端口 I/O；遇到难以模拟的中断会如实
  停在 `done=intXX`，不会伪造结果。
* 结果是确定性而非随机时钟：日期/时间服务返回固定值，保证两侧同环境可比。

用法:
    python tools/dos_vm.py <prog.exe> --cmdline "prog.exe FINDME DATA.TXT > out.txt" \
        --input DATA.TXT="hello\r\nFINDME\r\n"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

try:
    from unicorn import (UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_WRITE,
                         UC_MEM_WRITE, UC_MODE_16, Uc, UcError)
    from unicorn.x86_const import (
        UC_X86_REG_AX, UC_X86_REG_BP, UC_X86_REG_BX, UC_X86_REG_CS,
        UC_X86_REG_CX, UC_X86_REG_DI, UC_X86_REG_DS, UC_X86_REG_DX,
        UC_X86_REG_EFLAGS, UC_X86_REG_ES, UC_X86_REG_IP, UC_X86_REG_SI,
        UC_X86_REG_SP, UC_X86_REG_SS,
    )
    _HAS_UC = True
except Exception:  # pragma: no cover - unicorn 是可选依赖
    _HAS_UC = False

PSP_SEG = 0x0812
ENV_SEG = 0x0800
LOW_MEM_LIMIT = 0x1000          # IVT(0x0-0x400) + BDA(0x400-0x500) + DOS 低区
EXIT_DONE = ("exit", "exit0", "exit20")

_DOS83_RE = re.compile(r"^[A-Za-z0-9_!#$%&'()\-@^`~{}]{1,8}(\.[A-Za-z0-9_!#$%&'()\-@^`~{}]{1,3})?$")


def _u8(seg: int, off: int) -> int:
    return ((seg & 0xFFFF) * 16 + (off & 0xFFFF)) & 0xFFFFF


def _dos_name(name: str) -> str:
    """把文件名规整为 DOS 8.3 大写名（仅根目录）."""
    n = str(name).strip().strip('"').upper()
    for sep in ("\\", "/"):
        if sep in n:
            n = n.rsplit(sep, 1)[-1]
    if n.startswith("C:"):
        n = n[2:]
    return n


def _wild_component_match(name: str, pat: str) -> bool:
    """DOS 8.3 单个分量通配匹配: * 匹配剩余任意字符, ? 匹配单个字符."""
    # DOS 语义: 通配时忽略分量尾部空格; '*.*' 也应匹配无扩展名文件
    regex = ["^"]
    for ch in pat:
        if ch == "*":
            regex.append(".*")
        elif ch == "?":
            regex.append(".")
        else:
            regex.append(re.escape(ch))
    regex.append("$")
    return re.match("".join(regex), name) is not None


def dos_wild_match(dos_name: str, pattern: str) -> bool:
    """8.3 文件名的 DOS 通配符匹配."""
    nm = dos_name.upper()
    if "." in nm:
        nstem, next_ = nm.split(".", 1)
    else:
        nstem, next_ = nm, ""
    pat = _dos_name(pattern)
    if not pat:
        pat = "*.*"
    if "." in pat:
        pstem, pext = pat.split(".", 1)
    else:
        pstem, pext = pat, ""
    if not _wild_component_match(nstem, pstem):
        return False
    if pext in ("", "*"):
        return True
    return _wild_component_match(next_, pext)


def _tokenize_cmdline(cmdline: str) -> list[tuple[str, str]]:
    """极简 DOS 命令行分词: 返回 [(raw_token, kind)], kind in word/redir.

    保留引号原文 (DOS 把引号原样留在 PSP 命令行尾里, 由程序自己解析).
    """
    out: list[tuple[str, str]] = []
    cur: list[str] = []
    quote = False
    i, n = 0, len(cmdline)
    while i < n:
        ch = cmdline[i]
        if ch == '"':
            quote = not quote
            cur.append(ch)
            i += 1
            continue
        if not quote and ch in "<>":
            if cur:
                out.append(("".join(cur), "word"))
                cur = []
            if i + 1 < n and cmdline[i + 1] == ch == ">":
                out.append((">>", "redir"))
                i += 2
            else:
                out.append((ch, "redir"))
                i += 1
            continue
        if not quote and ch.isspace():
            if cur:
                out.append(("".join(cur), "word"))
                cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if cur:
        out.append(("".join(cur), "word"))
    return out


def parse_cmdline(cmdline: str) -> dict:
    """解析单条 DOS 命令: 程序名 + 参数尾 + > >> < 重定向.

    返回 {program, args_tail, stdout_file, append, stdin_file}.
    多个命令 (;) 或管道 (|) 不在本 VM 支持范围内, 显式报错而不是悄悄跑错.
    """
    cmd = (cmdline or "").strip()
    if not cmd:
        raise ValueError("cmdline 不能为空")
    if ";" in cmd or "|" in cmd:
        raise ValueError("dos_vm 只支持单条命令与 < > >> 重定向, 不支持 ; 或 |")
    toks = _tokenize_cmdline(cmd)
    if not toks or toks[0][1] != "word":
        raise ValueError(f"无法解析命令行: {cmdline!r}")
    program = toks[0][0]
    stdout_file = None
    append = False
    stdin_file = None
    args: list[str] = []
    i = 1
    while i < len(toks):
        raw, kind = toks[i]
        if kind == "redir":
            if i + 1 >= len(toks) or toks[i + 1][1] != "word":
                raise ValueError(f"重定向 {raw} 后缺少文件名")
            target = toks[i + 1][0].strip('"')
            if raw in (">", ">>"):
                stdout_file = _dos_name(target)
                append = raw == ">>"
            else:
                stdin_file = _dos_name(target)
            i += 2
            continue
        args.append(raw)
        i += 1
    args_tail = (" " + " ".join(args)) if args else ""
    return {"program": program, "args_tail": args_tail,
            "stdout_file": stdout_file, "append": append,
            "stdin_file": stdin_file}


class DosVM:
    """一个隔离的 16 位 DOS 虚拟机实例（虚拟 C: 盘 + 进程句柄表）."""

    def __init__(self, files: dict[str, bytes] | None = None,
                 stdin_data: bytes = b"", max_intrs: int = 500_000):
        self.files: dict[str, bytearray] = {
            _dos_name(k): bytearray(v) for k, v in (files or {}).items()
        }
        self.stdin_data = bytes(stdin_data or b"")
        self.stdin_pos = 0
        self.max_intrs = max_intrs
        self.out = bytearray()          # 控制台 stdout (非重定向时)
        self.err = bytearray()
        self.console_out = bytearray()  # 所有写向句柄 1 的内容镜像
        self.stdout_file: str | None = None
        self.dta_seg = PSP_SEG
        self.dta_off = 0x80
        self.handles: dict[int, dict] = {
            0: {"kind": "stdin"},
            1: {"kind": "stdout"},
            2: {"kind": "stderr"},
        }
        self.next_handle = 3
        self.find_state: dict[tuple[int, int], dict] = {}
        self.intrs: list[dict] = []
        self.unimplemented: list[int] = []
        self.low_writes: list[dict] = []
        self.cwd = ""
        self.vectors: dict[int, tuple[int, int]] = {}
        self.mu = None
        self.done: str | None = None
        self.exit: int | None = None
        self.error: str | None = None
        self.insn_count = 0
        self._cmdlen = 0

    # ------------------------------------------------------------ 内存/字符串
    def _read_mem(self, seg: int, off: int, n: int) -> bytes:
        base = _u8(seg, off)
        return bytes(self.mu.mem_read(base, n))

    def _write_mem(self, seg: int, off: int, data: bytes) -> None:
        self.mu.mem_write(_u8(seg, off), data)

    def _read_cstr(self, seg: int, off: int, limit: int = 260) -> str:
        base = _u8(seg, off)
        out = bytearray()
        for i in range(limit):
            c = self.mu.mem_read(base + i, 1)[0]
            if c == 0:
                break
            out.append(c)
        return out.decode("latin-1")

    def _set_cf(self, uc, cf: bool) -> None:
        fl = uc.reg_read(UC_X86_REG_EFLAGS)
        fl = (fl | 1) if cf else (fl & ~1)
        uc.reg_write(UC_X86_REG_EFLAGS, fl)

    # ------------------------------------------------------------ 装载 MZ
    def _load_mz(self, data: bytes, tail: str) -> dict:
        if len(data) < 28 or data[:2] != b"MZ":
            raise ValueError("not MZ")
        f = struct.unpack_from("<14H", data, 0)
        (_magic, cblp, cp, crlc, cparhdr, _minalloc, _maxalloc,
         ss, sp, _csum, ip, cs, lfarlc, _ovno) = f
        hdr = cparhdr * 16
        imagelen = (cp - 1) * 512 + (cblp if cblp else 512) - hdr
        img = data[hdr:hdr + imagelen]
        load_seg = PSP_SEG + 0x10
        self.mu.mem_write(load_seg * 16, img)
        for i in range(crlc):
            off, seg = struct.unpack_from("<2H", data, lfarlc + i * 4)
            lin = load_seg * 16 + seg * 16 + off
            val = struct.unpack_from("<H", self.mu.mem_read(lin, 2))[0]
            self.mu.mem_write(lin, struct.pack("<H", (val + load_seg) & 0xFFFF))
        self._build_psp(tail)
        return {"hdr": hdr, "imagelen": imagelen, "load_seg": load_seg,
                "cs": (load_seg + cs) & 0xFFFF, "ip": ip,
                "ss": (load_seg + ss) & 0xFFFF, "sp": sp}

    def _build_psp(self, tail: str) -> None:
        psp = bytearray(256)
        psp[0:2] = b"\xcd\x20"                    # INT 20h (程序返回)
        struct.pack_into("<H", psp, 0x02, 0x9FFF)  # 可用内存顶 (paragraph)
        struct.pack_into("<H", psp, 0x2C, ENV_SEG) # 环境段
        body = tail[:-1] if tail.endswith("\r") else tail
        tb = body.encode("latin-1", errors="replace")[:126]
        psp[0x80] = len(tb)
        psp[0x81:0x81 + len(tb)] = tb
        psp[0x81 + len(tb)] = 0x0D
        self.mu.mem_write(PSP_SEG * 16, bytes(psp))
        # 环境块: COMSPEC/PATH 与 DOSBox 最小环境一致
        env = b"COMSPEC=C:\\COMMAND.COM\x00PATH=C:\\\x00\x00"
        self.mu.mem_write(ENV_SEG * 16, env)
        self._cmdlen = len(tb)

    # ------------------------------------------------------------ 虚拟文件
    def _alloc_handle(self, entry: dict) -> int:
        h = self.next_handle
        self.next_handle += 1
        self.handles[h] = entry
        return h

    def _fill_dta(self, name: str, size: int) -> None:
        data = bytearray(43)
        data[0x15] = 0x20                        # archive
        struct.pack_into("<H", data, 0x16, 0x0000)  # time
        struct.pack_into("<H", data, 0x18, 0x0000)  # date (固定, 确定性)
        struct.pack_into("<I", data, 0x1A, size)    # size
        nb = name.upper().encode("latin-1")[:12]
        data[0x1E:0x1E + len(nb)] = nb
        self._write_mem(self.dta_seg, self.dta_off, bytes(data))

    def _find_matches(self, pattern: str) -> list[str]:
        pat = _dos_name(pattern) or "*.*"
        return [n for n in sorted(self.files) if dos_wild_match(n, pat)]

    # ------------------------------------------------------------ INT 21h
    def _handle_21(self, uc) -> None:
        ax = uc.reg_read(UC_X86_REG_AX) & 0xFFFF
        ah, al = (ax >> 8) & 0xFF, ax & 0xFF
        bx = uc.reg_read(UC_X86_REG_BX) & 0xFFFF
        cx = uc.reg_read(UC_X86_REG_CX) & 0xFFFF
        dx = uc.reg_read(UC_X86_REG_DX) & 0xFFFF
        si = uc.reg_read(UC_X86_REG_SI) & 0xFFFF
        di = uc.reg_read(UC_X86_REG_DI) & 0xFFFF
        ds = uc.reg_read(UC_X86_REG_DS) & 0xFFFF
        es = uc.reg_read(UC_X86_REG_ES) & 0xFFFF
        self.intrs.append({"ah": ah, "al": al, "ax": ax, "bx": bx, "cx": cx,
                           "dx": dx, "ds": ds, "es": es,
                           "cs": uc.reg_read(UC_X86_REG_CS),
                           "ip": uc.reg_read(UC_X86_REG_IP)})
        if len(self.intrs) > self.max_intrs:
            self.done = "too_many_intrs"
            uc.emu_stop()
            return

        def ret(ax_=None, cf=False, bx_=None, cx_=None, dx_=None):
            if ax_ is not None:
                uc.reg_write(UC_X86_REG_AX, ax_ & 0xFFFF)
            if bx_ is not None:
                uc.reg_write(UC_X86_REG_BX, bx_ & 0xFFFF)
            if cx_ is not None:
                uc.reg_write(UC_X86_REG_CX, cx_ & 0xFFFF)
            if dx_ is not None:
                uc.reg_write(UC_X86_REG_DX, dx_ & 0xFFFF)
            self._set_cf(uc, cf)

        # ---- 进程结束
        if ah == 0x4C:
            self.exit = al
            self.done = "exit"
            uc.emu_stop()
            return
        if ah == 0x00:
            self.exit = 0
            self.done = "exit0"
            uc.emu_stop()
            return
        if ah == 0x20:
            self.exit = 0
            self.done = "exit20"
            uc.emu_stop()
            return
        # ---- 版本/国家/中断向量/时间
        if ah == 0x30:
            ret(0x1E03)
            return
        if ah == 0x19:                      # 取当前默认盘: C: (返回 2)
            ret(ax_=(ax & 0xFF00) | 2)
            return
        if ah == 0x63:                      # 未公开 DOS 5+ 服务: 3.3 兼容环境不支持
            ret(ax_=0x0000, cf=True)
            return
        if ah == 0x65:                      # NLS 查询: 3.3 下不支持, 失败返回
            ret(ax_=0x0012, cf=True)
            return
        if ah == 0x25:
            self.vectors[al] = (ds, dx)
            ret()
            return
        if ah == 0x35:
            ret(bx_=0x0000, dx_=0x0000)
            return
        if ah == 0x33:
            ret(dx_=0x0000)
            return
        if ah == 0x2A:
            ret(cx_=2026, dx_=0x0C10, ax_=(ax & 0xFF00) | 3)
            return
        if ah == 0x2C:
            ret(cx_=0x1200, dx_=0)
            return
        # ---- DTA / 通配符查找
        if ah == 0x1A:
            self.dta_seg, self.dta_off = ds, dx
            ret()
            return
        if ah == 0x2F:
            uc.reg_write(UC_X86_REG_ES, self.dta_seg)
            ret(dx_=self.dta_off)
            return
        if ah == 0x4E:
            pat = self._read_cstr(ds, dx).upper()
            matches = self._find_matches(pat)
            key = (self.dta_seg, self.dta_off)
            self.find_state[key] = {"pat": pat, "idx": 0, "m": matches}
            if matches:
                self._fill_dta(matches[0], len(self.files.get(matches[0], b"")))
                self.find_state[key]["idx"] = 1
                ret(ax_=0)
                return
            ret(ax_=0x12, cf=True)
            return
        if ah == 0x4F:
            key = (self.dta_seg, self.dta_off)
            st = self.find_state.get(key)
            if st and st["idx"] < len(st["m"]):
                name = st["m"][st["idx"]]
                st["idx"] += 1
                self._fill_dta(name, len(self.files.get(name, b"")))
                ret(ax_=0)
                return
            ret(ax_=0x12, cf=True)
            return
        # ---- 控制台输出/输入
        if ah == 0x02:
            self._emit_stdout(bytes([dx & 0xFF]))
            ret(ax_=(ax & 0xFF00) | 0x02)
            return
        if ah == 0x06:
            if (dx & 0xFF) == 0xFF:
                b = self._read_stdin_byte()
                ret(ax_=(ax & 0xFF00) | b)
            else:
                self._emit_stdout(bytes([dx & 0xFF]))
                ret()
            return
        if ah == 0x09:
            base = _u8(ds, dx)
            s = bytearray()
            for i in range(512):
                c = self.mu.mem_read(base + i, 1)[0]
                if c == 0x24:
                    break
                s.append(c)
            self._emit_stdout(bytes(s))
            ret(ax_=(ax & 0xFF00) | 0x24)
            return
        if ah == 0x0E:                       # select disk, 不是输出!
            ret(ax_=(ax & 0xFF00) | 0x1A)
            return
        if ah in (0x01, 0x07, 0x08):
            b = self._read_stdin_byte()
            if ah == 0x07:
                ret(ax_=(ax & 0xFF00) | b)
            else:
                ret(ax_=(ax & 0xFF00) | b)
            return
        if ah == 0x0A:                       # buffered input
            base = _u8(ds, dx)
            maxn = self.mu.mem_read(base, 1)[0] or 1
            take = self.stdin_data[self.stdin_pos:self.stdin_pos + maxn - 1]
            self.stdin_pos += len(take)
            body = take.rstrip(b"\r\n") if take else b""
            self._write_mem(ds, dx + 1, bytes([len(body)]) + body + b"\r")
            ret()
            return
        # ---- 文件句柄
        if ah == 0x3D:                       # open
            path = _dos_name(self._read_cstr(ds, dx))
            if path in self.files:
                h = self._alloc_handle({"kind": "file", "name": path, "pos": 0})
                ret(ax_=h)
                return
            ret(ax_=2, cf=True)
            return
        if ah == 0x3C:                       # create/truncate
            path = _dos_name(self._read_cstr(ds, dx))
            if not path:
                ret(ax_=3, cf=True)
                return
            self.files[path] = bytearray()
            h = self._alloc_handle({"kind": "file", "name": path, "pos": 0})
            ret(ax_=h)
            return
        if ah == 0x3E:                       # close
            if bx >= 3 and bx in self.handles:
                del self.handles[bx]
            ret()
            return
        if ah == 0x3F:                       # read
            if bx == 0:
                chunk = self.stdin_data[self.stdin_pos:self.stdin_pos + cx]
                self.stdin_pos += len(chunk)
                if chunk:
                    self._write_mem(ds, dx, chunk)
                ret(ax_=len(chunk))
                return
            h = self.handles.get(bx)
            if not h or h.get("kind") != "file":
                ret(ax_=6, cf=True)
                return
            data = self.files.get(h["name"], bytearray())
            pos = h.get("pos", 0)
            chunk = bytes(data[pos:pos + cx])
            h["pos"] = pos + len(chunk)
            if chunk:
                self._write_mem(ds, dx, chunk)
            ret(ax_=len(chunk))
            return
        if ah == 0x40:                       # write
            data = self._read_mem(ds, dx, cx)
            if bx == 1:
                self._emit_stdout(data)
                ret(ax_=len(data))
                return
            if bx == 2:
                self.err.extend(data)
                ret(ax_=len(data))
                return
            h = self.handles.get(bx)
            if not h or h.get("kind") != "file":
                ret(ax_=6, cf=True)
                return
            d = self.files.setdefault(h["name"], bytearray())
            pos = h.get("pos", len(d))
            if pos > len(d):
                d.extend(b"\x00" * (pos - len(d)))
            d[pos:pos + len(data)] = data
            h["pos"] = pos + len(data)
            ret(ax_=len(data))
            return
        if ah == 0x41:                       # delete
            path = _dos_name(self._read_cstr(ds, dx))
            if path in self.files:
                del self.files[path]
                ret()
                return
            ret(ax_=2, cf=True)
            return
        if ah == 0x42:                       # lseek
            h = self.handles.get(bx)
            if not h or h.get("kind") != "file":
                ret(ax_=6, cf=True)
                return
            data = self.files.get(h["name"], bytearray())
            off = (dx << 16) | cx
            if off >= 0x80000000:
                off -= 0x100000000
            if al == 0:
                pos = off
            elif al == 1:
                pos = h.get("pos", 0) + off
            elif al == 2:
                pos = len(data) + off
            else:
                ret(ax_=1, cf=True)
                return
            pos = max(0, min(len(data), pos))
            h["pos"] = pos
            ret(dx_=pos >> 16, ax_=pos & 0xFFFF)
            return
        if ah == 0x43:                       # get/set file attr
            if al == 0:
                path = _dos_name(self._read_cstr(ds, dx))
                if path in self.files:
                    ret(cx_=0x20)
                else:
                    ret(ax_=2, cf=True)
                return
            ret()
            return
        if ah == 0x44:                       # IOCTL
            if al == 0:
                hb = bx & 0xFF
                if hb in (0, 1, 2, 3, 4):
                    ret(dx_=0x80D3 if hb in (0, 1, 2) else 0x80C0)
                else:
                    ret(dx_=0x0002)
                return
            ret(dx_=0)
            return
        if ah == 0x45:                       # dup
            h = self.handles.get(bx)
            if h:
                ret(ax_=self._alloc_handle(dict(h)))
            else:
                ret(ax_=6, cf=True)
            return
        if ah == 0x46:                       # dup2
            h = self.handles.get(bx)
            if h:
                self.handles[cx] = dict(h)
                ret()
            else:
                ret(ax_=6, cf=True)
            return
        # ---- 目录/磁盘/内存
        if ah == 0x3B:
            self.cwd = self._read_cstr(ds, dx)
            ret()
            return
        if ah == 0x47:
            b = b"\x00" + self.cwd.encode("latin-1") + b"\x00"
            self._write_mem(ds, si, b)
            ret(ax_=0x0100)
            return
        if ah == 0x48:
            ret(ax_=0x1000, bx_=0)
            return
        if ah == 0x49:
            ret()
            return
        if ah == 0x4A:
            ret(ax_=bx)
            return
        if ah in (0x56, 0x57):
            ret(ax_=0)
            return
        # ---- 未实现服务: 记录并继续 (同一 VM 两侧一致, 报告里如实列出)
        if ah not in self.unimplemented:
            self.unimplemented.append(ah)
        ret(ax_=0)

    def _emit_stdout(self, data: bytes) -> None:
        self.console_out.extend(data)
        if self.stdout_file is not None:
            d = self.files.setdefault(self.stdout_file, bytearray())
            d.extend(data)
        else:
            self.out.extend(data)

    def _read_stdin_byte(self) -> int:
        if self.stdin_pos < len(self.stdin_data):
            b = self.stdin_data[self.stdin_pos]
            self.stdin_pos += 1
            return b
        return 0x0D

    # ------------------------------------------------------------ 执行
    def run(self, exe_path: str | Path, max_insn: int = 2_000_000,
            cmdline: str = "prog.exe > out.txt") -> dict:
        if not _HAS_UC:
            raise RuntimeError("unicorn 未安装: pip install unicorn")
        parsed = parse_cmdline(cmdline)
        if parsed["stdin_file"]:
            self.stdin_data = bytes(self.files.get(parsed["stdin_file"], b""))
            self.stdin_pos = 0
        if parsed["stdout_file"]:
            self.stdout_file = parsed["stdout_file"]
            if parsed["append"]:
                self.files.setdefault(self.stdout_file, bytearray())
            else:
                self.files[self.stdout_file] = bytearray()
        data = Path(exe_path).read_bytes()
        mu = Uc(UC_ARCH_X86, UC_MODE_16)
        mu.mem_map(0, 0x100000)
        self.mu = mu
        info = self._load_mz(data, parsed["args_tail"] + "\r")

        def hook_code(uc, addr, size, ud):
            self.insn_count += 1

        def hook_mem(uc, access, addr, size, value, ud):
            if access == UC_MEM_WRITE and addr < LOW_MEM_LIMIT and len(self.low_writes) < 16:
                self.low_writes.append({"addr": addr, "size": size, "value": value})

        def hook_intr(uc, intno, ud):
            if intno == 0x21:
                self._handle_21(uc)
            elif intno == 0x20:
                self.exit = 0
                self.done = "exit20"
                uc.emu_stop()
            else:
                self.done = f"int{intno:02x}"
                uc.emu_stop()

        mu.hook_add(UC_HOOK_CODE, hook_code)
        mu.hook_add(UC_HOOK_MEM_WRITE, hook_mem)
        mu.hook_add(UC_HOOK_INTR, hook_intr)
        for reg, val in ((UC_X86_REG_CS, info["cs"]), (UC_X86_REG_IP, info["ip"]),
                         (UC_X86_REG_SS, info["ss"]), (UC_X86_REG_SP, info["sp"]),
                         (UC_X86_REG_DS, PSP_SEG), (UC_X86_REG_ES, PSP_SEG)):
            mu.reg_write(reg, val)
        try:
            mu.emu_start(info["cs"] * 16 + info["ip"], 0, count=max_insn)
            if self.done is None:
                self.done = "limit"
        except UcError as e:
            self.error = str(e)
            self.done = self.done or "cpu_error"

        out_bytes = bytes(self.files.get(self.stdout_file, b"")) \
            if self.stdout_file is not None else bytes(self.out)
        return {
            "engine": "dos_vm",
            "done": self.done,
            "exit": self.exit,
            "error": self.error,
            "out_bytes": out_bytes,
            "out_sha256": hashlib.sha256(out_bytes).hexdigest(),
            "out_len": len(out_bytes),
            "console_out": bytes(self.console_out),
            "stderr": bytes(self.err),
            "files": {k: bytes(v) for k, v in self.files.items()},
            "stdout_file": self.stdout_file,
            "insn_count": self.insn_count,
            "intr_count": len(self.intrs),
            "intrs": self.intrs[:200],
            "unimplemented": list(self.unimplemented),
            "low_writes": list(self.low_writes),
            "cmdline": cmdline,
            "args_tail": parsed["args_tail"],
            "max_insn": max_insn,
        }


def run_dos(exe_path: str | Path, cmdline: str = "prog.exe > out.txt",
            input_files: dict[str, bytes] | None = None,
            max_insn: int = 2_000_000,
            max_intrs: int = 500_000) -> dict:
    """便捷入口: 在全新 DOS VM 中执行 exe, 支持命令行/重定向/输入文件."""
    vm = DosVM(files=input_files, max_intrs=max_intrs)
    return vm.run(exe_path, max_insn=max_insn, cmdline=cmdline)


def _decode_escapes(s: str) -> bytes:
    return (s.replace("\\r", "\r").replace("\\n", "\n")
            .replace("\\t", "\t").replace("\\\\", "\\").encode("latin-1"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="进程内 16 位 DOS 虚拟机 (unicorn)")
    ap.add_argument("exe")
    ap.add_argument("--cmdline", default="prog.exe > out.txt")
    ap.add_argument("--input", action="append", default=[],
                    metavar="NAME=TEXT", help="虚拟 C: 盘输入文件, 支持 \\r \\n 转义")
    ap.add_argument("--max-insn", type=int, default=2_000_000)
    ap.add_argument("--out-file", help="把 out 字节写入该本地文件")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    files: dict[str, bytes] = {}
    for item in a.input:
        name, _, val = item.partition("=")
        files[name] = _decode_escapes(val)
    r = run_dos(a.exe, cmdline=a.cmdline, input_files=files, max_insn=a.max_insn)
    if a.out_file:
        Path(a.out_file).write_bytes(r["out_bytes"])
    if a.json:
        drop = ("intrs", "files", "out_bytes", "console_out", "stderr")
        slim = {k: v for k, v in r.items() if k not in drop}
        slim["out_preview"] = r["out_bytes"][:200].decode("latin-1", "replace")
        print(json.dumps(slim, ensure_ascii=False, indent=2))
    else:
        print(f"done={r['done']} exit={r['exit']} out_len={r['out_len']} "
              f"sha256={r['out_sha256'][:16]} insn={r['insn_count']} "
              f"intrs={r['intr_count']} unimplemented={r['unimplemented']}")
        print(r["out_bytes"][:400].decode("latin-1", "replace"))
    ok = r["done"] in EXIT_DONE and not r["low_writes"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
