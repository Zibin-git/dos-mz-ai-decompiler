"""G34: 轻量 x86-16 机器码寄存器数据流 (capstone).

给伪代码恢复「寄存器级语义」用的通用机器码证据层:
  * `ImageFlow.reg_values_at(entry_off)` 返回函数内每个 call / int21 指令点
    之前各 16 位寄存器的抽象值;
  * `ImageFlow.preserves(callee_off, reg)` 判定被调函数是否保留某寄存器
    (推不出 / 有未知出口时保守返回 False).

抽象值:
  ("c", n)       常量
  ("s", k, part) 函数入口 ABI 槽 k 的参数 (part: "w"/"l"/"h")
  ("u",)         未知
  ("p",)         探针 (仅 preserves 检查用, 唯一常量)
"""
from __future__ import annotations

import struct
from pathlib import Path

try:
    import capstone
    from capstone import Cs, CS_ARCH_X86, CS_MODE_16
    from capstone.x86 import (
        X86_OP_REG, X86_OP_IMM, X86_OP_MEM,
        X86_REG_AX, X86_REG_AL, X86_REG_AH,
        X86_REG_BX, X86_REG_BL, X86_REG_BH,
        X86_REG_CX, X86_REG_CL, X86_REG_CH,
        X86_REG_DX, X86_REG_DL, X86_REG_DH,
        X86_REG_SI, X86_REG_DI, X86_REG_BP, X86_REG_SP,
        X86_REG_DS, X86_REG_ES, X86_REG_SS, X86_REG_CS,
    )
    _HAVE_CAPSTONE = True
except Exception:                                    # pragma: no cover
    _HAVE_CAPSTONE = False

UNK = ("u",)
PROBE = ("p",)

_PARENT = {}
if _HAVE_CAPSTONE:
    for _p, _subs in {
        "AX": [(X86_REG_AX, "w"), (X86_REG_AL, "l"), (X86_REG_AH, "h")],
        "BX": [(X86_REG_BX, "w"), (X86_REG_BL, "l"), (X86_REG_BH, "h")],
        "CX": [(X86_REG_CX, "w"), (X86_REG_CL, "l"), (X86_REG_CH, "h")],
        "DX": [(X86_REG_DX, "w"), (X86_REG_DL, "l"), (X86_REG_DH, "h")],
        "SI": [(X86_REG_SI, "w")],
        "DI": [(X86_REG_DI, "w")],
        "BP": [(X86_REG_BP, "w")],
        "SP": [(X86_REG_SP, "w")],
        "DS": [(X86_REG_DS, "w")],
        "ES": [(X86_REG_ES, "w")],
        "SS": [(X86_REG_SS, "w")],
        "CS": [(X86_REG_CS, "w")],
    }.items():
        for _rid, _part in _subs:
            _PARENT[_rid] = (_p, _part)

_SLOT_OF = {"AX": 0, "DX": 1, "BX": 2, "CX": 3}
_GPRS = ("AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP")

_ALU_BIN = {
    "add": lambda a, b: (a + b) & 0xFFFF,
    "sub": lambda a, b: (a - b) & 0xFFFF,
    "and": lambda a, b: a & b,
    "or": lambda a, b: a | b,
    "xor": lambda a, b: a ^ b,
    "adc": lambda a, b: a,          # 忽略进位, 保守当未知
    "sbb": lambda a, b: a,
    "shl": lambda a, b: (a << b) & 0xFFFF if 0 <= b < 16 else a,
    "sal": lambda a, b: (a << b) & 0xFFFF if 0 <= b < 16 else a,
    "shr": lambda a, b: (a >> b) & 0xFFFF if 0 <= b < 16 else a,
    "sar": lambda a, b: a,
}


def _merge(a, b):
    if a == b:
        return a
    if a[0] == "b" or b[0] == "b":
        la = _byte_of(a, "l")
        ha = _byte_of(a, "h")
        lb = _byte_of(b, "l")
        hb = _byte_of(b, "h")
        lo = _merge(la, lb)
        hi = _merge(ha, hb)
        return _pack(lo, hi)
    return UNK


def _pack(lo, hi):
    if lo[0] == "c" and hi[0] == "c":
        return ("c", (lo[1] & 0xFF) | ((hi[1] & 0xFF) << 8))
    if lo[0] == "s" and hi[0] == "s" and lo[1] == hi[1] \
            and lo[2] == "l" and hi[2] == "h":
        return ("s", lo[1], "w")
    if lo[0] == "u" and hi[0] == "u":
        return UNK
    return ("b", lo, hi)


def _byte_of(v, part: str):
    """从 16 位抽象值取低/高字节 (byte 值域: c/s/u/p)."""
    if v[0] == "c":
        return ("c", (v[1] & 0xFF) if part == "l" else ((v[1] >> 8) & 0xFF))
    if v[0] == "s":
        if v[2] == "w":
            return ("s", v[1], part)
        return v if v[2] == part else UNK
    if v[0] == "b":
        return v[1] if part == "l" else v[2]
    if v[0] == "p":
        return v
    return UNK


def _read_reg(regs: dict, rid: int):
    pm = _PARENT.get(rid)
    if pm is None:
        return UNK
    name, part = pm
    v = regs.get(name, UNK)
    if part == "w":
        if v[0] == "b":
            return _pack(v[1], v[2])
        return v
    return _byte_of(v, part)


def _write_reg(regs: dict, rid: int, val):
    pm = _PARENT.get(rid)
    if pm is None:
        return
    name, part = pm
    if part == "w":
        regs[name] = val
        return
    # 8 位目标: val 是「字节值」(来自 _read_reg 的字节读 / 立即数 / ALU 结果)
    bval = val
    if bval[0] == "c":
        bval = ("c", bval[1] & 0xFF)
    elif bval[0] == "s" and bval[2] == "w":
        bval = ("s", bval[1], part)
    old = regs.get(name, UNK)
    if part == "l":
        regs[name] = _pack(bval, _byte_of(old, "h"))
    else:
        regs[name] = _pack(_byte_of(old, "l"), bval)


def _entry_state(probe_reg: str | None = None):
    r = {}
    for name in _GPRS:
        slot = _SLOT_OF.get(name)
        r[name] = ("s", slot, "w") if slot is not None else UNK
    if probe_reg and probe_reg in r:
        r[probe_reg] = PROBE
    return {"r": r, "st": (), "bp_len": None}


def _clone(st):
    return {"r": dict(st["r"]), "st": st["st"],
            "bp_len": st["bp_len"]}


def _merge_state(a, b):
    if a is None:
        return _clone(b)
    if b is None:
        return _clone(a)
    out = {"r": {}, "st": None, "bp_len": None}
    for name in _GPRS:
        out["r"][name] = _merge(a["r"].get(name, UNK), b["r"].get(name, UNK))
    out["bp_len"] = a["bp_len"] if a["bp_len"] == b["bp_len"] else None
    sa, sb = a["st"], b["st"]
    if sa is not None and sb is not None and len(sa) == len(sb):
        out["st"] = tuple(_merge(x, y) for x, y in zip(sa, sb))
    else:
        out["st"] = None
    return out


def _state_eq(a, b) -> bool:
    return (a["r"] == b["r"] and a["st"] == b["st"]
            and a["bp_len"] == b["bp_len"])


def read_mz_image(path: str | Path) -> bytes:
    """读 MZ 可执行文件的装载镜像 (不含头部)."""
    raw = Path(path).read_bytes()
    if len(raw) < 0x40 or raw[:2] != b"MZ":
        raise ValueError("not an MZ executable")
    hdr_par = struct.unpack_from("<H", raw, 8)[0]
    off = hdr_par * 16
    if off <= 0 or off >= len(raw):
        off = 0x20
    return raw[off:]


class ImageFlow:
    """对 MZ 装载镜像做函数级寄存器抽象解释 (按需分析 + 缓存)."""

    def __init__(self, exe_path: str | Path, max_steps: int = 6000,
                 known_entries: set[int] | None = None):
        if not _HAVE_CAPSTONE:
            raise RuntimeError("capstone not available")
        self.img = read_mz_image(exe_path)
        self.md = Cs(CS_ARCH_X86, CS_MODE_16)
        self.md.detail = True
        self.max_steps = max_steps
        # 已知函数入口 (相对装载镜像的偏移): 函数末尾 `jmp <入口>` 是编译器
        # 生成的尾调用, Ghidra 常写成普通函数调用但不留 CALL 指令记录.
        self.known_entries = set(known_entries or ())
        self._dec = {}
        self._analysis = {}
        self._preserve = {}
        self._preserving = set()

    # ---- 指令解码 ----
    def _decode(self, off: int):
        if off in self._dec:
            return self._dec[off]
        res = None
        if 0 <= off < len(self.img):
            chunk = self.img[off:off + 16]
            for ins in self.md.disasm(chunk, off, count=1):
                res = ins
                break
        self._dec[off] = res
        return res

    # ---- 主分析 ----
    def analyze(self, entry_off: int, probe_reg: str | None = None) -> dict:
        """从 entry_off 做抽象解释.

        返回 {"sites": {addr: regs_before}, "int21": [(addr, regs_before)],
              "tails": {addr: target_off}, "exits": [regs_at_ret],
              "unknown_exit": bool, "steps": int}
        """
        key = (entry_off, probe_reg)
        if key in self._analysis:
            return self._analysis[key]
        res = self._analyze(entry_off, probe_reg)
        self._analysis[key] = res
        return res

    def _analyze(self, entry_off: int, probe_reg: str | None) -> dict:
        entry = _entry_state(probe_reg)
        states = {entry_off: entry}
        work = [entry_off]
        sites: dict[int, dict] = {}
        stack_sites: dict[int, list] = {}
        tails: dict[int, int] = {}
        int21: list[tuple[int, dict]] = []
        exits: list[dict] = []
        unknown_exit = False
        steps = 0
        seen_edges: set[tuple[int, int]] = set()
        while work:
            addr = work.pop()
            if steps > self.max_steps:
                unknown_exit = True
                break
            steps += 1
            st = states.get(addr)
            if st is None:
                continue
            # 同地址重复访问时, 只把"新状态"合并后重跑一次
            ins = self._decode(addr)
            if ins is None:
                unknown_exit = True
                continue
            nxt = addr + ins.size
            mn = ins.mnemonic.lower()
            ops = ins.operands
            cur = st
            nstate = _clone(cur)

            def push_state(target, s, src_addr):
                if not (0 <= target < len(self.img)):
                    return False
                nonlocal unknown_exit
                if target in states:
                    merged = _merge_state(states[target], s)
                    if not _state_eq(merged, states[target]):
                        states[target] = merged
                        work.append(target)
                else:
                    states[target] = _clone(s)
                    work.append(target)
                return True

            if mn == "mov":
                if len(ops) == 2:
                    d, s = ops
                    if d.type == X86_OP_REG and s.type == X86_OP_REG:
                        # 栈帧 bookkeeping
                        dn = _PARENT.get(d.reg, (None, None))
                        sn = _PARENT.get(s.reg, (None, None))
                        if dn == ("SP", "w") and sn == ("BP", "w"):
                            if nstate["st"] is not None and nstate["bp_len"] is not None:
                                nstate["st"] = nstate["st"][:nstate["bp_len"]]
                            else:
                                nstate["st"] = None
                            _write_reg(nstate["r"], d.reg, UNK)
                        elif dn == ("BP", "w") and sn == ("SP", "w"):
                            nstate["bp_len"] = (len(nstate["st"])
                                                if nstate["st"] is not None else None)
                            _write_reg(nstate["r"], d.reg, UNK)
                        elif dn[1] == "w":
                            _write_reg(nstate["r"], d.reg, _read_reg(nstate["r"], s.reg))
                        else:
                            # 8 位寄存器: 读取低/高字节值
                            _write_reg(nstate["r"], d.reg, _read_reg(nstate["r"], s.reg))
                    elif d.type == X86_OP_REG and s.type == X86_OP_IMM:
                        _write_reg(nstate["r"], d.reg, ("c", s.imm & 0xFFFF))
                    elif d.type == X86_OP_REG:
                        _write_reg(nstate["r"], d.reg, UNK)
                push_state(nxt, nstate, addr)
                continue

            if mn in ("xor", "sub") and len(ops) == 2 \
                    and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
                    and ops[0].reg == ops[1].reg:
                _write_reg(nstate["r"], ops[0].reg, ("c", 0))
                push_state(nxt, nstate, addr)
                continue

            if mn in _ALU_BIN and len(ops) >= 1 and ops[0].type == X86_OP_REG:
                d = ops[0]
                if len(ops) == 2 and ops[1].type == X86_OP_IMM:
                    a = _read_reg(nstate["r"], d.reg)
                    b = ops[1].imm & 0xFFFF
                    if a[0] == "c":
                        _write_reg(nstate["r"], d.reg, ("c", _ALU_BIN[mn](a[1], b)))
                    else:
                        _write_reg(nstate["r"], d.reg, UNK)
                else:
                    _write_reg(nstate["r"], d.reg, UNK)
                push_state(nxt, nstate, addr)
                continue

            if mn in ("inc", "dec") and len(ops) == 1 and ops[0].type == X86_OP_REG:
                a = _read_reg(nstate["r"], ops[0].reg)
                if a[0] == "c":
                    v = (a[1] + (1 if mn == "inc" else -1)) & 0xFFFF
                    _write_reg(nstate["r"], ops[0].reg, ("c", v))
                else:
                    _write_reg(nstate["r"], ops[0].reg, UNK)
                push_state(nxt, nstate, addr)
                continue

            if mn == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG:
                _write_reg(nstate["r"], ops[0].reg, UNK)
                push_state(nxt, nstate, addr)
                continue

            if mn == "push":
                val = UNK
                if len(ops) == 1:
                    if ops[0].type == X86_OP_REG:
                        val = _read_reg(nstate["r"], ops[0].reg)
                    elif ops[0].type == X86_OP_IMM:
                        val = ("c", ops[0].imm & 0xFFFF)
                if nstate["st"] is not None:
                    nstate["st"] = nstate["st"] + (val,)
                push_state(nxt, nstate, addr)
                continue

            if mn == "pop" and len(ops) == 1 and ops[0].type == X86_OP_REG:
                if nstate["st"]:
                    val = nstate["st"][-1]
                    nstate["st"] = nstate["st"][:-1]
                else:
                    val = UNK
                _write_reg(nstate["r"], ops[0].reg, val)
                push_state(nxt, nstate, addr)
                continue

            if mn == "xchg" and len(ops) == 2 and ops[0].type == X86_OP_REG \
                    and ops[1].type == X86_OP_REG:
                a = _read_reg(nstate["r"], ops[0].reg)
                b = _read_reg(nstate["r"], ops[1].reg)
                _write_reg(nstate["r"], ops[0].reg, b)
                _write_reg(nstate["r"], ops[1].reg, a)
                push_state(nxt, nstate, addr)
                continue

            if mn == "call":
                target = None
                if len(ops) == 1 and ops[0].type == X86_OP_IMM:
                    target = ops[0].imm
                # 记录调用点寄存器状态 (执行 call 前)
                sites[addr] = dict(cur["r"])
                # G41: 同时记录 call 前的抽象栈顶若干项 (push 的实参).
                # 栈顶最后压入的对应 callee 的第一个栈参数.
                if cur["st"] is not None:
                    stack_sites[addr] = list(cur["st"][-8:])
                # 调用效果: AX 必变 (返回值); 其它寄存器按被调函数保留性决定
                nstate["r"]["AX"] = UNK
                if target is not None and 0 <= target < len(self.img):
                    for reg in ("DX", "BX", "CX", "SI", "DI"):
                        if not self.preserves(target, reg):
                            nstate["r"][reg] = UNK
                else:
                    for reg in ("DX", "BX", "CX", "SI", "DI"):
                        nstate["r"][reg] = UNK
                push_state(nxt, nstate, addr)
                continue

            if mn == "lcall":
                sites[addr] = dict(cur["r"])
                for reg in ("AX", "DX", "BX", "CX", "SI", "DI"):
                    nstate["r"][reg] = UNK
                push_state(nxt, nstate, addr)
                continue

            if mn == "int":
                if len(ops) == 1 and ops[0].type == X86_OP_IMM and ops[0].imm == 0x21:
                    int21.append((addr, dict(cur["r"])))
                    nstate["r"]["AX"] = UNK
                else:
                    for reg in ("AX", "DX", "BX", "CX", "SI", "DI"):
                        nstate["r"][reg] = UNK
                push_state(nxt, nstate, addr)
                continue

            if mn in ("cwd", "cdq"):
                nstate["r"]["DX"] = UNK
                push_state(nxt, nstate, addr)
                continue
            if mn in ("cbw", "cwde"):
                nstate["r"]["DX"] = UNK
                push_state(nxt, nstate, addr)
                continue

            if mn.startswith("ret"):
                exits.append(dict(cur["r"]))
                continue

            if mn == "jmp":
                if len(ops) == 1 and ops[0].type == X86_OP_IMM:
                    if ops[0].imm in self.known_entries:
                        # 尾调用: 寄存器仍是实参, 记站点供实参恢复使用
                        sites[addr] = dict(cur["r"])
                        tails[addr] = ops[0].imm
                    push_state(ops[0].imm, nstate, addr)
                else:
                    unknown_exit = True
                continue

            if mn.startswith("j") or mn in ("loop", "loope", "loopne", "jcxz"):
                if len(ops) == 1 and ops[0].type == X86_OP_IMM:
                    push_state(ops[0].imm, nstate, addr)
                else:
                    unknown_exit = True
                push_state(nxt, nstate, addr)
                continue

            # 其余指令: 不改抽象寄存器值, 顺序执行
            push_state(nxt, nstate, addr)
            continue

        # 去重: 同一地址可能被多次弹出 / 同一 int21 指令可经多条路径到达
        seen21 = set()
        uniq21 = []
        for a, regs in int21:
            if a in seen21:
                continue
            seen21.add(a)
            uniq21.append((a, regs))
        return {"sites": sites, "stack_sites": stack_sites, "int21": uniq21,
                "tails": tails, "exits": exits,
                "unknown_exit": unknown_exit, "steps": steps}

    # ---- 被调函数是否保留寄存器 ----
    def preserves(self, callee_off: int, reg: str) -> bool:
        key = (callee_off, reg)
        if key in self._preserve:
            return self._preserve[key]
        if key in self._preserving:
            return True                                # 递归假设成立
        if not (0 <= callee_off < len(self.img)):
            return False
        self._preserving.add(key)
        try:
            r = self.analyze(callee_off, probe_reg=reg)
            ok = (not r["unknown_exit"] and bool(r["exits"])
                  and all(ex.get(reg) == PROBE for ex in r["exits"]))
        finally:
            self._preserving.discard(key)
        self._preserve[key] = ok
        return ok

    def regs_at_call(self, entry_off: int, call_off: int) -> dict | None:
        r = self.analyze(entry_off)
        return r["sites"].get(call_off)

    def regs_at_int21(self, entry_off: int, ordinal: int) -> dict | None:
        r = self.analyze(entry_off)
        lst = r["int21"]
        if 0 <= ordinal < len(lst):
            return lst[ordinal][1]
        return None
