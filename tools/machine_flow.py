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

G48 可选符号段模式 (seg_mode=True, 仅由 rewrite_int21_args 显式启用):
  ("sym", name)  运行时段寄存器符号 (psp_seg / dgroup_seg)
  ("lin", c, ((name, coef), ...))  线性组合 c + Σ coef*sym (mod 0x10000)
  ("lb", v) / ("hb", v)            16 位线性值的低/高字节

G53 段模式符号内存/算术扩展:
  ("g", disp, size)  DGROUP 直接位移内存读取 (在 recon 中映射为 *(T*)disp)
  ("shr", v, n)      逻辑右移表达式
  lin 的项可为 ("seg", name) / ("g", disp, size) / ("slot", k) / ("shr", v, n)
  段模式额外: DS/ES 入口=psp_seg, SP=原 MZ 头 e_sp; 写段寄存器时把原始
  DGROUP 基址常量 (dseg_para) 归一为 dgroup_seg; 跟踪 ES/DS 寻址的
  直接位移内存读写 (如 es:[76ee] 保存 PSP 段), 使启动代码的段基址算术
  能被还原成 psp_seg/dgroup_seg 表达式.

P0-1 精度扩展:
  ("and", v, mask)       位掩码符号 (如 `and bl,0xf`)
  ("lb", v) / ("hb", v)  任意符号值的字节投影
  state["cc"]            最近一次 cmp/test 的常量条件, 供 jcc 静态剪枝
  trace_edges            实测分支边 (branch_off, target_off), 供符号条件消歧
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

# 会改写 FLAGS 的指令 (cmp/test 单独记录条件, 其余一律清空 cc)
_FLAGS_MOD = {
    "add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec", "neg",
    "shl", "sal", "shr", "sar", "rol", "ror", "rcl", "rcr", "mul", "imul",
    "div", "idiv", "daa", "das", "aaa", "aas", "aam", "aad",
    "stc", "clc", "cmc", "std", "cld", "cmp", "test",
}


def _merge(a, b):
    if a == b:
        return a
    if a == UNK:
        return b
    if b == UNK:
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
    if v[0] in ("sym", "lin", "g", "shr", "shl"):
        return ("lb", v) if part == "l" else ("hb", v)
    if v[0] == "w":
        return v[1] if part == "l" else v[2]
    return UNK


def _sym(name: str):
    return ("sym", name)


def _lin_of(v):
    """抽象值 -> (const, {term: coef}) 或 None (term 为可哈希结构化项)."""
    if v is None:
        return None
    if v[0] == "c":
        return (v[1] & 0xFFFF, {})
    if v[0] == "sym":
        return (0, {("seg", v[1]): 1})
    if v[0] == "g":
        return (0, {("g", v[1], v[2]): 1})
    if v[0] == "s" and v[2] == "w":
        return (0, {("slot", v[1]): 1})
    if v[0] in ("shr", "shl"):
        return (0, {(v[0], v[1], v[2]): 1})
    if v[0] == "lin":
        return (v[1] & 0xFFFF, {k: (coef % 0x10000) for k, coef in v[2]})
    # P0-1: 字节投影 / 位掩码也是可追踪的符号项. 只在内层可规约为
    # 单个系数 +1 的项时保留, 避免把二元表达式误当成一个原子.
    if v[0] == "b" and len(v) >= 3 and v[2] == ("c", 0):
        return _lin_of(v[1])
    if v[0] in ("lb", "hb", "and"):
        inner = _lin_of(v[1])
        if inner is not None and len(inner[1]) == 1:
            k, coef = next(iter(inner[1].items()))
            if coef == 1:
                term = (v[0], k) if v[0] in ("lb", "hb") else ("and", k, v[2])
                return (0, {term: 1})
    return None


def _lin_val(c: int, terms: dict):
    terms = {k: (v % 0x10000) for k, v in terms.items() if v % 0x10000}
    c &= 0xFFFF
    if not terms:
        return ("c", c)
    norm = []
    for k, v in sorted(terms.items()):
        norm.append((k, v - 0x10000 if v > 0x7FFF else v))
    if len(norm) == 1 and c == 0 and norm[0][1] == 1:
        return ("sym", norm[0][0])
    return ("lin", c, tuple(norm))


def _val_score(v) -> int:
    if not v:
        return 0
    k = v[0]
    if k == "u" or k == "p":
        return 0
    if k == "c":
        return 1
    if k == "b" and len(v) >= 3:
        return _val_score(v[1]) + _val_score(v[2])
    if k in ("lb", "hb", "and"):
        return _val_score(v[1])
    if k in ("s", "sym", "g"):
        return 3
    if k == "lin":
        # 含依赖入口参数的项 (slot/shr) 比纯常量路径更能代表真实实参
        rich = sum(3 for term, _ in v[2]
                   if isinstance(term, tuple)
                   and term[0] in ("shr", "shl", "slot", "lb", "hb", "and"))
        return 4 + rich
    if k in ("shr", "shl"):
        lo = _lin_of(v[1])
        return 4 + (1 if lo and any(
            isinstance(t, tuple) and t[0] in ("shr", "shl", "slot")
            for t in lo[1]) else 0)
    return 1


def _state_score(regs: dict) -> int:
    """站点寄存器状态的信息量评分 (用于多路径去重时保留更完整的一条)."""
    return sum(_val_score(regs.get(k))
               for k in ("AX", "DX", "BX", "CX"))


def _is_seg_name(name: str | None) -> bool:
    return name in ("DS", "ES", "SS", "CS")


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


def _entry_state(probe_reg: str | None = None, seg_mode: bool = False,
                 init_sp: int | None = None):
    r = {}
    for name in _GPRS:
        slot = _SLOT_OF.get(name)
        r[name] = ("s", slot, "w") if slot is not None else UNK
    if seg_mode:
        # DOS 入口: DS=ES=PSP; 栈指针取 MZ 头 e_sp (原程序启动代码据此算新栈顶)
        r["DS"] = _sym("psp_seg")
        r["ES"] = _sym("psp_seg")
        # G53: 影子构建启动时把 DS=ES=SS=DGROUP (见 emit_shadow_asm);
        # 原始代码里 `mov ax,ss; sub ax,[0x76ee]` 这类堆顶算术才能与
        # recon 的 dgroup_seg 对齐.
        r["SS"] = _sym("dgroup_seg")
        if init_sp is not None:
            r["SP"] = ("c", init_sp & 0xFFFF)
    if probe_reg and probe_reg in r:
        r[probe_reg] = PROBE
    return {"r": r, "st": (), "bp_len": None, "cc": None, "mem": {}}


def _clone(st):
    return {"r": dict(st["r"]), "st": st["st"],
            "bp_len": st["bp_len"], "cc": st.get("cc"),
            "mem": dict(st.get("mem") or {})}


def _merge_state(a, b):
    if a is None:
        return _clone(b)
    if b is None:
        return _clone(a)
    out = {"r": {}, "st": None, "bp_len": None, "cc": None, "mem": {}}
    out["cc"] = a.get("cc") if a.get("cc") == b.get("cc") else None
    ma, mb = a.get("mem") or {}, b.get("mem") or {}
    for k in set(ma) & set(mb):
        if ma[k] == mb[k]:
            out["mem"][k] = ma[k]
    for name in _GPRS:
        out["r"][name] = _merge(a["r"].get(name, UNK), b["r"].get(name, UNK))
    for name in ("DS", "ES", "SS", "CS"):
        va, vb = a["r"].get(name), b["r"].get(name)
        if va is not None or vb is not None:
            out["r"][name] = _merge(va if va is not None else UNK,
                                    vb if vb is not None else UNK)
    out["bp_len"] = a["bp_len"] if a["bp_len"] == b["bp_len"] else None
    sa, sb = a["st"], b["st"]
    if sa is not None and sb is not None and len(sa) == len(sb):
        out["st"] = tuple(_merge(x, y) for x, y in zip(sa, sb))
    else:
        out["st"] = None
    return out


def _state_eq(a, b) -> bool:
    return (a["r"] == b["r"] and a["st"] == b["st"]
            and a["bp_len"] == b["bp_len"]
            and a.get("cc") == b.get("cc")
            and (a.get("mem") or {}) == (b.get("mem") or {}))


def _cond_true(mn: str, cc) -> bool | None:
    """P0-1: 静态可判的条件跳转求值 (仅当比较双方都是常量).

    cc 形如 ("cmp", lhs, rhs, size) 或 ("test", lhs, rhs, size),
    其中 lhs/rhs 为抽象值. 无法判定时返回 None (由调用方保守探索双路).
    """
    if not cc or cc[0] not in ("cmp", "test"):
        return None
    op, a, b, size = cc
    if a[0] != "c" or b[0] != "c":
        return None
    av, bv = a[1] & 0xFFFF, b[1] & 0xFFFF
    signed = mn in ("jg", "jnle", "jge", "jnl", "jl", "jnge", "jle", "jng")
    if signed and size == 1:
        # 8 位有符号比较需按字节符号扩展, 抽象层未保留符号性 -> 不猜测
        return None
    if op == "test":
        res = av & bv
        zf = res == 0
        cf = False
        sf = bool((res >> (8 * size - 1)) & 1)
        of = False
    else:
        diff = (av - bv) & 0xFFFF
        zf = av == bv
        cf = av < bv
        sf = bool((diff >> (8 * size - 1)) & 1)
        of = bool(((av ^ bv) & (av ^ diff)) & (1 << (8 * size - 1)))
    if mn in ("je", "jz"):
        return zf
    if mn in ("jne", "jnz"):
        return not zf
    if mn in ("ja", "jnbe"):
        return not cf and not zf
    if mn in ("jae", "jnb", "jnc"):
        return not cf
    if mn in ("jb", "jnae", "jc"):
        return cf
    if mn in ("jbe", "jna"):
        return cf or zf
    if mn in ("jg", "jnle"):
        return not zf and (sf == of)
    if mn in ("jge", "jnl"):
        return sf == of
    if mn in ("jl", "jnge"):
        return sf != of
    if mn in ("jle", "jng"):
        return zf or (sf != of)
    return None


def _cmp_operand(op, regs: dict):
    if op.type == X86_OP_REG:
        return _read_reg(regs, op.reg)
    if op.type == X86_OP_IMM:
        return ("c", op.imm & 0xFFFF)
    return UNK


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


def _norm_mnemonic(text: str) -> str:
    """规范化 capstone 助记符: 去掉指令前缀, 只留真正的 opcode.

    capstone 对带前缀的指令会把前缀拼进 mnemonic (实测 16 位 edit 里
    `3e e8 ..` → ``notrack call``, ``f3 a5`` → ``rep movsw``). 下游用
    ``mn == "call"`` / ``mn.startswith("j")`` 判断控制流; 若不去前缀,
    带 ``notrack``/``rep``/``lock`` 的 CALL/JMP/INT 会被漏判 → 调用点丢失
    实参 (G50: f_4225 的 ``notrack call f_42f0`` 因此没补上 3 个形参,
    拖累 f_42f0 被 mark_loose 降级, f_4211 分配循环空转). 前缀词表用通用
    x86 前缀, 不针对任何样本.
    """
    s = (text or "").strip().lower()
    prefixes = ("notrack ", "repne ", "repe ", "rep ", "lock ", "bnd ")
    changed = True
    while changed:
        changed = False
        for p in prefixes:
            if s.startswith(p):
                s = s[len(p):]
                changed = True
    return s


class ImageFlow:
    """对 MZ 装载镜像做函数级寄存器抽象解释 (按需分析 + 缓存)."""

    def __init__(self, exe_path: str | Path, max_steps: int = 6000,
                 known_entries: set[int] | None = None,
                 seg_mode: bool = False, dseg_para: int | None = None,
                 trace_edges: set[tuple[int, int]] | None = None):
        if not _HAVE_CAPSTONE:
            raise RuntimeError("capstone not available")
        self.img = read_mz_image(exe_path)
        self.seg_mode = bool(seg_mode)
        self.dseg_para = dseg_para
        # P0-1: 动态 trace 证明过的分支边 (branch_off, target_off).
        # 静态抽象无法判定符号比较时, 用实测路径消歧, 避免合并点把
        # 未走的分支选为代表状态; 未提供时保持保守双路探索.
        self.trace_edges = set(trace_edges or ())
        try:
            raw = Path(exe_path).read_bytes()
            self.hdr_sp = struct.unpack_from("<H", raw, 0x10)[0]
            self.hdr_ss = struct.unpack_from("<H", raw, 0x0E)[0]
        except (OSError, struct.error, IndexError):
            self.hdr_sp = None
            self.hdr_ss = None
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
        entry = _entry_state(probe_reg, seg_mode=self.seg_mode,
                             init_sp=self.hdr_sp)
        # G53: 有限路径敏感 (每地址最多 4 个不同状态, 超出再合并).
        # 过早合并会让条件分支上的符号实参退化为 UNK (如 INT21 4A 的
        # BX/AX 参数), 从而丢失真实寄存器实参.
        states: dict[int, list[dict]] = {entry_off: [entry]}
        work: list[tuple[int, dict]] = [(entry_off, entry)]
        sites: dict[int, dict] = {}
        stack_sites: dict[int, list] = {}
        tails: dict[int, int] = {}
        int21: list[tuple[int, dict]] = []
        exits: list[dict] = []
        unknown_exit = False
        steps = 0
        seen_edges: set[tuple[int, int]] = set()
        while work:
            addr, st = work.pop()
            if steps > self.max_steps:
                unknown_exit = True
                break
            steps += 1
            # 同地址重复访问时, 只把"新状态"合并后重跑一次
            ins = self._decode(addr)
            if ins is None:
                unknown_exit = True
                continue
            nxt = addr + ins.size
            mn = _norm_mnemonic(ins.mnemonic)
            ops = ins.operands
            cur = st
            nstate = _clone(cur)
            # P0-1: 维护最近一次常量 cmp/test, 供紧随其后的 jcc 静态剪枝
            if mn in ("cmp", "test") and len(ops) == 2:
                nstate["cc"] = (mn, _cmp_operand(ops[0], nstate["r"]),
                                _cmp_operand(ops[1], nstate["r"]), ops[0].size)
            elif mn in _FLAGS_MOD:
                nstate["cc"] = None

            def push_state(target, s, src_addr):
                if not (0 <= target < len(self.img)):
                    return False
                nonlocal unknown_exit
                hist = states.setdefault(target, [])
                if any(_state_eq(x, s) for x in hist):
                    return True
                if len(hist) < 4:
                    hist.append(_clone(s))
                    work.append((target, _clone(s)))
                else:
                    merged = hist[0]
                    for x in hist[1:]:
                        merged = _merge_state(merged, x)
                    merged = _merge_state(merged, s)
                    if not _state_eq(merged, hist[0]):
                        hist[:] = [merged]
                        work.append((target, _clone(merged)))
                return True

            if mn == "mov":
                if len(ops) == 2:
                    d, s_op = ops
                    if d.type == X86_OP_REG and s_op.type == X86_OP_REG:
                        # 栈帧 bookkeeping
                        dn = _PARENT.get(d.reg, (None, None))
                        sn = _PARENT.get(s_op.reg, (None, None))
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
                            val = _read_reg(nstate["r"], s_op.reg)
                            if (self.seg_mode and _is_seg_name(dn[0])
                                    and self.dseg_para is not None
                                    and val[0] == "c" and val[1] == self.dseg_para):
                                val = _sym("dgroup_seg")
                            _write_reg(nstate["r"], d.reg, val)
                        else:
                            # 8 位寄存器: 读取低/高字节值
                            _write_reg(nstate["r"], d.reg, _read_reg(nstate["r"], s_op.reg))
                    elif d.type == X86_OP_REG and s_op.type == X86_OP_IMM:
                        # G72: DGROUP 段值在镜像里是 MZ 重定位前的常量 (dseg_para);
                        # 运行时会加装载段 delta. 装进通用寄存器的同值立即数同样
                        # 归一为 dgroup_seg 符号, 否则 `mov dx,ds` 前的 `mov ax,0x2259`
                        # 会把片段/实参写成常量 (INT21 前 AL = 段低字节时与原值差 delta).
                        _imm = s_op.imm & 0xFFFF
                        if (self.seg_mode and self.dseg_para is not None
                                and _imm == self.dseg_para):
                            _write_reg(nstate["r"], d.reg, _sym("dgroup_seg"))
                        else:
                            _write_reg(nstate["r"], d.reg, ("c", _imm))
                    elif d.type == X86_OP_REG and s_op.type == X86_OP_MEM:
                        key = self._mem_key(s_op, nstate["r"]) if self.seg_mode else None
                        val = nstate["mem"].get(key) if key is not None else None
                        if val is None:
                            val = self._sym_load(key, s_op.size)
                        _write_reg(nstate["r"], d.reg, val)
                    elif d.type == X86_OP_MEM and s_op.type in (X86_OP_REG, X86_OP_IMM):
                        if self.seg_mode:
                            key = self._mem_key(d, nstate["r"])
                            if key is not None:
                                if s_op.type == X86_OP_IMM:
                                    val = ("c", s_op.imm & 0xFFFF)
                                else:
                                    val = _read_reg(nstate["r"], s_op.reg)
                                    sn = _PARENT.get(s_op.reg, (None, None))
                                    if (_is_seg_name(sn[0]) and self.dseg_para is not None
                                            and val[0] == "c" and val[1] == self.dseg_para):
                                        val = _sym("dgroup_seg")
                                nstate["mem"][key] = val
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

            if (self.seg_mode and mn in ("shr", "shl") and len(ops) == 2
                    and ops[0].type == X86_OP_REG):
                # G53: 把 `shr bx,cl` (cl 为常量) 记成带符号表达式, 使后续
                # `add bx,ax` 能构造出 `(param_1 + 15) >> 4 + ...` 的实参.
                a = _read_reg(nstate["r"], ops[0].reg)
                sh = None
                if ops[1].type == X86_OP_IMM:
                    sh = ops[1].imm & 0xFF
                elif ops[1].type == X86_OP_REG and ops[1].reg == X86_REG_CL:
                    cv = _read_reg(nstate["r"], X86_REG_CL)
                    if cv[0] == "c":
                        sh = cv[1]
                if sh is not None and 0 < sh < 16 and _lin_of(a) is not None:
                    _write_reg(nstate["r"], ops[0].reg, (mn, a, sh))
                    push_state(nxt, nstate, addr)
                    continue

            if mn in _ALU_BIN and len(ops) >= 1 and ops[0].type == X86_OP_REG:
                d = ops[0]
                if len(ops) == 2 and ops[1].type == X86_OP_IMM:
                    a = _read_reg(nstate["r"], d.reg)
                    b = ops[1].imm & 0xFFFF
                    if a[0] == "c":
                        _write_reg(nstate["r"], d.reg, ("c", _ALU_BIN[mn](a[1], b)))
                    elif (self.seg_mode and mn in ("add", "sub")
                          and _lin_of(a) is not None):
                        lc, lt = _lin_of(a)
                        sign = 1 if mn == "add" else -1
                        _write_reg(nstate["r"], d.reg,
                                   _lin_val(lc + sign * b, lt))
                    elif self.seg_mode and mn == "and":
                        # P0-1: `and bl,0xf` 这类掩码不可丢弃, 否则后续
                        # `sub dx,bx` 会退化为 UNK (堆顶对齐算术丢失).
                        la = _lin_of(a)
                        if la is not None and len(la[1]) == 1 \
                                and next(iter(la[1].values())) == 1:
                            _write_reg(nstate["r"], d.reg, ("and", a, b))
                        else:
                            _write_reg(nstate["r"], d.reg, UNK)
                    else:
                        _write_reg(nstate["r"], d.reg, UNK)
                elif (self.seg_mode and mn in ("add", "sub")
                      and len(ops) == 2 and ops[1].type in (X86_OP_REG, X86_OP_MEM)):
                    if ops[1].type == X86_OP_REG:
                        bv = _read_reg(nstate["r"], ops[1].reg)
                    else:
                        key = self._mem_key(ops[1], nstate["r"])
                        bv = nstate["mem"].get(key) if key is not None else None
                        if bv is None:
                            bv = self._sym_load(key, ops[1].size)
                    la = _lin_of(_read_reg(nstate["r"], d.reg))
                    lb = _lin_of(bv)
                    if la is not None and lb is not None:
                        sign = 1 if mn == "add" else -1
                        c = (la[0] + sign * lb[0]) & 0xFFFF
                        terms = dict(la[1])
                        for k, v in lb[1].items():
                            terms[k] = terms.get(k, 0) + sign * v
                        _write_reg(nstate["r"], d.reg, _lin_val(c, terms))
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
                    target = ops[0].imm
                    # P0-1: 先信实测 trace 边, 再试常量条件静态求值;
                    # 两者都无结论时保守探索双路.
                    rec = {t for b, t in self.trace_edges if b == addr}
                    take = (target in rec) if rec else _cond_true(mn, cur.get("cc"))
                    if take is True:
                        push_state(target, nstate, addr)
                    elif take is False:
                        push_state(nxt, nstate, addr)
                    else:
                        push_state(target, nstate, addr)
                        push_state(nxt, nstate, addr)
                else:
                    unknown_exit = True
                continue

            # 其余指令: 不改抽象寄存器值, 顺序执行
            push_state(nxt, nstate, addr)
            continue

        self.last_int21_visits = list(int21)
        # 去重: 同一地址可能被多条路径到达; 保留信息量最高的那条寄存器状态
        # (G53: 分支汇合会被 _merge 降级为 UNK, 不能让首次到达的退化状态
        #  覆盖掉另一条路径上完整的符号实参表达式).
        best21: dict[int, dict] = {}
        for a, regs in int21:
            if a not in best21 or _state_score(regs) > _state_score(best21[a]):
                best21[a] = regs
        uniq21 = sorted(best21.items())
        return {"sites": sites, "stack_sites": stack_sites, "int21": uniq21,
                "tails": tails, "exits": exits,
                "unknown_exit": unknown_exit, "steps": steps}

    @staticmethod
    def _sym_load(key, size_bytes: int | None):
        """DGROUP 直接位移内存读取 -> 符号值 ("g", disp, size)."""
        if key is None:
            return UNK
        kind, a, disp = key
        if kind == "sym" and a == "dgroup_seg":
            return ("g", disp & 0xFFFF, 2 if (size_bytes or 2) >= 2 else 1)
        return UNK

    @staticmethod
    def _mem_key(op, rdict: dict):
        """直接位移内存操作数 -> (seg, disp) token (仅 seg_mode 使用)."""
        m = op.mem
        if m.base != 0 or m.index != 0:
            return None
        disp = m.disp & 0xFFFF
        seg_rid = m.segment or 0
        if seg_rid:
            sname = _PARENT.get(seg_rid, (None, None))[0] or "DS"
        else:
            sname = "DS"
        sv = rdict.get(sname, UNK)
        if sv[0] == "c":
            return ("imm", sv[1] & 0xFFFF, disp)
        if sv[0] == "sym":
            return ("sym", sv[1], disp)
        return None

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


# ---------------------------------------------------------------- A 支: 调用约定机器码指纹
# 资料依据 (A 支查资料结论, 2026-12-20):
#   Agner Fog, "Calling conventions for different C++ compilers and operating systems",
#   Table 5 (16-bit); dyncall calling convention manual; x86.onthefive.com/callconv.php:
#     16-bit Watcom __watcall / Borland register / pascal -> callee 清栈 -> ret imm16 (C2/CA)
#     16-bit cdecl / MS C 默认 -> caller 清栈 -> ret (C3) / retf (CB)
#   `ret imm16` 的 imm16 即该函数的栈参数字节数 (callee 在返回时弹出), 是"主调向此
#   子函数压了几个栈参数"的硬证据, 不依赖 Ghidra 伪代码对形参的还原 (伪代码常把
#   寄存器参数与栈参数混淆). 对应 A 支 "大程序主/子调用关系复杂" (12-14 号问题):
#   用机器码给每个子函数标出栈参数字节数, 作为 call_graph / 实参恢复的旁证.
# 诚实边界: 线性反汇编可能把数据字节误当 ret; 必须配合 Ghidra 函数体 size 限定范围,
#   并在 report 里标 candidate, 不单独当硬证据.


def _parse_imm(op_str: str) -> int | None:
    t = (op_str or "").strip()
    if not t:
        return None
    try:
        return int(t, 0) & 0xFFFF
    except ValueError:
        return None


def callee_stack_arg_bytes(image: bytes, entry_off: int, size: int | None = None,
                           max_ins: int = 512) -> dict:
    """从函数入口机器码判定 callee 是否清栈、栈参数字节数。见模块上方资料依据。

    image 为 MZ 装载镜像 (read_mz_image 结果), entry_off 为相对装载镜像的偏移.
    返回 {callee_cleans, stack_arg_bytes, ret_off, c2, ca, c3, cb, candidate, note}.
    callee_cleans=None 表示没找到 ret (边界/断裂), 不臆断.
    """
    res = {"callee_cleans": None, "stack_arg_bytes": None, "ret_off": None,
           "c2": 0, "ca": 0, "c3": 0, "cb": 0, "candidate": False,
           "suspect": False, "note": ""}
    if not _HAVE_CAPSTONE:
        res["note"] = "capstone unavailable"
        return res
    end = len(image) if size is None else min(len(image), entry_off + size)
    if not (0 <= entry_off < len(image)) or end <= entry_off:
        res["note"] = "bad range"
        return res
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    md.detail = False
    off, n = entry_off, 0
    while off < end and n < max_ins:
        ins = None
        for ins in md.disasm(image[off:off + 16], off, count=1):
            break
        if ins is None:
            off += 1
            res["candidate"] = True
            continue
        n += 1
        op = ins.bytes[0] if ins.bytes else 0
        if ins.mnemonic == "ret":
            if op == 0xC2:                      # ret imm16: callee 清栈
                res["c2"] += 1
                val = _parse_imm(ins.op_str)
                if res["stack_arg_bytes"] is None and val is not None:
                    res["stack_arg_bytes"] = val
                    res["ret_off"] = off
            elif op == 0xC3:                    # ret: caller 清栈
                res["c3"] += 1
        elif ins.mnemonic == "retf":
            if op == 0xCA:                      # retf imm16: far callee 清栈
                res["ca"] += 1
                val = _parse_imm(ins.op_str)
                if res["stack_arg_bytes"] is None and val is not None:
                    res["stack_arg_bytes"] = val
                    res["ret_off"] = off
            elif op == 0xCB:
                res["cb"] += 1
        off += ins.size
    cleans = res["c2"] + res["ca"]
    plain = res["c3"] + res["cb"]
    if cleans and not plain:
        res["callee_cleans"] = True
    elif plain and not cleans:
        res["callee_cleans"] = False
    elif cleans and plain:
        res["callee_cleans"] = True
        res["note"] = "mixed ret exits; C2 imm16 used as stack-arg bytes"
    # 诚实闸门: 16 位实模式栈参数极少超过 128 字节且必为 word(2) 对齐;
    # 超阈值或非对齐多半是线性扫描把数据字节误当 `ret imm16` (edit FUN_30b3=178).
    # 标 suspect 而不是丢掉, 供 report 显式标注, 不单独当硬证据.
    sb = res["stack_arg_bytes"]
    if sb is not None and (sb > 128 or sb % 2 != 0):
        res["suspect"] = True
        res["note"] = (res["note"] + "; suspect stack_arg_bytes=" + str(sb)).strip("; ")
    return res


def call_convention_profile(image: bytes, functions: list[dict],
                            load_base: int) -> dict:
    """程序级调用约定指纹: 统计全程序 callee-clean 函数及其栈参数字节清单.

    functions: Ghidra 导出的 [{'name','entry'(hex str),'size'}].
    返回 {convention, callee_clean_funcs, c2, ca, c3, cb, coverage}.
    """
    rows: list[dict] = []
    c2 = ca = c3 = cb = 0
    for f in functions:
        try:
            e = int(f["entry"], 16)
        except (ValueError, KeyError, TypeError):
            continue
        off = e - load_base
        if off < 0 or off >= len(image):
            continue
        r = callee_stack_arg_bytes(image, off, f.get("size"))
        c2 += r["c2"]
        ca += r["ca"]
        c3 += r["c3"]
        cb += r["cb"]
        if r["callee_cleans"]:
            rows.append({"name": f.get("name"), "entry": f["entry"],
                         "stack_arg_bytes": r["stack_arg_bytes"],
                         "ret_off": hex(r["ret_off"]) if r["ret_off"] is not None else None,
                         "candidate": r["candidate"], "suspect": r["suspect"]})
    cleans, plain = c2 + ca, c3 + cb
    if cleans and plain:
        conv = "mixed"
    elif cleans:
        conv = "callee_clean"
    elif plain:
        conv = "caller_clean"
    else:
        conv = "unknown"
    # 主导约定: 按 ret 指令计数推断 (clean vs plain 谁占多数), 供 report 引用.
    dominant = "callee_clean" if cleans > plain else ("caller_clean" if plain > cleans else "tie")
    return {"convention": conv, "dominant": dominant,
            "callee_clean_funcs": rows,
            "suspect_funcs": [r for r in rows if r["suspect"]],
            "c2": c2, "ca": ca, "c3": c3, "cb": cb, "coverage": len(functions)}


def _cli() -> None:
    import argparse
    import json
    from pathlib import Path
    ap = argparse.ArgumentParser(description="A 支: 从机器码识别调用约定与子函数栈参数字节数")
    ap.add_argument("exe", help="MZ 可执行文件")
    ap.add_argument("ghidra", help="Ghidra 导出 JSON (含 functions/program)")
    ap.add_argument("--out", help="可选: 写 JSON 报告")
    a = ap.parse_args()
    g = json.loads(Path(a.ghidra).read_text(encoding="utf-8"))
    img = read_mz_image(a.exe)
    lb = int((g.get("program") or {}).get("load_base", "0x10000"), 16)
    prof = call_convention_profile(img, g.get("functions") or [], lb)
    text = json.dumps(prof, ensure_ascii=False, indent=2)
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"written {a.out}: convention={prof['convention']} "
              f"callee_clean_funcs={len(prof['callee_clean_funcs'])}")
    else:
        print(text)


if __name__ == "__main__":
    _cli()
