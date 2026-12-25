#!/usr/bin/env python3
"""P9 / G13 通用还原生成器 —— Ghidra 伪代码 → 可编译 C → 编译闭环.

背景 (docs/P9_RECON_GENERATOR_DESIGN.md, WORK_PLAN §2.4):
  P4 对真实程序只产 `return 0` 空壳 (G13), 这是 S 类 3/3 的根因.
  本工具把 Ghidra 已完成的语义 (if/while/函数骨架) 净化后原样翻译,
  **保留控制流**, 用 wcc 编译闭环逐轮把编译不过的函数降级为签名匹配的空实现,
  目标是「不再空壳」: 每个函数体承载真实控制流, 编译通过率可度量.

七层:
  L1 Normalize  Ghidra 惯用法净化 (undefined*/unaff_*/in_*/CONCAT22/code*/WARNING)
  L2 SymbolMap  FUN_/DAT_/LAB_ → 稳定可读符号 (保留 orig 映射, 可回溯)
  L3 CallGraph  调用图 + 拓扑序 (环内保持原序, 不丢函数)
  L4 Translate  签名/局部变量/控制流原样保留; goto 保留
  L5 Emit       单 TU 输出 + prelude (16 位 typedef / dos.h / conio.h)
  L6 Verify     wcc 编译; 解析错误行 → 定位函数 → 降级桩 → 重试 (最多 N 轮)
  L7 Evaluate   compile_rate / body_lines / sim_S / QAS 由外部工具消费

用法:
  python tools/p9_generate.py --ghidra D:/tmp/oss_find_ghidra/ghidra_export.json \
      --out D:/tmp/p9_find/recon.c --report D:/tmp/p9_find/report.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import platform_env as penv  # noqa: E402

PRELUDE = r"""/* P9/G13 通用还原生成物 —— 由 Ghidra 伪代码净化翻译, 保留原控制流.
 * 生成器: tools/p9_generate.py; 每函数保留 orig 符号注释, 可回溯 Ghidra 导出.
 * 质量定位: 可编译近似 C, 不追求源码级等价; 验收见 docs/P9_RECON_GENERATOR_DESIGN.md
 */
#include <dos.h>
#include <conio.h>
#include <stdio.h>
#include <string.h>

typedef unsigned char  undefined1;
typedef unsigned short undefined2;
typedef unsigned long  undefined4;
typedef unsigned char  undefined;
typedef unsigned char  bool_t;
typedef unsigned char  bool;
typedef unsigned char  byte;
typedef unsigned char  uchar;
typedef unsigned short word;
typedef unsigned short ushort;
typedef unsigned int   uint;
typedef signed char    sbyte;
typedef unsigned long  ulong;
typedef double         longdouble;
typedef unsigned long  uint3;   /* Ghidra 3 字节整型 (mem f_0361) */
/* Ghidra 的间接调用对象: code 是 "返回 long 的函数类型"(不是函数指针类型).
 * 必须用函数类型: 若写成 typedef long (*code)(); 则 `(*(code *)*p)()` 在 Watcom
 * 16 位下会被编译成 `mov bx, *p; call word ptr [bx]` —— 先取 *p 当地址再对
 * 该地址多解引用一次, 跳到目标函数机器码首字 (常为 0) 而跑飞 (find recon 实测:
 * 借口令表调用 f_1ff5 时 call [0x2c5d] -> 跳回 _TEXT:0000, 反复重入 _cstart_).
 * 用函数类型后 `code *` 才是函数指针, `(*(code *)*p)()` 生成 `call word ptr [bx]`
 * (bx=&指针), 正确跳到 *p.  同时返回 long 也避免 E1052 (void 表达式).
 * 形如 cVar = (*pcVar)() 的取值需要非 void 返回. */
typedef long __near code();
/* G48: medium 模型下裸 `code *` 默认是 far 指针, `(*(code *)*p)()` 会先 cdq
 * 把 16 位偏移符号扩展成段值 (0/FFFF) 再 lcall, 跳到错段 (edit 实测跳 0000 段
 * 全 0 内存). Ghidra 的 near 调用语义需要 __near; 真正的 far 调用由翻译器改成
 * CALL_FAR_PTR(p) 从内存读 4 字节 far 指针, 生成 call dword ptr [p]. */
typedef long (__far *farcode)();
#define CALL_FAR_PTR(p) ((*(farcode *)(p))())
#define true 1
#define false 0
#define CONCAT22(hi, lo) ((unsigned long)(unsigned short)(hi) << 16 | (unsigned short)(lo))
#define CONCAT31(hi, lo) CONCAT22(hi, lo)
#define CONCAT13(hi, lo) CONCAT22(hi, lo)
#define SUB42(x, i) ((unsigned short)((unsigned long)(x) >> (8 * (i))))
#define CONCAT11(hi, lo) ((unsigned short)(hi) << 8 | (unsigned char)(lo))
#define CONCAT12(hi, lo) CONCAT22(hi, lo)
#define CONCAT21(hi, lo) CONCAT22(hi, lo)
#define CONCAT44(hi, lo) CONCAT22(hi, lo)
#define CARRY1(a, b) ((unsigned int)(a) + (unsigned int)(b) > 0xffU)
#define CARRY2(a, b) ((unsigned long)(a) + (unsigned long)(b) > 0xffffUL)
#define CARRY4(a, b) 0
#define SCARRY2(a, b) 0
#define SBORROW2(a, b) 0
#define SUB41(x, i) ((unsigned char)((unsigned long)(x) >> (8 * (i))))
#define SUB84(x, i) ((unsigned long)(x))
/* Ghidra 端口伪函数 → 16 位端口 I/O (语义保留) */
#define out(port, val) outp((port), (val))
#define in(port) inp((port))
/* Ghidra 软中断内建: 原 `static long swi(){return 0;}` 使 `(code *)swi(0x21)`
 * 得到 0, 随后 `(*pcVar)()` 解引用 0 并调用 → DOSBox 报 "Illegal Unhandled
 * Interrupt Called 6" 挂起 (find recon 实测). 改为返回 "占位函数指针变量" 的
 * 地址: `(code *)swi(n)` 仍是合法 `code *`, `(*pcVar)()` 调到占位函数安全返回 0;
 * 同时保留伪代码里的 `swi(0x21)` 文本, 静态探针仍能识别中断号 (P9-L4). */
static long __dos_swi_stub(void) { return 0; }
static code *__dos_swi_ptr = __dos_swi_stub;
#define swi(n) (&__dos_swi_ptr)
"""


# ---------------------------------------------------------------- L1 净化
def normalize(pc: str) -> str:
    # 去掉 Ghidra 警告块注释 (保留行号稳定: 置空该行内容)
    pc = re.sub(r"/\*\s*WARNING:.*?\*/", "", pc, flags=re.S)
    # 调用约定 / 存储类
    pc = re.sub(r"\b__cdecl16(near|far)\b|\b__cdecl\b|\b__stdcall\b|\b_far\b|\bfar\b", "", pc)
    # Ghidra 寄存器伪变量: 保留声明, 但保证类型可编译
    pc = re.sub(r"\bcode \*", "code *", pc)
    # P13-G43a: Ghidra 把「代码指针数组元素的字节写」误译成 `(code)((char)x+y)`.
    # PRELUDE 里 `code` 是函数类型 `typedef long code();` (非标量), 强转必触发
    # WATCOM E1037 "Type cast must be a scalar type" → 整个函数被桩化 (edit 92 处).
    # 证据: 全程序 `(code)(` 100% 出现在赋值右值 `p[i] = (code)((char)...)` (字节算术),
    # 没有一处是合法函数指针构造 (合法形态是 `(code *)`). 因此裸 `(code)(` → `(char)(`
    # 安全; `(code *)` / `(*(code *))` 不在此正则内, 间接调用语义不变.
    pc = re.sub(r"\(code\)\(", "(char)(", pc)
    # halt_baddata() → 死循环
    pc = re.sub(r"\bhalt_baddata\s*\(\s*\)", "while (1) { }", pc)
    # undefined 系列
    pc = re.sub(r"\bundefined([124]?)\b", lambda m: {"" : "undefined", "1": "undefined1",
                                                     "2": "undefined2", "4": "undefined4"}[m.group(1)], pc)
    # Ghidra 的字节字段访问: x._<off>_<width>_ (读写皆是)  → 按字节偏移的指针解引用
    pc = BYTE_FIELD_RE.sub(_byte_field, pc)
    return pc


BYTE_FIELD_RE = re.compile(r"\b([A-Za-z_]\w*)\._(\d+)_(\d+)_")


def _byte_field(m: "re.Match") -> str:
    """Ghidra `x._<off>_<width>_` → 等价的字节偏移左值.

    WATCOM C89 没有结构字段式字节访问; 这类写法出现在 INT 21 包装等函数里
    (find f_09c5 的 local_8._0_1_ 写、edlin f_2b02 的 local_14._2_2_ 读),
    若不转换, 整个函数 E1032 被桩化. 读/写统一替换成解引用左值:
      x._0_1_ = v  →  (*((undefined1 *)((char *)&x + 0))) = v
      x._2_2_ == 0 →  (*((undefined2 *)((char *)&x + 2))) == 0
    """
    var, off, width = m.group(1), int(m.group(2)), int(m.group(3))
    if width not in (1, 2, 4):
        return m.group(0)
    return f"(*((undefined{width} *)((char *)&{var} + {off})))"


def fix_stack_alias(body: str) -> str:
    """Ghidra 对栈参数常「声明 puStack_10, 正文写 _puStack_10」(前导下划线别名).

    若函数声明了局部名 X 且正文出现 `_X`, 统一成 X, 避免 E1011/E1029 把函数桩化.
    判据只用函数自身的声明集合, 不针对具体名字.
    """
    declared: set[str] = set()
    for line in body.splitlines():
        if ";" not in line or "=" in line or "(" in line:
            continue
        m = re.match(r"^\s+[A-Za-z_][\w \t\*\[\]]*\b([A-Za-z_]\w*)\s*;\s*$", line)
        if m and not line.lstrip().startswith(("return", "goto")):
            declared.add(m.group(1))
    for name in declared:
        alt = "_" + name
        if alt in body:
            body = re.sub(r"\b" + re.escape(alt) + r"\b", name, body)
    return body


def fix_stack_var_pointer_types(body: str) -> str:
    """把被当作指针使用的标量栈变量升级为指针声明 (G50).

    Ghidra 对栈传参常标错类型: 例如 edit 的 f_f39e 把 far 指针参数
    `uStack0004` 声明成 `undefined1`, 正文却写 `*uStack0004` / 把它赋给
    `undefined2 *puVar4` → WATCOM E1029 让整个函数降级成 return 0 (该函数是
    内存分配链的核心, 桩化后 f_4211 分配循环空转). 判据纯语法+用法证据,
    不针对样本名: 若某标量局部变量在正文里出现 ``*var`` 解引用 (C 里对标量
    解引用必是 E1029), 则把它声明改成指针. 只动 ``Stack``/``stack`` 类
    栈变量与下划线别名, 不碰普通局部 (避免误改乘法表达式).
    """
    decl_re = re.compile(
        r"^(\s+)(undefined1|undefined2|undefined4|uint|int|char|byte|ulong|long)"
        r"(\s+)(\*[A-Za-z_]?\w*(?:\s*\*)*\s*)?([iu]?Stack[\w]*|in_stack_[0-9a-fA-F]+)"
        r"(\s*;)(\s*)$")
    upgrades: list[tuple[str, str]] = []       # (变量名, 新声明)
    for line in body.splitlines():
        m = decl_re.match(line)
        if not m:
            continue
        indent, ty, sp, stars, name, semi, tail = m.groups()
        if stars:                              # 已是指针
            continue
        # 正文里是否存在 *name 解引用 (排除声明行自身)
        if re.search(r"\*\s*" + re.escape(name) + r"\b",
                     "\n".join(ln for ln in body.splitlines() if ln != line)):
            upgrades.append((name, f"{indent}{ty} *{sp}{name}{semi}{tail}"))
    if not upgrades:
        return body
    lines = body.splitlines()
    for name, newdecl in upgrades:
        old_re = re.compile(
            r"^\s+(?:undefined1|undefined2|undefined4|uint|int|char|byte|ulong|long)"
            r"\s+" + re.escape(name) + r"\s*;\s*$")
        for i, ln in enumerate(lines):
            if old_re.match(ln):
                lines[i] = newdecl
                break
    return "\n".join(lines)


# ---------------------------------------------------------------- L2 符号
def symbol_map(functions: list[dict]) -> dict[str, str]:
    m: dict[str, str] = {}
    for f in functions:
        n = f["name"]
        if n.startswith("FUN_"):
            m[n] = "f_" + n.split("_")[-1]
        elif n.startswith("DAT_"):
            m[n] = "g_" + n.split("_")[-1]
        elif n.startswith("LAB_"):
            m[n] = "L_" + n.split("_")[-1]
        elif n.startswith("UNK_"):
            m[n] = "u_" + n.split("_")[-1]
        elif n.startswith("PTR_"):
            m[n] = "p_" + n.split("_")[-1]
    m["entry"] = "entry"
    # Ghidra 会给与较小符号重叠的全局加前导下划线 (mode `_DAT_0000_0463`),
    # 原样保留会让 C 编译 E1011 → 整个函数被桩化 (P12/P13 的 1 个稳定 stub).
    for key, val in list(m.items()):
        if key.startswith(("FUN_", "DAT_", "LAB_", "UNK_", "PTR_")):
            m["_" + key] = val
    # G56: 不同段可能有相同低 16 位偏移的函数 (FUN_1000_0000 vs FUN_29c4_0000);
    # 若都映射成 f_0000, 后定义者覆盖前者, 启动主函数会被小辅助函数顶掉/静默丢弃.
    # 同后缀冲突的全体成员统一改用段+偏移名 f_<seg>_<off> (仍唯一且可读).
    groups: dict[str, list[str]] = {}
    for key, val in list(m.items()):
        if key.startswith("FUN_") and not key.startswith("_") and val.startswith("f_"):
            groups.setdefault(val, []).append(key)
    for val, keys in groups.items():
        if len(keys) < 2:
            continue
        for key in keys:
            parts = key.split("_")
            if len(parts) >= 3:
                m[key] = "f_" + parts[1].lower() + "_" + parts[2].lower()
    return m


PREFIX_MAP = {"FUN": "f", "DAT": "g", "LAB": "L", "UNK": "u", "PTR": "p"}


def apply_symbols(text: str, smap: dict[str, str]) -> str:
    if smap:
        pat = re.compile(r"\b(" + "|".join(sorted(map(re.escape, smap), key=len, reverse=True)) + r")\b")
        text = pat.sub(lambda m: smap[m.group(1)], text)
    # 兜底: thunk_FUN_1000_1e68 / FUN_1000_1e68_ 等变体
    def _sub(m):
        pre = PREFIX_MAP.get(m.group(1), "x")
        return f"{pre}_{m.group(2).lower()}"
    text = re.sub(r"\b(?:thunk_)?_?(FUN|DAT|LAB|UNK|PTR)_[0-9a-fA-F]+_([0-9a-fA-F]+)_?\b", _sub, text)
    # Ghidra 另一种命名: func_0x000297e3 / thunk_func_0x...
    return re.sub(r"\b(?:thunk_)?func_0x([0-9a-fA-F]+)_?\b",
                  lambda m: "f_" + m.group(1).lower(), text)


# ---------------------------------------------------------------- G48b func_0x 解析
_CALL_PREFIXES = {0x26, 0x2e, 0x36, 0x3e, 0x06, 0x0e, 0x16, 0x1e,
                  0xf0, 0xf2, 0xf3, 0x64, 0x65, 0x66, 0x67}


def resolve_func0x_refs(export: dict, orig_exe: str | None) -> dict[str, dict[int, str]]:
    """G48b: 把 Ghidra 伪代码里的 `func_0xXXXXXXXX` 解析回真实导出函数名.

    背景: 16 位分段模式下 Ghidra 反编译器常把直接近 CALL 的目标打印成
    `func_0x...` 伪符号, 且打印值可能相对真实地址差 ±0x10000 (如实际 call
    0x31358 却写成 func_0x00021358); 若不解析, 生成器会补 `return 0` 空桩,
    关键子程序 (参数解析/堆分配) 被静默跳过.

    纯机器证据: 每个函数的导出 `calls` 给出调用点 `at`, 读原 exe 解出 CALL
    (E8 rel16, 允许前缀) 的真实目标 T; 伪代码 func_0xADDR 的低 16 位与 T 的
    低 16 位唯一匹配时, 以 T 为准 (优先落在导出函数入口上的候选). 兜底再查
    ADDR / ADDR±0x10000 / ADDR±0x20000 是否恰为某导出函数入口.
    G65: 若目标紧邻某导出入口且之间的机器码全是 push reg/seg (包装前缀),
    且该入口原型 0 参, 则解析到该入口, 避免空桩吞掉真实系统调用.
    返回 {函数名: {原打印整数: 替换文本}}; 未解析的保持原样 (仍走空桩并留痕).
    """
    if not orig_exe or not Path(orig_exe).exists():
        return {}
    try:
        data = Path(orig_exe).read_bytes()
    except Exception:
        return {}
    if data[:2] != b"MZ":
        return {}
    cparhdr = struct.unpack_from("<H", data, 8)[0]
    hdr = cparhdr * 16
    try:
        load_base = int(str((export.get("program") or {}).get(
            "load_base", "0x10000")), 16)
    except Exception:
        load_base = 0x10000
    ents: dict[int, str] = {}
    for f in export.get("functions", []):
        try:
            ents[int(str(f.get("entry", "0")), 16)] = f["name"]
        except Exception:
            continue

    def _rd(flat: int, n: int = 8) -> bytes:
        off = hdr + (flat - load_base)
        if off < 0 or off >= len(data):
            return b""
        return data[off:off + n]

    # G65: 解析「寄存器保存前缀入口」——某些 func_0x 目标 T 不是导出入口,
    # 但紧邻其后的导出入口 E (T < E <= T+12, 同段), 且 [T,E) 全是 16 位
    # push reg/seg 指令: T 是 E 多压几个寄存器的包装入口 (共享尾声). 纯机器
    # 证据判据; 只在同一代码段且 E 的 C 原型为 0 参 (与空参 func_0x 调用
    # 兼容) 时解析到 E, 避免误连带参函数造成调用点实参个数失配.
    push_ops = set(range(0x50, 0x58)) | {0x06, 0x0E, 0x16, 0x1E}
    ent_addrs = sorted(ents)
    sig_params = {f.get("name"): _rc_sig_params(f.get("pseudocode") or "")
                  for f in export.get("functions", [])}

    def _prefix_entry(flat: int) -> int | None:
        import bisect as _bisect
        i = _bisect.bisect_right(ent_addrs, flat)
        for e in ent_addrs[i:i + 4]:
            if e - flat > 12 or (e >> 16) != (flat >> 16):
                break
            b = _rd(flat, e - flat)
            if len(b) == e - flat and all(x in push_ops for x in b):
                if not sig_params.get(ents[e]):
                    return e
        return None

    def _call_target(at: int) -> int | None:
        b = _rd(at, 8)
        i = 0
        while i < len(b) and b[i] in _CALL_PREFIXES:
            i += 1
        if i + 3 <= len(b) and b[i] == 0xE8:
            rel = struct.unpack_from("<h", b, i + 1)[0]
            return at + i + 3 + rel
        return None

    out: dict[str, dict[int, str]] = {}
    for f in export.get("functions", []):
        name = f.get("name") or ""
        pc = f.get("pseudocode") or ""
        if "func_0x" not in pc:
            continue
        tgts: list[int] = []
        for c in f.get("calls") or []:
            try:
                at = int(str(c.get("at", "0")), 16)
            except Exception:
                continue
            t = _call_target(at)
            if t is not None:
                tgts.append(t)
        rep: dict[int, str] = {}
        for m in re.finditer(r"\bfunc_0x([0-9a-fA-F]+)\b", pc):
            a = int(m.group(1), 16)
            if a in rep:
                continue
            lo = a & 0xffff
            cands = [t for t in tgts if (t & 0xffff) == lo]
            chosen = None
            for t in cands:
                if t in ents:
                    chosen = t
                    break
            if chosen is None and len(cands) == 1:
                chosen = cands[0]
            if chosen is None:
                for d in (0, 0x10000, -0x10000, 0x20000, -0x20000):
                    if a + d in ents:
                        chosen = a + d
                        break
            if chosen is None:
                # G65: 打印地址 ±64K 段偏移的包装前缀入口
                for d in (0, 0x10000, -0x10000, 0x20000, -0x20000):
                    e = _prefix_entry(a + d)
                    if e is not None:
                        chosen = e
                        break
            if chosen is None:
                continue
            if chosen not in ents:
                e = _prefix_entry(chosen)
                if e is not None:
                    chosen = e
            if chosen in ents:
                rep[a] = ents[chosen]
            else:
                rep[a] = "func_0x%08x" % chosen
        if rep:
            out[name] = rep
    return out


# ---------------------------------------------------------------- G52 调用名纠错
def pushcs_call_targets(orig_exe: str | None) -> set[int]:
    """G54: 原镜像中所有 `push cs; [前缀]* call near` 目标偏移的低 16 位集合.

    Watcom medium 模型的远调用由 `push cs; call near` 组成; `push cs` 是压入
    返回段地址, 不是调用实参. Ghidra 反编译器却常把它当成被调函数的第一个参数.
    纯机器码判据, 不针对任何样本/函数/地址.
    """
    if not orig_exe or not Path(orig_exe).exists():
        return set()
    try:
        raw = Path(orig_exe).read_bytes()
    except OSError:
        return set()
    if raw[:2] != b"MZ":
        return set()
    hdr = struct.unpack_from("<H", raw, 8)[0] * 16
    img = raw[hdr:]
    out: set[int] = set()
    for off in range(len(img) - 6):
        if img[off] != 0x0E:                       # push cs
            continue
        i = off + 1
        while i < len(img) and img[i] in _CALL_PREFIXES:
            i += 1
        if i + 3 <= len(img) and img[i] == 0xE8:   # call near rel16
            rel = struct.unpack_from("<h", img, i + 1)[0]
            out.add((i + 3 + rel) & 0xFFFF)
    return out


def strip_push_cs_call_args(name: str, pc: str, targets: set[int]) -> tuple[str, int]:
    """G54: 去掉 Ghidra 把 `push cs; call near` 误算成首参的段常量.

    背景: Ghidra 把 `func_0xXXXX(0x29c4, real_arg)` 里的 0x29c4 (CS) 当成
    参数; 下游 trim_extra_args 保留前 N 个实参时会留下这个段常量、丢掉真正的
    寄存器实参, 导致堆块指针被段常量顶替、分配链走偏.

    判据 (纯机器证据):
      1) 调用者函数名 FUN_<seg>_<off> 的段前缀 == 首参字面量 0x<seg>;
      2) 原镜像存在 `push cs; call near` 站点, 其目标低 16 位 == func_0x 地址低 16 位.
    """
    seg = _func_segment_prefix(name)
    if seg is None or not targets or "func_0x" not in pc:
        return pc, 0
    lit = f"0x{seg:x}"
    pat = re.compile(r"\bfunc_0x([0-9a-fA-F]+)\s*\(")
    edits: list[tuple[int, int, str]] = []
    for m in pat.finditer(pc):
        if (int(m.group(1), 16) & 0xFFFF) not in targets:
            continue
        j, depth = m.end(), 1
        while j < len(pc) and depth:
            if pc[j] == "(":
                depth += 1
            elif pc[j] == ")":
                depth -= 1
            j += 1
        if depth:
            continue
        inner = pc[m.end():j - 1]
        args = _split_top_args(inner)
        if args and args[0].strip().lower() == lit:
            edits.append((m.end(), j - 1, ",".join(a.strip() for a in args[1:])))
    for s, e, txt in sorted(edits, reverse=True):
        pc = pc[:s] + txt + pc[e:]
    return pc, len(edits)


def _func_segment_prefix(name: str) -> int | None:
    """从 Ghidra 函数名 FUN_<seg>_<off> 取段前缀 (Ghidra 地址 = 段前缀*16 + 偏移)."""
    m = re.match(r"^(?:thunk_)?FUN_([0-9a-fA-F]{4})_", name or "")
    return int(m.group(1), 16) if m else None


def _machine_call_target(raw: bytes, hdr: int, at: int,
                         seg_hint: int | None) -> int | None:
    """读原 exe 在 Ghidra 线性地址 at 处的直接 CALL, 返回真实目标线性地址.

    E8 rel16: 目标 IP 在调用者段内回绕 (段基 = 段前缀*16);
    9A far: 目标 = 0x10000 + imm_seg*16 + imm_off (镜像相对坐标).
    """
    off = hdr + (at - 0x10000)
    if off < 0 or off >= len(raw):
        return None
    b = raw[off:off + 16]
    i = 0
    while i < len(b) and b[i] in _CALL_PREFIXES:
        i += 1
    if i + 3 <= len(b) and b[i] == 0xE8 and seg_hint is not None:
        rel = struct.unpack_from("<h", b, i + 1)[0]
        ip = ((at - seg_hint * 16) + i + 3 + rel) & 0xFFFF
        return seg_hint * 16 + ip
    if i + 5 <= len(b) and b[i] == 0x9A:
        o, s = struct.unpack_from("<HH", b, i + 1)
        return 0x10000 + ((s * 16 + o) & 0xFFFFF)
    return None


def resolve_call_name_refs(export: dict, orig_exe: str | None) -> dict[str, dict[str, str]]:
    """G52: 修复伪代码里直接函数名指向错误实体的问题 (纯机器码证据).

    背景: 16 位实模式分段下, 同一个物理线性地址有多种 段:偏移 表示; Ghidra
    反编译器把近 CALL 的目标函数名解析到「低 16 位相同、地址差 ±0x10000」
    的错误实体. 实测 FUN_29c4_4225 中 `call 0x313d0` 的伪代码写成
    FUN_1fd5_1680(0x213d0), 真目标是堆增长 FUN_29c4_7790; 若照伪代码翻译,
    会调用完全无关的函数体 (语义走偏、堆状态不动).

    判据: 从原 exe 读每个 call 站点的机器码 (E8/9A, 允许前缀), 按调用者所在
    段算真实目标 T; 伪代码里 `FUN_<seg>_<off>` 的线性地址 L 若不在本函数
    机器调用目标集合中, 但与本函数某个真实目标 T 低 16 位相同且 T 是导出
    函数入口, 则改写为 T 的函数名. 多候选时不动. Ghidra 把函数体切成相邻
    块 (entry+size == 下一块 entry) 时, 首块 calls 证据为空 → 沿链借用后续块.
    返回 {函数名: {旧 Ghidra 名: 新 Ghidra 名}}.
    """
    if not orig_exe or not Path(orig_exe).exists():
        return {}
    try:
        raw = Path(orig_exe).read_bytes()
    except Exception:
        return {}
    if raw[:2] != b"MZ":
        return {}
    hdr = struct.unpack_from("<H", raw, 8)[0] * 16
    funcs = export.get("functions", [])
    ents: dict[int, str] = {}
    by_entry: dict[int, dict] = {}
    for f in funcs:
        try:
            e = int(str(f.get("entry", "0")), 16)
        except Exception:
            continue
        ents.setdefault(e, f["name"])
        by_entry[e] = f

    own: dict[str, list[int]] = {}
    for f in funcs:
        nm = f.get("name") or ""
        seg = _func_segment_prefix(nm)
        tg: list[int] = []
        if seg is not None:
            for c in f.get("calls") or []:
                try:
                    at = int(str(c.get("at", "0")), 16)
                except Exception:
                    continue
                t = _machine_call_target(raw, hdr, at, seg)
                if t is not None:
                    tg.append(t)
        own[nm] = tg

    # 相邻块补齐: 首块 body 只含开头若干字节, calls 为空; 借用后续连续块.
    for f in funcs:
        nm = f.get("name") or ""
        if own.get(nm):
            continue
        try:
            cur = int(str(f.get("entry", "0")), 16)
            size = int(f.get("size") or 0)
        except Exception:
            continue
        chain: list[int] = []
        for _ in range(8):
            nxt = by_entry.get(cur + size)
            if nxt is None or nxt is f:
                break
            seg2 = _func_segment_prefix(nxt.get("name"))
            if seg2 is not None:
                for c in nxt.get("calls") or []:
                    try:
                        at = int(str(c.get("at", "0")), 16)
                    except Exception:
                        continue
                    t = _machine_call_target(raw, hdr, at, seg2)
                    if t is not None:
                        chain.append(t)
            try:
                cur = int(str(nxt.get("entry", "0")), 16)
                size = int(nxt.get("size") or 0)
            except Exception:
                break
        if chain:
            own[nm] = chain

    out: dict[str, dict[str, str]] = {}
    for f in funcs:
        nm = f.get("name") or ""
        pc = f.get("pseudocode") or ""
        tg = own.get(nm) or []
        if not tg:
            continue
        tset = set(tg)
        rep: dict[str, str] = {}
        for m in re.finditer(r"\bFUN_([0-9a-fA-F]{4})_([0-9a-fA-F]+)\b", pc):
            old = m.group(0)
            if old in rep:
                continue
            L = int(m.group(1), 16) * 16 + int(m.group(2), 16)
            if L in tset:
                continue
            cands = {t for t in tset
                     if (t & 0xFFFF) == (L & 0xFFFF) and t != L}
            if len(cands) != 1:
                continue
            T = next(iter(cands))
            if T not in ents:
                continue
            new = ents[T]
            if new != old:
                rep[old] = new
        if rep:
            out[nm] = rep
    return out


# ---------------------------------------------------------------- G55 func_0x 丢失实参恢复
# 背景: Ghidra 对 `push cs; call near` 的未知远调用 (伪代码里的 func_0xXXXX) 常
# 把寄存器实参弄丢/弄错 (如 f_7790 调 f_452d 时 `lea ax,[di+2]` 被当死代码删掉,
# 伪代码只剩 `func_0x0003e16d(0x29c4,uVar1)`). 本模块用两层证据恢复:
#   1) 原 exe 机器码: 在调用点所在基本块内对寄存器做符号求值, 得到 AX/DX/BX/CX
#      关于常量 / [bp±d] 局部 / 基本块入口寄存器 的表达式;
#   2) Ghidra pcode 导出 (ExportFunctions.java G55 `reg_high_at_calls`):
#      调用点处每个机器寄存器当前对应的 C 局部变量名 (HighVariable),
#      把表达式里的寄存器叶节点替换成生成 C 里的变量名 (可带指针偏移转 char*).
# 不针对具体函数/地址; 证据不足 (求值/命名/类型任一缺失) 保守跳过.

_RC_REGS = ("AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP")
_RC_SLOT_REGS = ("AX", "DX", "BX", "CX")
_RC_REG32_TO16 = {"EAX": "AX", "EBX": "BX", "ECX": "CX", "EDX": "DX",
                  "ESI": "SI", "EDI": "DI", "EBP": "BP", "ESP": "SP"}


def _rc_is_call(mn: str) -> bool:
    """capstone 对带前缀的 call (如 0x3E notrack call) mnemonic 不是以 call 开头."""
    return "call" in mn.split()


def _rc_norm_regmap(rm) -> dict:
    """把 pcode 寄存器快照的 32 位名 (EDI/EBX...) 归一化出 16 位别名."""
    out: dict = {}
    if not isinstance(rm, dict):
        return out
    for k, v in rm.items():
        out[k] = v
        if isinstance(k, str):
            kk = _RC_REG32_TO16.get(k.upper())
            if kk and kk not in out:
                out[kk] = v
    return out


def _rc_sig_params(pc: str) -> list[str]:
    """从 Ghidra 伪代码头部取形参声明列表 (按括号配对)."""
    ib = pc.find("{")
    if ib < 0:
        return []
    lp = pc.find("(", 0, ib)
    if lp < 0:
        return []
    depth = 0
    j = lp
    while j < len(pc):
        if pc[j] == "(":
            depth += 1
        elif pc[j] == ")":
            depth -= 1
            if depth == 0:
                break
        j += 1
    if depth:
        return []
    inner = pc[lp + 1:j].strip()
    if not inner or inner == "void":
        return []
    return [a.strip() for a in _split_top_args(inner) if a.strip()]


def _rc_caller_types(pc: str) -> tuple[dict[str, tuple[str, bool]], dict[int, dict]]:
    """解析调用者伪代码里的局部声明 -> (name -> (type, is_ptr), bp_map)."""
    types: dict[str, tuple[str, bool]] = {}
    decls: list[tuple[str, str, bool]] = []
    for ln in pc.splitlines():
        di = _decl_line_info(ln)
        if not di:
            continue
        dtype, name, is_ptr, _arr = di
        types[name] = (dtype, is_ptr)
        decls.append((dtype, name, is_ptr))
    for p in _rc_sig_params(pc):
        t, nm = _decl_type_name(p)
        types[nm] = (t, "*" in t)
    return types, {"decls": decls}


def _rc_frame_bias(insns) -> int:
    pushes = 0
    for ins in insns[:24]:
        mn = ins.mnemonic.lower()
        if mn in ("inc", "dec", "nop"):
            continue
        if mn == "push":
            pushes += 1
            continue
        if mn == "mov" and len(ins.operands) == 2 \
                and ins.operands[0].type == 1 and ins.operands[1].type == 1:
            d = ins.reg_name(ins.operands[0].reg).lower()
            s = ins.reg_name(ins.operands[1].reg).lower()
            if d == "bp" and s == "sp":
                return pushes * 2
            if d in ("si", "di") and s in ("bp", "sp"):
                continue
        break
    return pushes * 2 if pushes else 0


def _rc_bp_map(pc: str, frame: int) -> dict[int, dict]:
    out: dict[int, dict] = {}
    for ln in pc.splitlines():
        di = _decl_line_info(ln)
        if not di:
            continue
        dtype, name, is_ptr, is_array = di
        m = _STACK_SUFFIX_RE.search(name)
        if m:
            out[frame - int(m.group(1), 16)] = {
                "name": name, "type": dtype, "is_ptr": is_ptr, "is_array": is_array}
            continue
        mi = re.match(r"in_stack_([0-9a-fA-F]{8})$", name)
        if mi:
            out[int(mi.group(1), 16) + frame] = {
                "name": name, "type": dtype, "is_ptr": is_ptr, "is_array": is_array}
    return out


def _rc_eval_block(img: bytes, md, insns, bidx: int, cidx: int,
                   bp_map: dict[int, dict]) -> dict | None:
    """在 [bidx, cidx) 基本块内对 16 位寄存器做符号求值 (寄存器叶节点保留)."""
    from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
    regs: dict[str, tuple] = {r: ("R", r) for r in _RC_REGS}
    st: list[tuple] = []
    U = ("U",)

    def _par(name: str) -> str | None:
        return _CAP_REG16.get(name)

    def _val_of_op(op) -> tuple:
        if op.type == X86_OP_IMM:
            return ("c", op.imm & 0xFFFF)
        if op.type == X86_OP_REG:
            p = _par(ins.reg_name(op.reg).lower())
            return regs.get(p, U) if p else U
        if op.type == X86_OP_MEM:
            m = op.mem
            base = ins.reg_name(m.base).lower() if m.base else ""
            if m.index or base != "bp":
                return U
            info = bp_map.get(m.disp)
            if info and op.size >= 2:
                return ("var", info["name"], info["type"], info["is_ptr"])
            return U
        return U

    for ins in insns[bidx:cidx]:
        mn = ins.mnemonic.lower()
        ops = ins.operands
        if mn == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG:
            dn = ins.reg_name(ops[0].reg).lower()
            p = _par(dn)
            if not p:
                continue
            if ops[0].size != 2:
                regs[p] = U
                continue
            s = ops[1]
            if s.type == X86_OP_REG:
                sp = _par(ins.reg_name(s.reg).lower())
                regs[p] = regs.get(sp, U) if sp else U
            elif s.type == X86_OP_IMM:
                regs[p] = ("c", s.imm & 0xFFFF)
            elif s.type == X86_OP_MEM:
                regs[p] = _val_of_op(s)
            else:
                regs[p] = U
            continue
        if mn == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG \
                and ops[1].type == X86_OP_MEM:
            dn = ins.reg_name(ops[0].reg).lower()
            p = _par(dn)
            if not p:
                continue
            m = ops[1].mem
            base = ins.reg_name(m.base).lower() if m.base else ""
            idx = ins.reg_name(m.index).lower() if m.index else ""
            if idx:
                regs[p] = U
                continue
            if base == "bp":
                info = bp_map.get(m.disp)
                regs[p] = (("addr", info["name"], info["type"], info["is_ptr"])
                           if info else U)
            elif base in ("si", "di", "bx"):
                bv = regs.get(_CAP_REG16[base], U)
                if bv == U:
                    regs[p] = U
                elif m.disp == 0:
                    regs[p] = bv
                elif m.disp > 0:
                    regs[p] = ("bin", "+", bv, ("c", m.disp & 0xFFFF))
                else:
                    regs[p] = ("bin", "-", bv, ("c", (-m.disp) & 0xFFFF))
            else:
                regs[p] = U
            continue
        if mn in ("xor", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG \
                and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
            if ops[0].size == 2:
                p = _par(ins.reg_name(ops[0].reg).lower())
                if p:
                    regs[p] = ("c", 0)
            else:
                p = _par(ins.reg_name(ops[0].reg).lower())
                if p:
                    regs[p] = U
            continue
        if mn in ("add", "sub", "and", "or", "xor", "shl", "sal", "shr", "sar") \
                and len(ops) == 2 and ops[0].type == X86_OP_REG:
            dn = ins.reg_name(ops[0].reg).lower()
            p = _par(dn)
            if not p:
                continue
            if ops[0].size != 2:
                regs[p] = U
                continue
            a = regs.get(p, U)
            if ops[1].type == X86_OP_IMM:
                b = ("c", ops[1].imm & 0xFFFF)
            elif ops[1].type == X86_OP_REG:
                bp2 = _par(ins.reg_name(ops[1].reg).lower())
                b = regs.get(bp2, U) if bp2 else U
            else:
                b = U
            opmap = {"add": "+", "sub": "-", "and": "&", "or": "|", "xor": "^",
                     "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>"}
            if a[0] == "c" and b[0] == "c":
                av, bv2 = a[1], b[1]
                sh = bv2 & 15
                val = {"+": (av + bv2), "-": (av - bv2), "&": av & bv2,
                       "|": av | bv2, "^": av ^ bv2, "<<": av << sh,
                       ">>": av >> sh}[opmap[mn]] & 0xFFFF
                regs[p] = ("c", val)
            elif a[0] == "c" and opmap[mn] in ("+", "-", "&", "|", "^") and b[0] == "R":
                regs[p] = ("bin", opmap[mn], a, b)
            elif b[0] == "c" and opmap[mn] in ("+", "-", "&", "|", "^", "<<", ">>"):
                regs[p] = ("bin", opmap[mn], a, b)
            else:
                regs[p] = U
            continue
        if mn in ("inc", "dec") and len(ops) == 1 and ops[0].type == X86_OP_REG:
            dn = ins.reg_name(ops[0].reg).lower()
            p = _par(dn)
            if p:
                if ops[0].size == 2:
                    a = regs.get(p, U)
                    if a[0] == "c":
                        regs[p] = ("c", (a[1] + (1 if mn == "inc" else -1)) & 0xFFFF)
                    elif a[0] == "R":
                        regs[p] = ("bin", "+" if mn == "inc" else "-", a, ("c", 1))
                    else:
                        regs[p] = U
                else:
                    regs[p] = U
            continue
        if mn == "push":
            st.append(_val_of_op(ops[0]) if ops else U)
            continue
        if mn == "pop" and ops and ops[0].type == X86_OP_REG:
            p = _par(ins.reg_name(ops[0].reg).lower())
            if p:
                regs[p] = st.pop() if st else U
            continue
        if mn.startswith("ret"):
            return None
        if mn.startswith("j") or mn == "loop":
            return None
        if _rc_is_call(mn):
            for r in ("AX", "BX", "CX", "DX", "SI", "DI"):
                regs[r] = U
            continue
        if mn in ("cmp", "test", "nop", "cld", "std", "clc", "stc", "pushf",
                  "popf", "cbw", "cwd"):
            if mn == "cwd":
                regs["DX"] = U
            continue
        try:
            _rd, wr = ins.regs_access()
            for rid in wr:
                p = _par(ins.reg_name(rid).lower())
                if p:
                    regs[p] = U
        except Exception:
            return None
    return regs


def _rc_recover_site(img: bytes, md, entry_off: int, call_off: int,
                     caller_pc: str, callee_params: list[str],
                     regmap: dict[str, str], dseg_para: int | None) -> list[str] | None:
    """对单个调用点求实参表达式; 任一槽求不出返回 None."""
    from capstone.x86 import X86_OP_IMM
    if not (0 <= entry_off < call_off < len(img)):
        return None
    if not (1 <= len(callee_params) <= 4):
        return None
    # 反汇编窗口: 必须覆盖 call 之后的 jmp 等, 才能识别 call 所在基本块边界
    win_end = min(len(img), max(call_off + 0x300, entry_off + 0x300))
    insns = list(md.disasm(img[entry_off:win_end], entry_off))
    idx_by_addr = {x.address: k for k, x in enumerate(insns)}
    cidx = None
    for k, x in enumerate(insns):
        if x.address == call_off and _rc_is_call(x.mnemonic.lower()):
            cidx = k
            break
    if cidx is None:
        return None
    # 基本块起点: 跳转/调用目标、紧跟在无条件跳转/ret 之后、函数入口
    starts = {entry_off}
    for k, x in enumerate(insns):
        mn = x.mnemonic.lower()
        if x.address > call_off:
            break
        if (mn.startswith("j") or mn.startswith("loop") or _rc_is_call(mn)) \
                and x.operands and x.operands[0].type == X86_OP_IMM:
            starts.add(x.operands[0].imm & 0xFFFF)
        if mn.startswith("j") or mn.startswith("ret"):
            if k + 1 < len(insns):
                starts.add(insns[k + 1].address)
    cand = [a for a in starts if a <= call_off and a in idx_by_addr]
    if not cand:
        return None
    bstart = max(cand)
    bidx = idx_by_addr[bstart]
    if bidx >= cidx:
        return None
    types, _tx = _rc_caller_types(caller_pc)
    frame = _rc_frame_bias(insns)
    bp_map = _rc_bp_map(caller_pc, frame)
    regs = _rc_eval_block(img, md, insns, bidx, cidx, bp_map)
    if regs is None:
        return None
    valid_names = set(types)
    # G68: 当求值块就是函数入口块时, 未被改写的寄存器仍持有入口寄存器实参;
    # Watcom __regcall 前 4 个形参按 AX,DX,BX,CX 传入. Ghidra pcode 快照
    # (regmap) 在这些调用点可能为空或缺项, 此时按 ABI 回退到调用者形参名.
    entry_regs: dict[str, str] = {}
    _hdr = caller_pc[:caller_pc.find("{")] if "{" in caller_pc else caller_pc
    if bstart == entry_off and "__regcall" in _hdr:
        for _k, _p in enumerate(_rc_sig_params(caller_pc)[:4]):
            _t, _nm = _decl_type_name(_p)
            if _nm:
                entry_regs[_RC_SLOT_REGS[_k]] = _nm

    def _node_is_ptr(node) -> bool:
        k = node[0]
        if k == "R":
            nm = regmap.get(node[1])
            return bool(nm and types.get(nm, ("", False))[1])
        if k == "var":
            return bool(node[3])
        if k == "addr":
            return True
        if k == "bin" and node[1] in ("+", "-"):
            return _node_is_ptr(node[2])
        return False

    def _render(node, tgt_type: str) -> str | None:
        k = node[0]
        if k == "c":
            v = node[1]
            if dseg_para is not None and v == dseg_para:
                s = "dgroup_seg"
            else:
                s = _mixed_hex(v)
        elif k == "R":
            nm = regmap.get(node[1]) or entry_regs.get(node[1])
            if not nm or nm not in valid_names:
                return None
            s = nm
        elif k == "var":
            nm = node[1]
            if nm not in valid_names:
                return None
            s = nm
        elif k == "addr":
            nm = node[1]
            if nm not in valid_names:
                return None
            s = f"&{nm}"
        elif k == "bin":
            op, a, b = node[1], node[2], node[3]
            ra = _render(a, "")
            rb = _render(b, "")
            if ra is None or rb is None:
                return None
            if op in ("+", "-") and _node_is_ptr(a) and not _node_is_ptr(b):
                s = f"((char *)({ra}) {op} ({rb}))"
            else:
                s = f"(({ra}) {op} ({rb}))"
        else:
            return None
        if "*" in (tgt_type or "") and _node_is_ptr(node):
            # 由调用处 cast_pointer_args 统一补强转; 这里避免重复套
            return s
        return s

    args: list[str] = []
    for i, p in enumerate(callee_params):
        t, _nm = _decl_type_name(p)
        node = regs.get(_RC_SLOT_REGS[i], ("U",))
        ex = _render(node, t)
        if ex is None:
            return None
        args.append(ex)
    return args


def recover_func0x_reg_args(export: dict, orig_exe: str | None,
                            func0x_map: dict, dseg_para: int | None = None) -> dict:
    """G55: 恢复 func_0x 远调用被 Ghidra 丢弃的寄存器实参.

    返回 {"enabled", "sites": [(函数原名, printed_addr, ord, args)], "rewrites": {}}.
    """
    res: dict = {"enabled": False, "sites": [], "rewrites": {}}
    if not orig_exe or not Path(orig_exe).exists() or not func0x_map:
        res["gap"] = "no orig_exe / func0x_map"
        return res
    try:
        from machine_flow import read_mz_image
        from capstone import Cs, CS_ARCH_X86, CS_MODE_16
    except Exception as e:                                   # pragma: no cover
        res["gap"] = f"import: {type(e).__name__}: {e}"
        return res
    try:
        raw_exe = Path(orig_exe).read_bytes()
        hdr = struct.unpack_from("<H", raw_exe, 8)[0] * 16
        img = read_mz_image(orig_exe)
        md = Cs(CS_ARCH_X86, CS_MODE_16)
        md.detail = True
    except Exception as e:                                   # pragma: no cover
        res["gap"] = f"exe: {type(e).__name__}: {e}"
        return res
    try:
        load_base = int(str((export.get("program") or {}).get(
            "load_base", "0x10000")), 16)
    except Exception:
        load_base = 0x10000
    ents = {}
    for ef in export.get("functions", []):
        try:
            ents[int(str(ef.get("entry", "0")), 16)] = ef
        except Exception:
            continue
    sig_cache: dict[str, list[str]] = {}

    def _params_of(ef) -> list[str]:
        nm = ef.get("name") or ""
        if nm not in sig_cache:
            sig_cache[nm] = _rc_sig_params(ef.get("pseudocode") or "")
        return sig_cache[nm]

    for ef in export.get("functions", []):
        fname = ef.get("name") or ""
        rh = ef.get("reg_high_at_calls") or {}
        pc = ef.get("pseudocode") or ""
        if not rh or "func_0x" not in pc:
            continue
        fmap = func0x_map.get(fname) or {}
        # 伪代码里的 func_0x 出现顺序 (按 printed addr 计数)
        occ: list[dict] = []
        seen: dict[int, int] = {}
        for m in re.finditer(r"\bfunc_0x([0-9a-fA-F]+)\s*\(", pc):
            a = int(m.group(1), 16)
            ordn = seen.get(a, 0)
            seen[a] = ordn + 1
            rep = fmap.get(a)
            tgt = None
            if isinstance(rep, str):
                mm = re.match(r"FUN_([0-9a-fA-F]{4})_([0-9a-fA-F]+)$", rep)
                if mm:
                    tgt = int(mm.group(1), 16) * 16 + int(mm.group(2), 16)
                elif rep.startswith("func_0x"):
                    try:
                        tgt = int(rep[8:], 16)
                    except ValueError:
                        tgt = None
            occ.append({"addr": a, "ord": ordn, "target": tgt})
        if not occ:
            continue
        seg_hint = _func_segment_prefix(fname)
        try:
            entry_flat = int(str(ef.get("entry", "0")), 16)
        except Exception:
            continue
        entry_off = entry_flat - load_base
        sites: list[dict] = []
        for site_s, rmap in rh.items():
            try:
                site_flat = int(str(site_s), 16)
            except Exception:
                continue
            t_fl = _machine_call_target(raw_exe, hdr, site_flat, seg_hint)
            if t_fl is None:
                continue
            sites.append({"site": site_flat, "target": t_fl,
                          "regmap": _rc_norm_regmap(rmap)})
        sites.sort(key=lambda s: s["site"])
        used: set[int] = set()
        for o in occ:
            tgt = o["target"]
            if tgt is None or tgt not in ents:
                continue
            callee = ents[tgt]
            params = _params_of(callee)
            if not (1 <= len(params) <= 4):
                continue
            pick = None
            for si, s in enumerate(sites):
                if si in used:
                    continue
                if s["target"] == tgt:
                    pick = si
                    break
            if pick is None:
                continue
            s = sites[pick]
            call_off = s["site"] - load_base
            args = _rc_recover_site(img, md, entry_off, call_off, pc,
                                    params, s["regmap"], dseg_para)
            if args is None:
                continue
            used.add(pick)
            o["args"] = args
            res["sites"].append({"func": fname, "addr": "0x%x" % o["addr"],
                                 "ord": o["ord"], "site": "0x%x" % s["site"],
                                 "target": "0x%x" % tgt, "args": args})
            res["rewrites"].setdefault(fname, []).append(
                {"addr": o["addr"], "ord": o["ord"], "args": args})
    res["enabled"] = bool(res["sites"])
    return res


def apply_func0x_reg_args(name: str, pc: str, rewrites: dict) -> tuple[str, int]:
    """把 G55 恢复的实参写回 pc 中的 func_0xXXXX(...) 调用 (按出现序号匹配)."""
    edits: list[tuple[int, int, str]] = []
    seen: dict[int, int] = {}

    def _scan(text: str) -> list[tuple[int, int, int]]:
        out = []
        for m in re.finditer(r"\bfunc_0x([0-9a-fA-F]+)\s*\(", text):
            a = int(m.group(1), 16)
            j, depth = m.end(), 1
            L = len(text)
            while j < L and depth:
                if text[j] == "(":
                    depth += 1
                elif text[j] == ")":
                    depth -= 1
                j += 1
            if depth:
                continue
            out.append((m.start(), m.end(), j))  # start of inner args = m.end()
        return out

    for _st, inner_start, rp in _scan(pc):
        m = re.match(r"func_0x([0-9a-fA-F]+)", pc[_st:])
        if not m:
            continue
        a = int(m.group(1), 16)
        ordn = seen.get(a, 0)
        seen[a] = ordn + 1
        hit = None
        for rw in rewrites.get(name) or []:
            if int(rw["addr"]) == a and int(rw.get("ord", 0)) == ordn:
                hit = rw
                break
        if hit is None:
            continue
        edits.append((inner_start, rp - 1, ",".join(hit["args"])))
    if not edits:
        return pc, 0
    for s, e, text in sorted(edits, reverse=True):
        pc = pc[:s] + text + pc[e:]
    return pc, len(edits)


# ---------------------------------------------------------------- L3 调用图
def call_graph(bodies: dict[str, str]) -> list[str]:
    """单遍扫描每个函数体的被调标识符, 与函数名集合求交 → 调用图; 拓扑序叶子先."""
    names = set(bodies)
    edges: dict[str, set[str]] = {}
    for n, b in bodies.items():
        calls = {m.group(1) for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", b)}
        edges[n] = (calls & names) - {n}
    order, state = [], {}

    def visit(n: str):
        st = state.get(n, 0)
        if st:
            return
        state[n] = 1
        for c in sorted(edges[n]):
            if state.get(c, 0) == 0:
                visit(c)
        state[n] = 2
        order.append(n)

    for n in bodies:
        visit(n)
    return order


# ---------------------------------------------------------------- L4 解析与翻译
SIG_RE = re.compile(
    r"^\s*(?P<ret>[A-Za-z_][\w \t\*]*?)\s+(?P<name>[A-Za-z_]\w*)\s*"
    r"\((?P<params>[^)]*)\)\s*\{", re.M)


def split_functions(export: dict) -> dict[str, dict]:
    out = {}
    for f in export.get("functions", []):
        pc = f.get("pseudocode") or ""
        out[f["name"]] = {"pc": pc, "entry": f.get("entry"), "size": f.get("size"),
                          "isThunk": f.get("isThunk"), "calls": f.get("calls") or []}
    return out


# ---------------------------------------------------------------- G21 跳表 switch 补丁
def _parse_c_int(tok: str) -> int | None:
    t = (tok or "").strip()
    if not t:
        return None
    try:
        if t.lower().startswith("0x"):
            return int(t, 16)
        return int(t, 10)
    except ValueError:
        return None


def _find_switch_blocks(text: str) -> list[dict]:
    """定位 C 伪代码中的 switch(...) { ... } 块 (括号/花括号配对, 跳过字符串)."""
    blocks: list[dict] = []
    for m in re.finditer(r"\bswitch\s*\(", text):
        i = m.end() - 1
        depth, j = 0, i
        while j < len(text):
            c = text[j]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= len(text):
            continue
        k = j + 1
        while k < len(text) and text[k].isspace():
            k += 1
        if k >= len(text) or text[k] != "{":
            continue
        depth, l = 0, k
        quote = None
        while l < len(text):
            c = text[l]
            if quote:
                if c == "\\" and l + 1 < len(text):
                    l += 2
                    continue
                if c == quote:
                    quote = None
            elif c in "\"'":
                quote = c
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            l += 1
        if l >= len(text):
            continue
        # text 只含花括号内部内容: 补丁替换区间为 [open+1, close)
        blocks.append({"start": m.start(), "open": k, "close": l, "text": text[k + 1:l]})
    return blocks


def _switch_case_lines(block_text: str) -> list[dict]:
    """提取块内 case 标签行 (行首锚定, 不含嵌套 switch 内部; Ghidra 输出逐行一个标签)."""
    out: list[dict] = []
    pos = 0
    for line in block_text.splitlines(keepends=True):
        m = re.match(r"^(\s*)case\s+([0-9A-Za-z_]+)\s*:\s*$", line.rstrip("\r\n"))
        if m:
            out.append({"rel_start": pos, "indent": m.group(1),
                        "token": m.group(2), "value": _parse_c_int(m.group(2)),
                        "line": line})
        pos += len(line)
    return out


def apply_switch_recovery(raw: dict, export: dict) -> list[dict]:
    """按 ExportFunctions 导出的 switch_recovery 元数据修补伪代码 switch (G21).

    两层修补:
      1. 地址标签模式 (JumpBasicOverride 的 trivial 回退): 伪代码 `switch(load(table))`
         的 case 值是 flat 地址 (load_base + 表中偏移), 而 16 位程序从表里读到的是段内
         偏移 -> 把 case 标签重写为模块内偏移, 使分支真正命中;
      2. 下标模式: 表里有重复目标时反编译器的 trialNorm 在所有唯一目标见完后即停,
         表尾指向已见目标的索引会丢失 (值落到 default 处理块) -> 按表序把缺失 case
         标签补到同目标的已有 case 标签上 (`case 5:` -> `case 5:\ncase 13:`).
         若缺失 case 的目标正由 default 块处理 (covers), 无需补标签.
    无法识别 (标签既非下标也非目标地址) 时保持原样并记录 status=unrecognized.
    """
    metas = export.get("switch_recovery") or []
    if not metas:
        return []
    try:
        load_base = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
    except ValueError:
        load_base = 0
    summary: list[dict] = []
    for meta in metas:
        rec = {"jump": meta.get("jump"), "function": meta.get("function"),
               "entries": meta.get("entries"), "table": meta.get("table")}
        fn_name = meta.get("function")
        info = raw.get(fn_name)
        if info is None or not info.get("pc"):
            rec["status"] = "function_not_found"
            summary.append(rec)
            continue
        pc = info["pc"]
        words = [int(w) for w in (meta.get("words") or [])]
        if not words:
            rec["status"] = "empty_table"
            summary.append(rec)
            continue
        entries = len(words)
        blocks = _find_switch_blocks(pc)
        if not blocks:
            rec["status"] = "no_switch_block"
            summary.append(rec)
            continue
        # 关联函数内正确的 switch 块: 优先按 override_jmp_<seg>_<off>_case_ 标签里的跳转偏移
        jump_flat = _parse_c_int(meta.get("jump") or "")
        jump_off = (jump_flat - load_base) if (jump_flat is not None and jump_flat >= load_base) else jump_flat
        target = None
        if jump_off is not None:
            for b in blocks:
                for m in re.finditer(r"override_jmp_[0-9a-fA-F]+_([0-9a-fA-F]+)_case_", b["text"]):
                    if int(m.group(1), 16) == jump_off:
                        target = b
                        break
                if target is not None:
                    break
        if target is None and len(blocks) == 1:
            target = blocks[0]
        if target is None:
            rec["status"] = "switch_block_ambiguous"
            rec["switch_blocks"] = len(blocks)
            summary.append(rec)
            continue
        base_off = target["open"] + 1
        labels = _switch_case_lines(target["text"])
        vals = [c["value"] for c in labels if c["value"] is not None]
        word_set = set(words)
        if not vals:
            rec["status"] = "no_case_labels"
            summary.append(rec)
            continue

        # ---- 模式 1: 地址标签 (flat 地址 = load_base + 段内偏移) ----
        if all(v >= load_base and (v - load_base) in word_set for v in vals):
            new_block = target["text"]
            changed = []
            for c in sorted(labels, key=lambda x: x["rel_start"], reverse=True):
                v = c["value"]
                if v is None:
                    continue
                off = v - load_base
                new_tok = f"0x{off:x}"
                new_line = f"{c['indent']}case {new_tok}:\n"
                if c["line"].endswith("\r\n"):
                    new_line = f"{c['indent']}case {new_tok}:\r\n"
                rs = c["rel_start"]
                re_end = rs + len(c["line"])
                new_block = new_block[:rs] + new_line + new_block[re_end:]
                changed.append({"from": v, "to": off})
            info["pc"] = pc[:base_off] + new_block + pc[base_off + len(target["text"]):]
            rec.update({"status": "ok", "mode": "address", "relabeled": changed})
            summary.append(rec)
            continue

        # ---- 模式 2: 下标标签 (case 值 = 表索引 0..entries-1) ----
        if all(0 <= v < entries for v in vals):
            uniq = set(words)
            seen: set[int] = set()
            last_j = entries - 1
            for i, w in enumerate(words):
                seen.add(w)
                if len(seen) == len(uniq):
                    last_j = i
                    break
            missing = list(range(last_j + 1, entries))
            label_by_val: dict[int, dict] = {}
            for c in labels:
                if c["value"] is not None and c["value"] not in label_by_val:
                    label_by_val[c["value"]] = c
            has_default = bool(re.search(r"^\s*default\s*:", target["text"], re.M))
            inserts: dict[int, list[int]] = {}   # anchor rel_start -> [new case values]
            default_covered: list[int] = []
            unresolved: list[int] = []
            for k in missing:
                w = words[k]
                j_anchor = next((j for j in range(0, k)
                                 if words[j] == w and j in label_by_val), None)
                if j_anchor is not None:
                    anchor = label_by_val[j_anchor]["rel_start"]
                    inserts.setdefault(anchor, []).append(k)
                elif has_default:
                    default_covered.append(k)
                else:
                    unresolved.append(k)
            new_block = target["text"]
            if inserts:
                # 从后往前插, 保持偏移; 每个锚点按升序排 case 标签
                lines = new_block.splitlines(keepends=True)
                # 建立 rel_start -> line index
                starts, p = [], 0
                for ln in lines:
                    starts.append(p)
                    p += len(ln)
                start_to_idx = {s: i for i, s in enumerate(starts)}
                for anchor in sorted(inserts, reverse=True):
                    idx = start_to_idx.get(anchor)
                    if idx is None:
                        continue
                    anchor_line = lines[idx]
                    indent = re.match(r"^(\s*)", anchor_line).group(1)
                    nl = "\r\n" if anchor_line.endswith("\r\n") else "\n"
                    add = "".join(f"{indent}case {k}:{nl}" for k in sorted(inserts[anchor]))
                    lines.insert(idx + 1, add)
                new_block = "".join(lines)
            info["pc"] = pc[:base_off] + new_block + pc[base_off + len(target["text"]):]
            rec.update({"status": "ok" if not unresolved else "partial", "mode": "index",
                        "last_emitted": last_j, "patched_cases": sorted(
                            k for ks in inserts.values() for k in ks),
                        "default_covers": default_covered,
                        "unresolved": unresolved})
            summary.append(rec)
            continue

        rec["status"] = "unrecognized"
        rec["labels"] = vals[:20]
        summary.append(rec)
    return summary


DANGLING_LABEL_RE = re.compile(r"^(\s*)(case\s+[^:]+|default|[A-Za-z_]\w*)\s*:\s*$")


def fix_dangling_labels(text: str) -> str:
    """C89/WATCOM E1084: case/default 标签后必须跟语句.

    G21 的 JumpTable override 生成的 switch 尾部常有空 case 直接撞上 `}`,
    例如 `case 0x11:` 后紧跟 `}` -> 在标签行末尾补空语句 `;`.
    """
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    for i, line in enumerate(lines):
        raw = line.rstrip("\r\n")
        if DANGLING_LABEL_RE.match(raw):
            j = i + 1
            while j < len(lines) and lines[j].strip() == "":
                j += 1
            if j >= len(lines) or lines[j].lstrip().startswith("}"):
                nl = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
                line = raw + " ;" + nl
        out.append(line)
    return "".join(out)


def translate_function(name: str, pc: str, smap: dict[str, str],
                       info: dict | None = None) -> dict | None:
    m = SIG_RE.search(pc)
    if not m:
        return None
    ret = normalize(m.group("ret")).strip()
    params = normalize(m.group("params")).strip()
    body = pc[m.end() - 1:]                       # 含开头 '{'
    body = apply_symbols(normalize(body), smap)
    body = fix_stack_alias(body)
    body = fix_stack_var_pointer_types(body)
    body = fix_dangling_labels(body)
    # G48: Ghidra 把同段 far 调用 `lcall [bx]` 渲染为
    # `(*(code *)*bx)(0xSEG)` (0xSEG = 当前函数代码段). 改成从内存读 4 字节
    # far 指针的 CALL_FAR_PTR(bx); 仅当常量与函数名 FUN_<seg>_ 的段一致时改写.
    fm = re.match(r"^FUN_([0-9a-fA-F]+)_", name or "")
    if fm:
        fseg = int(fm.group(1), 16)
        _far_pat = re.compile(
            r"\(\s*\*\s*\(\s*code\s*\*\s*\)\s*\*\s*([A-Za-z_]\w*)\s*\)"
            r"\s*\(\s*0x([0-9a-fA-F]+)\s*\)")

        def _far_rep(mm):
            if int(mm.group(2), 16) != fseg:
                return mm.group(0)
            return f"CALL_FAR_PTR({mm.group(1)})"
        body = _far_pat.sub(_far_rep, body)
    # 局部变量声明里若出现 code *x 已由 typedef 支持
    fname = smap.get(name, name)
    # 统一 long 返回: Ghidra 的 void/指针返回常被其自身用在表达式里 (E1052),
    # 16 位下 long 可容纳近指针; 这是「可编译优先」的显式取舍, 记入 boundary.
    return {"orig": name, "name": fname, "ret": "long", "decl_ret": ret or "void",
            "params": params, "body": body, "loose": False,
            "entry": (info or {}).get("entry"),
            "calls": (info or {}).get("calls") or []}


def split_params(params: str) -> list[str]:
    if not params or params.strip() in ("void", ""):
        return []
    out, depth, cur = [], 0, ""
    for ch in params:
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def collect_call_args(text: str) -> dict[str, list[int]]:
    """单遍扫描所有调用点的实参个数: name -> [n,...] (避免逐函数 O(n^2) 扫描)."""
    counts: dict[str, list[int]] = {}
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", text):
        i, depth, n = m.end(), 1, 1
        while i < len(text) and depth:
            ch = text[i]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "," and depth == 1:
                n += 1
            i += 1
        inner = text[m.end():i]
        counts.setdefault(m.group(1), []).append(0 if inner.strip() == "" else n)
    return counts


def mark_loose(functions: list[dict]) -> None:
    """调用实参个数与形参不一致时, 该函数改为「无形参 + 形参降级为局部变量」.

    C89 下 `long f();` 接受任意实参, 保证编译闭合; 代价是参数传递语义丢失,
    这是显式降级, 写入 report.loose_params 与 boundary.
    G53: 只统计从入口 (orig == "entry") 静态可达函数的调用点. Ghidra 导出里
    常有重叠的"幽灵函数入口"(落在别的函数基本块中间, 无任何调用者), 其残缺
    伪代码会少参数调用; 若把它也算进来, 一个真实函数的正确原型 (如 f_7790
    (uint,undefined2), 主路径 f_4211 正确传 2 参) 会被整体降级成无参, 导致
    主路径参数语义全丢. 幽灵函数中的 0 参调用后续用 pad_missing_args 补 0
    让编译闭合即可, 不影响真实可达路径.
    """
    names = {f["name"] for f in functions}
    entry = next((f["name"] for f in functions if f.get("orig") == "entry"), None)
    reach: set[str] | None = None
    if entry is not None:
        bodies = {f["name"]: f.get("body") or "" for f in functions}
        reach = {entry}
        stack = [entry]
        while stack:
            n = stack.pop()
            for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", bodies.get(n, "")):
                c = m.group(1)
                if c in names and c not in reach:
                    reach.add(c)
                    stack.append(c)
    allbody = "\n".join(f["body"] for f in functions
                        if reach is None or f["name"] in reach)
    counts = collect_call_args(allbody)
    for f in functions:
        n_params = len(split_params(f["params"]))
        f["n_params"] = n_params
        if any(c != n_params for c in counts.get(f["name"], [])):
            f["loose"] = True


def params_as_locals(params: str) -> list[str]:
    decls = []
    for prm in split_params(params):
        prm = prm.replace("[]", " *")
        # 去掉 Ghidra 可能的寄存器注记
        decls.append(prm + ";")
    return decls


def string_table(export: dict, limit: int = 400) -> list[str]:
    """从 Ghidra 导出的字符串区恢复字面量 (未做 xref 绑定, 仅作为常量数据)."""
    out = []
    for s in (export.get("strings") or [])[:limit]:
        v = (s.get("value") or "").replace("\\", "\\\\").replace('"', '\\"')
        v = "".join(ch if 32 <= ord(ch) < 127 else "." for ch in v)
        if len(v) < 4:
            continue
        addr = (s.get("addr") or "0x0").replace("0x", "")
        out.append(f'static const char s_{addr}[] = "{v}";')
    return out


def detect_pointer_globals(functions: list[dict], extra_globals: list[str]) -> set[str]:
    """DAT 全局若被下标 (g[3]) / 解引用 (*g) 使用, 必须声明为指针型, 否则
    WATCOM E1045/E1029 -> 关键函数被降级成 return 0 (G23). 返回需指针化的符号名.
    G65: 判据从 g_* 扩展到所有 extra_globals (含 puRam*/pcRam* 等 Ghidra RAM
    伪指针全局), 同样只依据下标/解引用/指针赋值等用法证据, 不针对具体地址.
    """
    body = "\n".join(f["body"] for f in functions)
    names = sorted(set(extra_globals), key=len, reverse=True)
    if not names:
        return set()
    alt = "|".join(re.escape(g) for g in names)
    pat = re.compile(
        r"\b(" + alt + r")\s*\["
        r"|\*\s*(" + alt + r")\b"
        r"|\b(" + alt + r")\s*=\s*\(?[a-zA-Z_]\w*\s*\*\)")
    return {m.group(1) or m.group(2) or m.group(3)
            for m in pat.finditer(body)} & set(extra_globals)


def _pointer_param_cast(prm: str) -> str | None:
    """形参声明 → 指针强转类型 (非指针返回 None). 例: 'undefined2 *param_1' → 'undefined2 *'."""
    prm = prm.strip()
    if not prm or prm in ("void", "..."):
        return None
    if "[" in prm:                                # 数组形参实为一级指针
        base = prm[:prm.index("[")].strip()
        return re.sub(r"\s+", " ", base) + " *"
    m = re.match(r"^(.*?)([A-Za-z_]\w*)\s*$", prm)
    if not m:
        return None
    base = m.group(1).strip()
    if "*" not in base:
        return None
    return re.sub(r"\s+", " ", base)


def _split_top_args(inner: str) -> list[str]:
    out, cur, depth, quote, i = [], "", 0, None, 0
    while i < len(inner):
        ch = inner[i]
        if quote:
            cur += ch
            if ch == "\\" and i + 1 < len(inner):
                cur += inner[i + 1]
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip() or out:
        out.append(cur)
    return out


def cast_pointer_args(functions: list[dict]) -> int:
    """调用实参→指针形参处补显式强转, 修 E1176 (pointer type mismatch).

    Ghidra 原型传播给出的形参常是 `undefined2 *`, 而实参是 `undefined1 *`
    (如 mem f_2b88 调 f_36ff(local_a)), WATCOM 严格检查直接报 E1176 →
    函数被桩化. C 里任意对象指针可显式转为任意对象指针, 所以按被调方**已声明**的
    指针形参给实参加 `(T)(arg)` 即可编译闭合, 不改控制流.
    """
    sigs: dict[str, list[str | None]] = {}
    for f in functions:
        if f.get("loose"):
            continue
        params = split_params(f.get("params", ""))
        if params:
            sigs[f["name"]] = [_pointer_param_cast(p) for p in params]
    pat = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    changed = 0
    for f in functions:
        body = f["body"]
        sig = None
        out, last, i = [], 0, 0
        L = len(body)
        while True:
            m = pat.search(body, i)
            if not m:
                break
            cand = sigs.get(m.group(1))
            if not cand or not any(cand):
                i = m.end()
                continue
            j, depth, quote = m.end(), 1, None
            while j < L and depth:
                ch = body[j]
                if quote:
                    if ch == "\\" and j + 1 < L:
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                break
            inner = body[m.end():j - 1]
            args = _split_top_args(inner)
            if len(args) == len(cand) and inner.strip():
                new = []
                for a, t in zip(args, cand):
                    if t and a.strip():
                        new.append(f"({t})({a.strip()})")
                        changed += 1
                    else:
                        new.append(a)
                out.append(body[last:m.end()])
                out.append(",".join(new) + ")")
                last = j
            i = j
        if out:
            out.append(body[last:])
            f["body"] = "".join(out)
    return changed


def pad_missing_args(functions: list[dict],
                     allow_zero_arg: set[str] | None = None) -> int:
    """Pad call sites with fewer args than the callee's declared parameters.

    Watcom register-call ABI (Ghidra `__regcall`) passes the first arguments in
    AX/BX/CX/DX.  Old-style ``long f();`` declarations used by ``mark_loose``
    drop those register assignments entirely: the caller still sets AX but the
    callee's ``param_1`` local is compiled from an unrelated register (find's
    f_0b01 used BX = format-string pointer and corrupted the code segment).
    Padding missing trailing args with 0 keeps the original prototype, so the
    first N arguments still travel in the expected registers.  We only pad;
    extra-arg mismatches are left for ``mark_loose`` to handle conservatively.
    n=0 call sites are padded only for callees in allow_zero_arg: Ghidra often
    omits register args, but padding every f() blindly changes globals/crt
    side-effects and can turn a running recon into a loop (find baseline).
    """
    sigs: dict[str, int] = {}
    for f in functions:
        params = split_params(f.get("params", ""))
        if params:
            sigs[f["name"]] = len(params)
    pat = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    allow_zero_arg = allow_zero_arg or set()
    changed = 0
    for f in functions:
        body = f["body"]
        edits: list[tuple[int, int, str]] = []
        L = len(body)
        i = 0
        while True:
            m = pat.search(body, i)
            if not m:
                break
            need = sigs.get(m.group(1))
            if not need:
                i = m.end()
                continue
            j, depth, quote = m.end(), 1, None
            while j < L and depth:
                ch = body[j]
                if quote:
                    if ch == "\\" and j + 1 < L:
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                break
            inner = body[m.end():j - 1]
            args = _split_top_args(inner)
            n = len(args) if inner.strip() else 0
            if n < need and (n > 0 or m.group(1) in allow_zero_arg):
                new_inner = ",".join(a.strip() or "0" for a in args)
                if new_inner:
                    new_inner += "," + ",".join(["0"] * (need - n))
                else:
                    new_inner = ",".join(["0"] * need)
                edits.append((m.end(), j - 1, new_inner))
                changed += 1
            i = j
        for start, end, text in reversed(edits):
            body = body[:start] + text + body[end:]
        f["body"] = body
    return changed


def trim_extra_args(functions: list[dict]) -> int:
    """Drop trailing spurious args where a call site passes MORE args than the
    callee's declared prototype.

    Ghidra's ``__regcall`` recovery sometimes lists live caller registers as
    extra call arguments (e.g. ``f_1acd(0xff, puVar10)`` for a 1-param callee,
    ``f_1ab3(pcVar4 + 2, pcVar3, param_1, uVar2)`` for a 1-param callee).  If
    left alone ``mark_loose`` demotes the callee to ``long f();`` and turns its
    ``param_1`` into an uninitialised local -- losing the AX/BX/CX/DX binding.
    Since the declared prototype defines which registers the callee reads, the
    extra arguments are unused at the ABI level: keep the first N and drop the
    rest.  This is symmetric to ``pad_missing_args`` and keeps the original
    prototype (and register ABI) intact.
    """
    sigs: dict[str, int] = {}
    for f in functions:
        params = split_params(f.get("params", ""))
        # 0-param functions are also handled (all call args are spurious), but
        # only when the callee actually declares a prototype we can treat as
        # authoritative.
        if f.get("params") is not None:
            sigs[f["name"]] = len(params)
    pat = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    changed = 0
    for f in functions:
        body = f["body"]
        edits: list[tuple[int, int, str]] = []
        L = len(body)
        i = 0
        while True:
            m = pat.search(body, i)
            if not m:
                break
            name = m.group(1)
            if name not in sigs:
                i = m.end()
                continue
            need = sigs[name]
            j, depth, quote = m.end(), 1, None
            while j < L and depth:
                ch = body[j]
                if quote:
                    if ch == "\\" and j + 1 < L:
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                break
            inner = body[m.end():j - 1]
            args = _split_top_args(inner)
            n = len(args) if inner.strip() else 0
            if n > need:
                kept = [a.strip() for a in args[:need]]
                edits.append((m.end(), j - 1, ",".join(kept)))
                changed += 1
            i = j
        for start, end, text in reversed(edits):
            body = body[:start] + text + body[end:]
        f["body"] = body
    return changed


def recover_missing_call_args(functions: list[dict]) -> int:
    """Ghidra sometimes loses the register argument at ONE branch of an if/else
    while emitting it at the sibling call (find f_1acd: ``FUN_1000_1a9b()`` in
    the if branch vs ``FUN_1000_1ab3(pcVar4 + 2, ...)`` in else; machine code
    does ``lea ax,[si+2]`` before the branch, so both receive the same pointer).

    Repair rule (conservative, evidence-based):
      - target call has 0 args, callee declares exactly 1 pointer parameter;
      - inside the same function, other calls to 1-pointer-param callees pass a
        first argument expression; if there is exactly ONE distinct expression,
        borrow it.
    Anything ambiguous is left untouched for ``mark_loose`` / compile loop.
    """
    sig: dict[str, list[str]] = {}
    for f in functions:
        ps = split_params(f.get("params", ""))
        if ps:
            sig[f["name"]] = ps
    pat = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    changed = 0
    for f in functions:
        body = f["body"]
        L = len(body)
        calls: list[tuple[str, int, int, list[str]]] = []
        i = 0
        while True:
            m = pat.search(body, i)
            if not m:
                break
            j, depth, quote = m.end(), 1, None
            while j < L and depth:
                ch = body[j]
                if quote:
                    if ch == "\\" and j + 1 < L:
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                break
            inner = body[m.end():j - 1]
            args = _split_top_args(inner) if inner.strip() else []
            calls.append((m.group(1), m.start(), j, [a.strip() for a in args]))
            i = j
        # donors: calls with >=1 arg to a 1-pointer-param callee
        donors: set[str] = set()
        for name, _a, _b, args in calls:
            ps = sig.get(name)
            if ps and len(ps) == 1 and "*" in ps[0] and args:
                donors.add(args[0])
        if len(donors) != 1:
            continue
        expr = next(iter(donors))
        edits: list[tuple[int, int, str]] = []
        for name, start, end, args in calls:
            ps = sig.get(name)
            if ps and len(ps) == 1 and "*" in ps[0] and not args:
                # replace `name()` with `name(expr)` (only the paren pair)
                lp = body.find("(", start)
                edits.append((lp + 1, end - 1, expr))
        for a, b, text in reversed(edits):
            body = body[:a] + text + body[b:]
            changed += 1
        f["body"] = body
    return changed


# ---------------------------------------------------------------- G28 机器码证据恢复调用实参
# Watcom 16 位 __watcall: 前 4 个参数依次走 AX, DX, BX, CX (callee-saved 规则见
# ghidra_cspec_watcom)。Ghidra 的数据流分析常把调用点的实参折叠掉 (实测 find:
# CALL 0aea 前 `mov ax,dx`, 伪代码却是 `FUN_1000_0aea()`), 生成一个丢参的调用
# → mark_loose → 形参降级为未初始化局部 → recon 行为错误。这里用导出脚本
# (ExportFunctions.java) 附带的"调用前寄存器写入"证据, 按 ABI 槽位映射把实参补回。
_REG_SLOT_WATCOM16 = {"AX": 0, "DX": 1, "BX": 2, "CX": 3}


def _export_call_target_off(target, load_base: int) -> int | None:
    """G48: 导出 calls.target -> load_base 相对偏移 (可对齐 off2sym 键).

    导出目标两种形态: 线性地址 '0x29feb' 或 段:偏移 '2000:9feb'
    (真实线性 = seg<<4 + off, 如 0x2000:0x9feb = 0x29feb). 旧解析只取
    冒号后数字当偏移, 对第二个代码段 (seg=0x2000) 的函数全部映射失败 →
    extraout_* 绑定/缺参恢复退化为自赋值或补 0.
    """
    t = str(target or "").strip()
    if not t:
        return None
    m = re.match(r"^(?:0x)?([0-9a-fA-F]+):(?:0x)?([0-9a-fA-F]+)$", t)
    if m:
        lin = (int(m.group(1), 16) << 4) + int(m.group(2), 16)
    else:
        m2 = re.match(r"^(?:0x)?([0-9a-fA-F]+)$", t)
        if not m2:
            return None
        lin = int(m2.group(1), 16)
    return lin - load_base if lin >= load_base else lin


def _parse_regs_evidence(regs: str) -> dict[str, str]:
    """解析 'AX=DX;BX=AX' → {'AX': 'DX', 'BX': 'AX'}."""
    out: dict[str, str] = {}
    for part in (regs or "").split(";"):
        if "=" not in part:
            continue
        dst, src = part.split("=", 1)
        out[dst.strip().upper()] = src.strip()
    return out


def recover_args_from_machine(functions: list[dict], export: dict,
                              abi: dict | None = None) -> int:
    """用调用点机器码证据恢复被 Ghidra 折叠掉的实参 (通用机制, 非函数特例).

    只处理: 被调函数声明恰好 1 个形参, 伪代码里存在 0 实参调用点, 且该调用点
    的机器码证据显示 AX 被赋予调用者某个已知参数槽 (AX/DX/BX/CX)。按 ABI 顺序
    找到调用者对应的形参表达式, 补到调用点。证据不足一律跳过 (保守).
    """
    if not abi or not abi.get("enabled") or not abi.get("reg_args"):
        return 0
    slots = {r.upper(): i for i, r in enumerate(abi["reg_args"])}
    if not slots:
        return 0
    # 调用目标偏移(低16位) -> 被调函数 (from export entry), 用于把机器码
    # CALL 目标 (如 '1000:0aea') 映射到 recon 符号 (f_0aea)
    off2func: dict[int, dict] = {}
    for ef in export.get("functions", []):
        try:
            off = int(str(ef.get("entry", "0x0")).replace("0x", ""), 16) & 0xFFFF
        except ValueError:
            continue
        tf = next((x for x in functions if x.get("orig") == ef["name"]), None)
        if tf is None:
            tr_name = ("f_" + ef["name"].split("_")[-1]
                       if ef["name"].startswith("FUN_") else ef["name"])
            tf = next((x for x in functions if x["name"] == tr_name), None)
        if tf:
            off2func[off] = tf
    # 被调方参数个数 (只看单参, 保守)
    single_param: dict[str, str] = {}          # callee translated name -> its param expr
    for f in functions:
        if len(split_params(f.get("params", ""))) == 1:
            single_param[f["name"]] = split_params(f["params"])[0]
    changed = 0
    for f in functions:
        body = f["body"]
        caller_params = split_params(f.get("params", ""))
        # 调用者各 ABI 槽对应的伪代码形参表达式 (只认简单 param_N 形参)
        slot_expr: dict[int, str] = {}
        for reg, idx in slots.items():
            if idx < len(caller_params):
                m = re.search(r"\b(param_\d+)\b", caller_params[idx])
                if m:
                    slot_expr[idx] = m.group(1)
        if not slot_expr:
            continue
        edits: list[tuple[int, int, str]] = []
        for call in f.get("calls", []):
            target = call.get("target", "")
            regs = _parse_regs_evidence(call.get("regs", ""))
            if "AX" not in regs:
                continue
            # 目标地址 (如 '1000:0aea' / '0x10aea') → 低16位偏移 → 被调函数
            nums = re.findall(r"[0-9a-fA-F]+", target)
            if not nums:
                continue
            try:
                off = int(nums[-1], 16) & 0xFFFF
            except ValueError:
                continue
            callee = off2func.get(off)
            if not callee or callee["name"] not in single_param:
                continue
            # AX = <src>; src 若是调用者某槽寄存器 → 用对应形参补参
            src = regs["AX"].upper()
            src = re.sub(r"[^A-Z0-9]", "", src)
            if src not in slots:
                continue
            expr = slot_expr.get(slots[src])
            if not expr:
                continue
            # 在伪代码里定位对该 callee 的 0 实参调用, 补上 expr
            pat = re.compile(r"\b" + re.escape(callee["name"]) + r"\s*\(\s*\)")
            for cm in pat.finditer(body):
                edits.append((cm.end() - 1, cm.end() - 1, expr))
        for start, end, text in sorted(set(edits), reverse=True):
            body = body[:start] + text + body[end:]
            changed += 1
        f["body"] = body
    return changed


# ---------------------------------------------------------------- G28c 栈传参函数恢复
# Ghidra 对 cdecl/varargs 函数 (如 printf/sprintf 包装) 常漏标形参, 把调用者
# 栈上的参数表示为函数体内的 `in_stack_0000000N` 伪变量 (N=2,4,6.. 即 [bp+4],
# [bp+6]..)。这些伪变量在生成的 C 里是未初始化局部 → 输出链断裂。机器码证据
# (ExportFunctions.java 的 stack/regs) 显示调用点前 `push ax` 且 `mov ax,imm`,
# 据此把栈参数提升为真正的 C 形参并在调用点补实参 (语义级恢复, 非地址特例)。
_IN_STACK_RE = re.compile(r"\bin_stack_0000([0-9a-fA-F]{4})\b")


def _reg_src_to_expr(src: str) -> str | None:
    """把机器码源操作数转成可编译 C 表达式 (常量/寄存器名), 否则 None."""
    s = (src or "").strip()
    if re.fullmatch(r"0x[0-9a-fA-F]+", s):
        return s
    if re.fullmatch(r"[0-9a-fA-F]{1,4}h", s):
        return "0x" + s[:-1]
    if re.fullmatch(r"[0-9]+", s):
        return s
    if re.fullmatch(r"(AX|BX|CX|DX|SI|DI|BP|AL|DL|AH|DH|BL|CL)", s, re.I):
        return None                       # 寄存器需调用者上下文, 交给上层
    return None


def promote_stack_args(functions: list[dict], export: dict,
                         abi: dict | None = None) -> int:
    """把函数体内未初始化的 `in_stack_*` 伪变量提升为形参, 并在调用点补实参.

    保守条件:
      - 仅处理被 << 8 位偏移 <= 0x40 的 in_stack (调用者参数, 非深层局部);
      - 被调函数原本 0 形参 (Ghidra 漏标);
      - 调用点有 stack 证据 (push), 且 push 源对应 regs 里的常量。
    返回恢复的调用点数量。
    """
    if not abi or not abi.get("enabled"):
        return 0
    by_name = {f["name"]: f for f in functions}
    # 被调函数签名表: name -> [param decl, ...] (用于推断 in_stack 的真实类型)
    sigs = {fn: split_params(fv.get("params", ""))
            for fn, fv in by_name.items() if fv.get("params")}
    changed = 0
    for f in functions:
        body = f.get("body") or ""
        offsets = sorted({int(m.group(1), 16) for m in _IN_STACK_RE.finditer(body)
                          if int(m.group(1), 16) <= 0x40})
        if not offsets:
            continue
        declared = split_params(f.get("params", ""))
        if declared:
            # G41: Ghidra 有时把栈参数函数误标为 __regcall(param_1,...),
            # 但 body 里这些形参根本没被使用 (只在 return 的 CONCAT 里出现),
            # 真参数全以 in_stack_* 出现. 这是原型与函数体自相矛盾: 清掉伪形参,
            # 走栈参数提升. 判据保守: 所有声明形参在非 return 行都 0 次使用.
            body_noret = "\n".join(l for l in body.splitlines() if "return" not in l)
            # G53: `char *param_1` 用 split()[-1] 会得到 `*param_1`, 正则匹配不到
            # body 里的 param_1 -> 误判指针形参"未使用", 清掉真实原型后把
            # in_stack_* 提升成冲突的 param_1 (E1151 连锁桩化调用者).
            pnames = []
            for p in declared:
                mm = re.search(r"\b(param_\d+)\b", p)
                if mm:
                    pnames.append(mm.group(1))
            if pnames and all(not re.search(r"\b" + re.escape(p) + r"\b", body_noret)
                              for p in pnames):
                f["params"] = ""
                declared = []
            else:
                continue                      # 真已有形参, 不重复提升
        # 类型推断: in_stack_N 作为实参传给某 callee 的第 k 个形参时,
        # 采用该形参的声明类型 (Ghidra 常把指针误标为 undefined2)。
        inferred: dict[str, str] = {}
        for var in (f"in_stack_{off:08x}" for off in offsets):
            for callee, params in sigs.items():
                for m in re.finditer(r"\b" + re.escape(callee) + r"\s*\(", body):
                    j, depth = m.end(), 1
                    while j < len(body) and depth:
                        if body[j] == "(": depth += 1
                        elif body[j] == ")": depth -= 1
                        j += 1
                    args = _split_top_args(body[m.end():j - 1])
                    for k, a in enumerate(args):
                        if a.strip() == var and k < len(params):
                            decl = re.sub(r"\bparam_\d+\b", "", params[k]).strip()
                            if decl and "*" in decl:
                                inferred[var] = decl
                            break
        # in_stack_00000002 -> param_1, 00000004 -> param_2 ...
        rename = {f"in_stack_{off:08x}": f"param_{i + 1}"
                  for i, off in enumerate(offsets)}
        # G65: 提升后的 param_N 由函数签名声明; 若体内仍留着 in_stack_N 的局部
        # 声明行, 删掉它并沿用其声明类型, 避免改名后 E1034 'param_N' already
        # defined 把整个函数编译失败桩化.
        decl_types: dict[str, str] = {}
        kept_lines = []
        for ln in body.splitlines(keepends=True):
            di = _decl_line_info(ln)
            if di and di[1] in rename and re.fullmatch(r"in_stack_[0-9a-fA-F]{8}", di[1]):
                decl_types[di[1]] = di[0]
                continue
            kept_lines.append(ln)
        body = "".join(kept_lines)
        for old, new in rename.items():
            body = re.sub(r"\b" + old + r"\b", new, body)
            decl = inferred.get(old) or decl_types.get(old) or "undefined2"
            rename[old] = (new, decl)          # 复用 rename 存 (新名, 类型)
        f["body"] = body
        f["params"] = ",".join(
            f"{rename[f'in_stack_{off:08x}'][1]} param_{i + 1}"
            for i, off in enumerate(offsets))
        f["loose"] = False
        # 调用点: 每个 caller 内, 按源码顺序收集对该函数的 0 参调用, 与该 caller
        # 的 calls 证据(按机器码顺序, 同源)一一对应, 用 push 栈参数补实参。
        nargs = len(offsets)
        target_sym = f["name"]
        pat = re.compile(r"\b" + re.escape(target_sym) + r"\s*\(\s*\)")
        for caller in functions:
            matches = list(pat.finditer(caller["body"]))
            if not matches:
                continue
            # 该 caller 调用 target_sym 的证据项 (按 calls 顺序)
            evs = []
            for c in caller.get("calls", []):
                nums = re.findall(r"[0-9a-fA-F]+", c.get("target", ""))
                if not nums:
                    continue
                off = int(nums[-1], 16) & 0xFFFF
                # 目标偏移是否等于本函数 entry 低16位
                try:
                    myoff = int(f.get("entry", "0x0"), 16) & 0xFFFF if f.get("entry") else None
                except (ValueError, TypeError):
                    myoff = None
                if myoff is not None and off == myoff:
                    evs.append(c)
            if not evs:
                continue
            replacements = []
            for c in evs[:len(matches)]:
                push_srcs = [p.strip() for p in (c.get("stack") or "").split(";") if p.strip()]
                regs = _parse_regs_evidence(c.get("regs", ""))
                args = []
                callee_params = split_params(f.get("params", ""))
                for idx, src in enumerate(reversed(push_srcs[:nargs])):  # push 右→左
                    val = regs.get(src.upper(), src)
                    # G45b: 栈证据文本偶尔混入 Ghidra 形参声明 (如 "undefined2 *param_1"),
                    # 直接当实参会 E1058 (typedef 当变量). 这类非标量 token 视为无证据,
                    # 退化成补 0, 避免把类型名写进调用点.
                    if re.search(r"\s", val) or re.search(
                            r"\b(undefined\d*|byte|word|dword|int|char|long|uint|void)\b", val):
                        val = "0"
                    # 常量传给指针形参时补强转 (C89 int→pointer 报 E1176)
                    decl = callee_params[idx] if idx < len(callee_params) else ""
                    if "*" in decl and re.fullmatch(r"0x[0-9a-fA-F]+|\d+", val):
                        ctype = re.sub(r"\bparam_\d+\b", "", decl).strip()
                        val = f"({ctype}){val}"
                    args.append(val)
                if len(args) < nargs:
                    args += ["0"] * (nargs - len(args))
                replacements.append(f"{target_sym}({','.join(args)})")
            # 从后往前替换, 避免偏移变化
            for m, new_call in zip(reversed(matches[:len(replacements)]),
                                   reversed(replacements)):
                caller["body"] = caller["body"][:m.start()] + new_call + caller["body"][m.end():]
                changed += 1
    return changed


# ---------------------------------------------------------------- G49 混合寄存器+栈参数恢复
# Watcom `__regcall` 函数前 4 个参数走 AX, DX, BX, CX, 第 5 个起在栈上 (callee
# 清栈). Ghidra 对 >4 参数的函数只把寄存器参数写进原型, 栈参数留成函数体内的
# `in_stack_0000xxxx` 伪变量 (按入口 SP 起算的字节偏移: near ret 从 2 起, far
# ret 从 4 起). 现有 `promote_stack_args` 只处理"没有真实寄存器形参"的函数;
# 对 f_317f/f_3069 这类"4 个寄存器形参 + 若干栈形参"的混合函数, in_stack_*
# 会变成未初始化局部 -> 调用方算出的长度/指针全是垃圾.
#
# 本阶段用双份证据恢复:
#   1) 函数体内 in_stack_* 的 Ghidra 声明类型 -> 追加为尾随 C 形参 (C 编译器
#      按 Watcom ABI 自动把第 5+ 参数放栈, 与 callee 端一致);
#   2) 原 exe 机器码逐函数符号执行: 跟踪 push/mov/lea/算术/分支, 在 CALL 前
#      取出压栈字序列, 按 (ghidra_offset - ret_bytes)/2 索引映射到对应形参,
#      转成调用者 C 上下文里的表达式 (局部变量/形参/绝对 DGROUP 内存/算术).
# 仅当某个候选函数的全部调用点都能被机器码证据完整解析时才提升, 否则原样保留
# (保守, 不制造新的半吊子原型). 仅影子模式启用 (绝对偏移 = SHADOW 偏移).
# 类型: 允许 const/static/volatile + 1~2 个类型词 (如 `unsigned short`),
# 但不能用贪婪 \w* 吞掉形如 `aiStack_14` 的变量名下划线部分:
# 变量名必须以字母或数字结尾的合法标识符整体匹配, 类型词之间用空白分隔,
# 且类型段不吞入形如 `xxxStack_14` 的标识符 (其末尾小写词紧挨下划线).
_MIXED_TYPE_TOKEN = r"(?:unsigned|signed|short|long|int|char|void|byte|word|dword|bool|float|double|undefined\d*|uint\w*|[A-Z][A-Za-z0-9_]*)"
_MIXED_DECL_RE = re.compile(
    r"^\s*((?:(?:const|static|volatile)\s+)*" + _MIXED_TYPE_TOKEN +
    r"(?:\s+" + _MIXED_TYPE_TOKEN + r")*)"
    r"\s*(\*+)?\s*([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*;\s*$")
_STACK_SUFFIX_RE = re.compile(r"(?:[Ss]tack[Yy]?_?|local_)([0-9a-fA-F]+)$")
_MIXED_KEYWORDS = {"return", "goto", "break", "continue", "else", "if", "while",
                   "for", "switch", "case", "default", "do", "sizeof"}
_CAP_REG16 = {
    "ax": "AX", "al": "AX", "ah": "AX", "bx": "BX", "bl": "BX", "bh": "BX",
    "cx": "CX", "cl": "CX", "ch": "CX", "dx": "DX", "dl": "DX", "dh": "DX",
    "si": "SI", "di": "DI", "bp": "BP", "sp": "SP",
}


def _decl_line_info(line: str):
    """C 局部声明行 -> (decl_type, name, is_ptr, is_array) 或 None."""
    m = _MIXED_DECL_RE.match(line)
    if not m:
        return None
    base = m.group(1).strip()
    if base.split()[0] in _MIXED_KEYWORDS:
        return None
    stars = m.group(2) or ""
    name = m.group(3)
    arr = m.group(4)
    dtype = re.sub(r"\s+", " ", (base + (" " + stars if stars else "")).strip())
    return dtype, name, ("*" in stars), bool(arr)


def _decl_type_name(decl: str):
    """形参声明 -> (type_without_name, name)."""
    d = decl.strip()
    m = re.match(r"^(.*?)([A-Za-z_]\w*)\s*(\[[^\]]*\])?\s*$", d)
    if not m:
        return d, f"param_x"
    t = m.group(1).strip()
    if m.group(3):
        t = (t + " *").strip()
    return re.sub(r"\s+", " ", t), m.group(2)


def _mixed_hex(v: int) -> str:
    return f"0x{v:x}" if v > 9 else str(v)


def promote_mixed_stack_args(functions: list[dict], export: dict,
                             orig_exe: str | None, load_base: int,
                             smap: dict[str, str], shadow_ok: bool,
                             dseg_raw: int | None = None,
                             debug: bool = False) -> dict:
    """G49: 恢复混合寄存器+栈参数函数的尾随栈形参与调用点实参.

    见上方注释. 返回 {"enabled","promoted","calls","unresolved","skipped"}.
    """
    res: dict = {"enabled": False, "promoted": [], "calls": [],
                 "unresolved": [], "skipped": []}
    if not orig_exe or not Path(orig_exe).exists() or not shadow_ok:
        res["gap"] = "no orig_exe / shadow_mem required"
        return res
    try:
        import capstone
        from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
        from machine_flow import read_mz_image
    except Exception as e:                                   # pragma: no cover
        res["gap"] = f"capstone/machine_flow: {type(e).__name__}: {e}"
        return res
    img = read_mz_image(orig_exe)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    md.detail = True
    by_name = {f["name"]: f for f in functions}
    orig_ef = {ef["name"]: ef for ef in export.get("functions", [])}
    ef_size: dict[str, int] = {}
    for _on, _ef in orig_ef.items():
        _sn = smap.get(_on, _on)
        ef_size[_sn] = max(ef_size.get(_sn, 0), int(_ef.get("size") or 0))
    flat2callee: dict[int, str] = {}
    entry_flats: list[int] = []
    for ef in export.get("functions", []):
        try:
            flat = int(str(ef["entry"]), 16)
        except (ValueError, TypeError):
            continue
        flat2callee[flat] = smap.get(ef["name"], ef["name"])
        entry_flats.append(flat)
    sorted_entries = sorted(set(entry_flats))

    # G62: Ghidra 偶尔会在同一个真实函数体内切出一个「重叠入口碎片」
    # (如入口函数 FUN_1000_0000 size=6, 紧接着 FUN_1000_0006 从 0x10006 起
    # 继续同一段代码). 碎片函数的伪代码依赖未定义的 unaff_BP (Ghidra 无法从
    # 自己入口建立栈帧), 它不是真实函数边界; 计算机器证据窗口时若紧邻入口
    # 正是这种碎片, 必须把窗口延续到下一个真正的函数入口, 否则入口函数的
    # 调用点 (如 lcall 0x1004a) 会被 6 字节截断, 被调函数的栈参证据随之
    # 失联并被 in_stack 守卫误桩化.
    frag_entries: set[int] = set()
    for _ef in export.get("functions", []):
        if "unaff_BP" in (_ef.get("pseudocode") or ""):
            try:
                frag_entries.add(int(str(_ef["entry"]), 16))
            except (ValueError, TypeError):
                pass

    def _has_flow_terminator(start_flat: int, end_flat: int) -> bool:
        """窗口内是否遇到 ret*/jmp 等终止指令 (未遇到说明代码继续顺序落入下段)."""
        if end_flat <= start_flat:
            return False
        off = start_flat - load_base
        end = min(end_flat, load_base + len(img)) - load_base
        if off < 0 or end <= off:
            return False
        try:
            for ins in md.disasm(img[off:end], start_flat):
                mn = ins.mnemonic.lower()
                if mn.startswith("ret") or mn == "jmp":
                    return True
        except Exception:
            pass
        return False

    def _caller_bounds(entry_flat: int, size: int) -> tuple[int, int]:
        """G60/G62: 调用者机器证据窗口只取 Ghidra 已知函数体范围.

        G59 把窗口无条件扩到 0x400 会串入相邻函数的 CALL/压栈事件; G60 改为
        按 Ghidra size 截断并取下一入口作上限. G62 修正 G60 的过度截断:
        当紧邻入口是依赖 unaff_BP 的重叠碎片时, 它不构成真实函数边界,
        窗口应延续到下一个真正的函数入口 (仍受 0x100 上限约束).
        G62 还修正了第二个返回值语义: 必须是**窗口长度**(hi - 入口), 不能
        是相对 load_base 的结束偏移 — 后者让所有非入口函数的窗口膨胀到
        数万字节 (实测 f_1000_5f39 11 字节函数因此扫进 0x18152 的别家 CALL).
        另外若窗口刚好被下一入口截断且窗口内没有 ret/jmp, 说明当前入口只是
        顺序落入下一入口前的前缀碎片 (如 3 字节的 `mov ax,imm`), 窗口继续
        延伸到再下一个真实入口 (仍受 0x100 上限).
        """
        off = entry_flat - load_base
        if off < 0 or off >= len(img):
            return 0, 0
        import bisect as _bisect
        i = _bisect.bisect_right(sorted_entries, entry_flat)
        raw_nxt = sorted_entries[i] if i < len(sorted_entries) else None
        nxt = load_base + len(img)
        for j in range(i, len(sorted_entries)):
            if sorted_entries[j] not in frag_entries:
                nxt = sorted_entries[j]
                break
        span = size if 0 < size <= 0x1000 else 0
        if span < 0x20:
            if raw_nxt is not None and raw_nxt in frag_entries \
                    and raw_nxt <= entry_flat + 0x20:
                hi = min(nxt, entry_flat + 0x100)
            else:
                hi = min(entry_flat + 0x20, nxt)
        else:
            hi = min(entry_flat + span, nxt)
        hi = min(hi, load_base + len(img))
        if raw_nxt is not None and hi >= raw_nxt \
                and not _has_flow_terminator(entry_flat, hi):
            k = _bisect.bisect_right(sorted_entries, raw_nxt)
            nxt2 = load_base + len(img)
            while k < len(sorted_entries):
                if sorted_entries[k] not in frag_entries:
                    nxt2 = sorted_entries[k]
                    break
                k += 1
            hi = min(nxt2, entry_flat + 0x100, load_base + len(img))
        return off, max(0, hi - entry_flat)

    def _ret_info(entry_flat: int, size: int) -> tuple[int, int]:
        """返回 (返回地址字节数, ret imm16 带出的栈参数字节数)."""
        off = entry_flat - load_base
        if off < 0 or off >= len(img):
            return 2, 0
        end = min(len(img), off + (size if 0 < size <= 0x1000 else 0x200))
        for ins in md.disasm(img[off:end], entry_flat):
            mn = ins.mnemonic.lower()
            if mn.startswith("ret"):
                extra = 0
                if ins.operands and ins.operands[0].type == X86_OP_IMM:
                    extra = ins.operands[0].imm & 0xFFFF
                return (4 if mn.startswith("retf") or mn == "lret" else 2), extra
        return 2, 0

    def _callee_ret_bytes(entry_flat: int, size: int) -> int:
        return _ret_info(entry_flat, size)[0]

    def _reads_stack_args(entry_flat: int, size: int,
                          ret_bytes: int, ret_extra: int) -> bool:
        """序言之后机器码是否真的读了 callee-cleanup 声明的自身栈参槽.

        避免仅凭 `ret imm16` 就把所有函数都当混合栈参候选 (会无谓扩大改写面).
        """
        off = entry_flat - load_base
        if off < 0 or off >= len(img):
            return False
        end = min(len(img), off + (size if 0 < size <= 0x1000 else 0x200))
        insns = list(md.disasm(img[off:end], entry_flat))
        frame = 0
        for ins in insns[:24]:
            mn = ins.mnemonic.lower()
            if mn in ("inc", "dec", "nop", "cld"):
                continue
            if mn == "push":
                frame += 2
                continue
            if mn == "mov" and len(ins.operands) == 2                     and ins.operands[0].type == X86_OP_REG                     and ins.operands[1].type == X86_OP_REG                     and ins.reg_name(ins.operands[0].reg).lower() == "bp"                     and ins.reg_name(ins.operands[1].reg).lower() == "sp":
                break
            if mn == "push":
                continue
            break
        lo = frame + ret_bytes
        hi = lo + ret_extra
        for ins in insns:
            mn = ins.mnemonic.lower()
            ops = ins.operands
            if mn == "push" and len(ops) == 1 and ops[0].type == X86_OP_MEM:
                m = ops[0].mem
                if m.base and ins.reg_name(m.base).lower() == "bp" and lo <= m.disp < hi:
                    return True
            if mn.startswith("mov") and len(ops) == 2 and ops[1].type == X86_OP_MEM:
                m = ops[1].mem
                if m.base and ins.reg_name(m.base).lower() == "bp" and lo <= m.disp < hi:
                    return True
            if mn.startswith("ret"):
                break
        return False

    # ---- 阶段 1: 候选函数与形参规划 ----
    cands: dict[str, dict] = {}
    for f in functions:
        body = f.get("body") or ""
        offs = sorted({int(m.group(1), 16) for m in _IN_STACK_RE.finditer(body)
                       if 2 <= int(m.group(1), 16) <= 0x40})
        existing = split_params(f.get("params", ""))
        if not existing:
            continue                                  # 已由 promote_stack_args 处理
        entry = f.get("entry")
        if not entry:
            continue
        try:
            entry_flat = int(str(entry), 16)
        except (ValueError, TypeError):
            continue
        ef = orig_ef.get(f.get("orig") or "")
        size = int(ef.get("size") or 0) if ef else 0
        ret_bytes, ret_extra = _ret_info(entry_flat, size)
        synthesized = False
        if not offs and ret_extra > 0 and _reads_stack_args(entry_flat, size, ret_bytes, ret_extra):
            # G59: Ghidra 对「只把栈参原样转发给下层、函数体不解引用」的函数
            # 连 in_stack_* 局部变量都不生成, 但机器码 `ret imm16` 明确记录了
            # 栈参数字节数 (Watcom callee-cleanup). 按 16 位槽补出漏标的形参,
            # 否则这类转发函数既拿不到自己的栈参, 又会因调用点证据缺失否决
            # 被调函数的实参提升.
            synthesized = True
            offs = [ret_bytes + 2 * i for i in range(ret_extra // 2)]
        if all(o > 4 for o in offs) and ret_bytes == 2:
            ret_bytes = 4                             # 首槽为 4 的通常 far 函数
        ok_align = all(o >= ret_bytes and (o - ret_bytes) % 2 == 0 for o in offs)
        if not ok_align:
            res["skipped"].append({"func": f["name"], "why": "offset/ret misalign"})
            continue
        decls = {}
        for ln in body.splitlines():
            di = _decl_line_info(ln)
            if di:
                decls[di[1]] = di
        used = set(re.findall(r"\b[A-Za-z_]\w*\b", body))
        n_reg = len(existing)
        params = []
        for i, o in enumerate(offs):
            old = f"in_stack_{o:08x}"
            di = decls.get(old)
            if di:
                dtype, _, is_ptr, is_array = di
            else:
                dtype, is_ptr, is_array = "undefined2", False, False
            if synthesized:
                dtype, is_ptr, is_array = "undefined2", False, False
                nm = old
            else:
                nm = f"param_{n_reg + i + 1}"
                while nm in used:
                    nm += "_"
                used.add(nm)
            params.append({"offset": o, "old": old, "name": nm,
                           "type": dtype, "is_ptr": is_ptr, "is_array": is_array})
        cands[f["name"]] = {
            "f": f, "entry": entry_flat, "size": size, "ret_bytes": ret_bytes,
            "params": params, "n_reg": n_reg, "decls": decls,
            "existing": existing, "synthesized": synthesized,
        }

    if not cands:
        return res
    cand_names = set(cands)

    # ---- 阶段 2: 调用者机器码符号执行 ----
    def _c_calls(body: str, names: set[str]) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", body):
            nm = m.group(1)
            if nm not in names:
                continue
            j, depth, quote = m.end(), 1, None
            L = len(body)
            while j < L and depth:
                ch = body[j]
                if quote:
                    if ch == "\\" and j + 1 < L:
                        j += 2
                        continue
                    if ch == quote:
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            if depth:
                continue
            inner = body[m.end():j - 1]
            out.setdefault(nm, []).append({
                "name_start": m.start(), "lp": m.end() - 1, "rp": j - 1,
                "args": _split_top_args(inner) if inner.strip() else [],
            })
        return out

    def _preserved_regs(callee_flat: int) -> set[str]:
        off = callee_flat - load_base
        if off < 0 or off >= len(img):
            return set()
        regs = set()
        for k, ins in enumerate(md.disasm(img[off:off + 40], callee_flat)):
            if k > 12:
                break
            mn = ins.mnemonic.lower()
            if mn in ("inc", "dec", "nop", "cld"):
                continue
            if mn == "push" and ins.operands:
                op = ins.operands[0]
                if op.type == X86_OP_REG:
                    rn = ins.reg_name(op.reg).lower()
                    if rn in _CAP_REG16:
                        regs.add(_CAP_REG16[rn])
                continue
            if mn == "mov" and len(ins.operands) == 2 \
                    and ins.operands[0].type == X86_OP_REG \
                    and ins.operands[1].type == X86_OP_REG:
                d = ins.reg_name(ins.operands[0].reg).lower()
                s = ins.reg_name(ins.operands[1].reg).lower()
                if d == "bp" and s == "sp":
                    break
                continue
            if mn in ("sub", "add") and ins.operands and ins.operands[0].type == X86_OP_REG:
                rn = ins.reg_name(ins.operands[0].reg).lower()
                if rn in ("sp", "bp"):
                    continue
            break
        return regs

    _pres_cache: dict[int, set[str]] = {}

    def _frame_bias(insns) -> int:
        pushes = 0
        for ins in insns[:24]:
            mn = ins.mnemonic.lower()
            if mn in ("inc", "dec", "nop"):
                continue
            if mn == "push":
                pushes += 1
                continue
            if mn == "mov" and len(ins.operands) == 2 \
                    and ins.operands[0].type == X86_OP_REG \
                    and ins.operands[1].type == X86_OP_REG:
                d = ins.reg_name(ins.operands[0].reg).lower()
                s = ins.reg_name(ins.operands[1].reg).lower()
                if d == "bp" and s == "sp":
                    return pushes * 2
                if d in ("si", "di") and s in ("bp", "sp"):
                    continue
            if mn in ("push",):
                continue
            break
        return pushes * 2 if pushes else 0

    def _build_bp_map(f: dict, frame: int, self_plan: dict | None,
                      body: str) -> dict[int, dict]:
        bp: dict[int, dict] = {}
        for ln in body.splitlines():
            di = _decl_line_info(ln)
            if not di:
                continue
            dtype, name, is_ptr, is_array = di
            m = _STACK_SUFFIX_RE.search(name)
            if m:
                suf = int(m.group(1), 16)
            else:
                mi = re.match(r"in_stack_([0-9a-fA-F]{8})$", name)
                if not mi:
                    continue
                suf = -int(mi.group(1), 16)   # 占位: 由下面统一换算
                disp = int(mi.group(1), 16) + frame
                bp[disp] = {"name": name, "type": dtype, "is_ptr": is_ptr,
                            "is_array": is_array}
                continue
            bp[frame - suf] = {"name": name, "type": dtype,
                               "is_ptr": is_ptr, "is_array": is_array}
        if self_plan:
            for p in self_plan["params"]:
                disp = p["offset"] + frame
                bp[disp] = {"name": p["name"], "type": p["type"],
                            "is_ptr": p["is_ptr"], "is_array": p["is_array"]}
        return bp

    def _reg_params(f: dict, self_plan: dict | None):
        """入口寄存器槽 -> 调用者 C 形参节点 (前 4 个寄存器参数)."""
        params = (self_plan or {}).get("existing") or split_params(f.get("params", ""))
        out = {}
        slots = [("AX", 0), ("DX", 1), ("BX", 2), ("CX", 3)]
        for reg, idx in slots:
            if idx < len(params):
                t, nm = _decl_type_name(params[idx])
                out[reg] = _mk_var(nm, t)
        return out

    def _mk_var(name: str, dtype: str):
        return ("v", name, dtype, ("*" in dtype))

    # 机器码符号执行
    def _analyze_caller(f: dict):
        body = f.get("body") or ""
        calls_info: dict[str, list[dict]] = _c_calls(body, cand_names)
        if not calls_info:
            return None
        entry = f.get("entry")
        if not entry:
            return None
        try:
            entry_flat = int(str(entry), 16)
        except (ValueError, TypeError):
            return None
        ef = orig_ef.get(f.get("orig") or "")
        size = int(ef.get("size") or 0) if ef else 0
        off, win = _caller_bounds(entry_flat, size)
        if win <= 0:
            return None
        insns = list(md.disasm(img[off:off + win], entry_flat))
        if not insns:
            return None
        # G62: 只按 size 截断会漏掉「短碎片 + 共享尾部」的真实调用点 (edit 的
        # f_1000_5f39 11 字节: push bx/cx; mov [7b76],1202; jmp 0x15ef1, 尾部
        # 3 个 lcall 落在前一个 Ghidra 函数区间内). 这里只沿**显式跳转目标**
        # 补充解码, 不线性盲扫: 目标必须是已知函数入口以外的地址且距入口
        # <=0x400 (共享尾/分支块), 每块以 ret/jmp 或下一入口为界. 这样既不
        # 串入邻函数, 又能恢复碎片真实控制流里的调用证据.
        addr2idx = {ins.address: i for i, ins in enumerate(insns)}
        known_entries = set(sorted_entries)

        def _add_cfg_block(start_flat: int):
            if start_flat in addr2idx or start_flat in known_entries:
                return
            toff = start_flat - load_base
            if toff < 0 or toff >= len(img):
                return
            import bisect as _b2
            k = _b2.bisect_right(sorted_entries, start_flat)
            nxt_e = sorted_entries[k] if k < len(sorted_entries) else load_base + len(img)
            end = min(nxt_e, load_base + len(img), start_flat + 0x100)
            for ins2 in md.disasm(img[toff:end - load_base], start_flat):
                if ins2.address in addr2idx:
                    break
                addr2idx[ins2.address] = len(insns)
                insns.append(ins2)
                mn2 = ins2.mnemonic.lower()
                if mn2.startswith("ret") or (mn2 == "jmp" and ins2.operands
                        and ins2.operands[0].type == X86_OP_IMM):
                    break
                if ins2.address + ins2.size >= end:
                    break

        _scan_i = 0
        while _scan_i < len(insns):
            _ins = insns[_scan_i]
            _scan_i += 1
            _mn = _ins.mnemonic.lower()
            if _mn.startswith("j") and _ins.operands \
                    and _ins.operands[0].type == X86_OP_IMM:
                _t = _ins.operands[0].imm & 0xFFFFFFFF
                if _t not in addr2idx and _t not in known_entries \
                        and abs(_t - entry_flat) <= 0x400 \
                        and load_base <= _t < load_base + len(img):
                    _add_cfg_block(_t)
        frame = _frame_bias(insns)
        self_plan = cands.get(f["name"])
        bp_map = _build_bp_map(f, frame, self_plan, body)
        entry_regs = _reg_params(f, self_plan)

        def _bp_load(disp: int):
            info = bp_map.get(disp)
            if not info:
                return None
            expr = ("m", info["name"], info["type"], info["is_ptr"], info["is_array"])
            return expr

        def _bp_addr(disp: int):
            info = bp_map.get(disp)
            if not info:
                if disp < 0:
                    # Ghidra 对「写入后直接把栈缓冲地址传给下层、自身不解引用」
                    # 的局部栈区可能连局部变量都不生成; 按机器码 [bp-d] 合成
                    # 对应局部数组名, 并在阶段 4a 后补上声明 (真实栈内存, 非造假).
                    nm = f"local_{(-disp):x}"
                    synth_locals.add((f["name"], nm))
                    return ("aa", nm, "undefined1")
                return None
            if info["is_array"]:
                return ("aa", info["name"], info["type"])
            return ("av", info["name"], info["type"])

        def _mem_read(ins, op, regs):
            if op.type != X86_OP_MEM:
                return None
            m = op.mem
            base = ins.reg_name(m.base).lower() if m.base else ""
            index = ins.reg_name(m.index).lower() if m.index else ""
            if index:
                return None
            if base == "bp":
                if op.size == 1:
                    return None
                return _bp_load(m.disp)
            if not base:
                if op.size == 1:
                    return None
                return ("g", m.disp & 0xFFFF)
            return None

        def _is_val(node) -> bool:
            return node is not None

        def _binary(op: str, a, b):
            if a is None or b is None:
                return None
            if a[0] == "c" and b[0] == "c":
                return ("c", _alu_const(op, a[1], b[1]))
            return ("bin", op, a, b)

        def _alu_const(op, a, b):
            a &= 0xFFFF
            b &= 0xFFFF
            if op == "+": return (a + b) & 0xFFFF
            if op == "-": return (a - b) & 0xFFFF
            if op == "&": return a & b
            if op == "|": return a | b
            if op == "^": return a ^ b
            if op == "<<": return (a << (b & 15)) & 0xFFFF
            if op == ">>": return (a >> (b & 15)) & 0xFFFF
            return 0

        def _set8(parent: str, part: str, val):
            regs[parent] = None

        states: dict[int, tuple] = {entry_flat: (dict(entry_regs), ())}
        work = [entry_flat]
        events: list[dict] = []
        ev_index: dict[tuple, dict] = {}
        steps = 0
        while work and steps < 20000:
            addr = work.pop()
            steps += 1
            st = states.get(addr)
            idx = addr2idx.get(addr)
            if st is None or idx is None:
                continue
            regs, pushes = st
            ins = insns[idx]
            mn = ins.mnemonic.lower()
            ops = ins.operands
            nxt = ins.address + ins.size
            if nxt not in addr2idx:
                nxt = None
            # 状态传播辅助
            def prop(target, nregs, npush):
                if target is None or target not in addr2idx:
                    return
                old = states.get(target)
                if old is None:
                    states[target] = (dict(nregs), npush)
                    work.append(target)
                    return
                oregs, opush = old
                mregs = {}
                for k in set(oregs) | set(nregs):
                    va = oregs.get(k)
                    vb = nregs.get(k)
                    mregs[k] = va if va == vb else None
                if opush is not None and npush is not None and len(opush) == len(npush):
                    mp = tuple(x if x == y else None for x, y in zip(opush, npush))
                else:
                    mp = None
                if mregs != oregs or mp != opush:
                    states[target] = (mregs, mp)
                    work.append(target)

            def fall(nregs, npush):
                prop(nxt, nregs, npush)

            # ---- 语义 ----
            if mn == "push":
                val = None
                if ops:
                    op = ops[0]
                    if op.type == X86_OP_REG:
                        rn = ins.reg_name(op.reg).lower()
                        if rn == "cs":
                            # G54: `push cs; call near` 的 CS 是 far 调用返回段压栈,
                            # 不是传给被调函数的栈实参; 标记后在 call 事件里剥掉.
                            val = ("seg", "cs")
                        elif rn == "ss" and dseg_raw is not None:
                            # shadow_mem 下 SS=DS=DGROUP, push ss 传入的就是 DGROUP 段
                            val = ("c", dseg_raw)
                        elif rn in _CAP_REG16:
                            val = regs.get(_CAP_REG16[rn])
                    elif op.type == X86_OP_IMM:
                        val = ("c", op.imm & 0xFFFF)
                    elif op.type == X86_OP_MEM:
                        val = _mem_read(ins, op, regs)
                np = (pushes + (val,)) if pushes is not None else None
                fall(regs, np)
                continue
            if mn == "pop":
                nregs = dict(regs)
                if ops and ops[0].type == X86_OP_REG:
                    rn = ins.reg_name(ops[0].reg).lower()
                    if rn in _CAP_REG16:
                        val = pushes[-1] if pushes else None
                        nregs[_CAP_REG16[rn]] = val
                np = pushes[:-1] if pushes else ()
                fall(nregs, np)
                continue
            if mn == "mov" and len(ops) == 2:
                d, s = ops
                nregs = dict(regs)
                if d.type == X86_OP_REG:
                    dn = ins.reg_name(d.reg).lower()
                    if dn in ("bp", "sp") and s.type == X86_OP_REG \
                            and ins.reg_name(s.reg).lower() in ("bp", "sp"):
                        # 序言/尾声重建栈指针: 之前 push 的是保存寄存器, 不是调用实参
                        pushes = ()
                    if dn in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
                        if s.type == X86_OP_REG:
                            sn = ins.reg_name(s.reg).lower()
                            nregs[_CAP_REG16[dn]] = regs.get(_CAP_REG16.get(sn, ""), None)
                        elif s.type == X86_OP_IMM:
                            nregs[_CAP_REG16[dn]] = ("c", s.imm & 0xFFFF)
                        elif s.type == X86_OP_MEM:
                            if s.mem.segment and ins.reg_name(s.mem.segment).lower() not in ("ds",):
                                nregs[_CAP_REG16[dn]] = None
                            else:
                                nregs[_CAP_REG16[dn]] = _mem_read(ins, s, regs)
                        else:
                            nregs[_CAP_REG16[dn]] = None
                    elif d.size == 1:
                        parent = _CAP_REG16.get(dn)
                        if parent:
                            if s.type == X86_OP_REG or s.type == X86_OP_IMM:
                                nregs[parent] = None
                fall(nregs, pushes)
                continue
            if mn == "lea" and len(ops) == 2 and ops[0].type == X86_OP_REG:
                d, s = ops
                nregs = dict(regs)
                dn = ins.reg_name(d.reg).lower()
                val = None
                if s.type == X86_OP_MEM and not s.mem.index:
                    base = ins.reg_name(s.mem.base).lower() if s.mem.base else ""
                    if base == "bp":
                        val = _bp_addr(s.mem.disp)
                    elif base in ("si", "di", "bx"):
                        bv = regs.get(_CAP_REG16[base])
                        if bv is not None and s.mem.disp:
                            val = _binary("+", bv, ("c", s.mem.disp & 0xFFFF))
                        else:
                            val = bv
                    elif not base:
                        val = ("c", s.mem.disp & 0xFFFF)
                if dn in _CAP_REG16 and _CAP_REG16[dn]:
                    nregs[_CAP_REG16[dn]] = val
                fall(nregs, pushes)
                continue
            if mn in ("xor", "sub") and len(ops) == 2 and ops[0].type == X86_OP_REG \
                    and ops[1].type == X86_OP_REG and ops[0].reg == ops[1].reg:
                d = ops[0]
                dn = ins.reg_name(d.reg).lower()
                nregs = dict(regs)
                if dn in _CAP_REG16:
                    if d.size == 2:
                        nregs[_CAP_REG16[dn]] = ("c", 0)
                    else:
                        # 8 位清零: 仅低字节清零
                        parent = _CAP_REG16[dn]
                        old = nregs.get(parent)
                        if parent == "AX" and dn in ("al", "ah"):
                            keep = 0xFF00 if dn == "al" else 0x00FF
                            if old and old[0] == "c":
                                nregs[parent] = ("c", old[1] & keep)
                            elif old is not None:
                                nregs[parent] = ("and", old, ("c", keep))
                            else:
                                nregs[parent] = None
                        else:
                            nregs[parent] = None
                fall(nregs, pushes)
                continue
            if mn in ("add", "adc", "sub", "sbb", "and", "or", "xor", "shl", "sal",
                      "shr", "sar"):
                if ops and ops[0].type == X86_OP_REG:
                    d, s = ops[0], (ops[1] if len(ops) > 1 else None)
                    dn = ins.reg_name(d.reg).lower()
                    nregs = dict(regs)
                    opmap = {"add": "+", "sub": "-", "and": "&", "or": "|",
                             "xor": "^", "shl": "<<", "sal": "<<",
                             "shr": ">>", "sar": ">>"}
                    if d.size == 2 and dn in _CAP_REG16:
                        a = regs.get(_CAP_REG16[dn])
                        b = None
                        if s is not None:
                            if s.type == X86_OP_IMM:
                                b = ("c", s.imm & 0xFFFF)
                            elif s.type == X86_OP_REG:
                                sn = ins.reg_name(s.reg).lower()
                                b = regs.get(_CAP_REG16.get(sn, ""))
                        if mn in ("adc", "sbb"):
                            nregs[_CAP_REG16[dn]] = None
                        elif mn in opmap:
                            nregs[_CAP_REG16[dn]] = _binary(opmap[mn], a, b)
                        else:
                            nregs[_CAP_REG16[dn]] = None
                    elif d.size == 1:
                        parent = _CAP_REG16.get(dn)
                        if parent == "AX" and mn == "and" and s is not None \
                                and s.type == X86_OP_IMM:
                            old = nregs.get(parent)
                            if old and old[0] == "c":
                                nregs[parent] = ("c", old[1] & (0xFF00 | (s.imm & 0xFF)))
                            elif old is not None:
                                nregs[parent] = ("and", old, ("c", 0xFF00 | (s.imm & 0xFF)))
                            else:
                                nregs[parent] = None
                        else:
                            nregs[parent] = None
                    else:
                        nregs[_CAP_REG16.get(dn, dn)] = None
                    fall(nregs, pushes)
                    continue
            if mn in ("inc", "dec") and ops and ops[0].type == X86_OP_REG:
                d = ops[0]
                dn = ins.reg_name(d.reg).lower()
                nregs = dict(regs)
                if d.size == 2 and dn in _CAP_REG16:
                    a = regs.get(_CAP_REG16[dn])
                    nregs[_CAP_REG16[dn]] = _binary("+" if mn == "inc" else "-",
                                                    a, ("c", 1))
                elif dn in _CAP_REG16:
                    nregs[_CAP_REG16[dn]] = None
                fall(nregs, pushes)
                continue
            if mn == "call" and ops and ops[0].type == X86_OP_IMM:
                target = ops[0].imm & 0xFFFFFFFF
                mem = list(reversed(pushes)) if pushes is not None else None
                if mem and mem[0] == ("seg", "cs"):
                    mem = mem[1:]
                cname = flat2callee.get(target)
                if cname in cand_names:
                    ev = {"site": addr, "callee": cname, "mem": mem,
                          "caller": f["name"]}
                    # 同一指令经控制流汇合会被多次访问 (保守传播那条状态全 None);
                    # 保留信息最全的一条, 避免重复事件破坏与 C 调用点的一一配对.
                    key = (f["name"], cname, addr)
                    old = ev_index.get(key)
                    if old is None:
                        ev_index[key] = ev
                        events.append(ev)
                    else:
                        def _score(e):
                            m = e.get("mem")
                            return (-1 if m is None
                                    else sum(1 for x in m if x is not None))
                        if _score(ev) > _score(old):
                            old["mem"] = ev["mem"]
                nregs = dict(regs)
                pres = _pres_cache.get(target)
                if pres is None:
                    pres = _preserved_regs(target)
                    _pres_cache[target] = pres
                # 被调函数序言 push 了某寄存器 => 返回时原值恢复, 不能当返回值覆盖.
                if "AX" not in pres:
                    nregs["AX"] = ("ret", addr, "lo")
                if "DX" not in pres:
                    nregs["DX"] = ("ret", addr, "hi")
                for r in ("BX", "CX", "SI", "DI"):
                    if r not in pres:
                        nregs[r] = None
                fall(nregs, ())
                continue
            if mn == "lcall":
                # 远调用 (9A seg:off): 操作数在 capstone 里是 [seg, off] 两个立即数,
                # 目标同样可能落在候选混合参数函数上; 之前只认近 call 导致
                # 调用点证据缺失 (promote 跳过 -> G54b 把被测函数桩化).
                if len(ops) >= 2 and ops[0].type == X86_OP_IMM \
                        and ops[1].type == X86_OP_IMM:
                    segv = ops[0].imm & 0xFFFF
                    offv = ops[1].imm & 0xFFFF
                    target = load_base + ((segv * 16 + offv) & 0xFFFFF)
                    mem = list(reversed(pushes)) if pushes is not None else None
                    cname = flat2callee.get(target)
                    if cname in cand_names:
                        ev = {"site": addr, "callee": cname, "mem": mem,
                              "caller": f["name"]}
                        key = (f["name"], cname, addr)
                        old = ev_index.get(key)
                        if old is None:
                            ev_index[key] = ev
                            events.append(ev)
                        else:
                            def _score(e):
                                m = e.get("mem")
                                return (-1 if m is None
                                        else sum(1 for x in m if x is not None))
                            if _score(ev) > _score(old):
                                old["mem"] = ev["mem"]
                fall({k: None for k in regs}, ())
                continue
            if mn.startswith("j"):
                if ops and ops[0].type == X86_OP_IMM:
                    tgt = ops[0].imm & 0xFFFFFFFF
                    if mn == "jmp":
                        prop(tgt, dict(regs), pushes)
                    else:
                        prop(tgt, dict(regs), pushes)
                        fall(regs, pushes)
                else:
                    fall({k: None for k in regs}, None)
                continue
            if mn.startswith("ret"):
                continue
            if mn in ("lds", "les", "lds", "lgs", "lfs"):
                nregs = dict(regs)
                if ops and ops[0].type == X86_OP_REG:
                    rn = ins.reg_name(ops[0].reg).lower()
                    if rn in _CAP_REG16:
                        nregs[_CAP_REG16[rn]] = None
                nregs["ES"] = None
                fall(nregs, pushes)
                continue
            if mn in ("movs", "movsw", "movsb", "stos", "stosw", "stosb",
                      "cmps", "cmpsw", "cmpsb", "scas", "scasw", "scasb",
                      "rep movsw", "rep movsb", "repne movsb", "repe cmpsb"):
                nregs = dict(regs)
                if "movs" in mn:
                    nregs["SI"] = None
                    nregs["DI"] = None
                    if mn.startswith("rep"):
                        nregs["CX"] = None
                fall(nregs, pushes)
                continue
            if mn in ("cmp", "test", "clc", "stc", "cld", "std", "nop", "pushf", "popf",
                      "cbw", "cwd", "xchg", "hlt", "wait"):
                if mn in ("cbw",):
                    fall({**regs, "AX": None}, pushes)
                    continue
                if mn == "cwd":
                    fall({**regs, "DX": None}, pushes)
                    continue
                if mn == "xchg":
                    fall({**regs, "AX": None, "DX": None}, pushes)
                    continue
                fall(regs, pushes)
                continue
            # 未知指令: 保守清掉其写入的寄存器
            nregs = dict(regs)
            try:
                _, wr = ins.regs_access()
                for rid in wr:
                    rn = ins.reg_name(rid).lower()
                    if rn in _CAP_REG16:
                        nregs[_CAP_REG16[rn]] = None
            except Exception:
                for k in list(nregs):
                    nregs[k] = None
            fall(nregs, pushes)
        events.sort(key=lambda e: e["site"])
        return {"events": events, "c_calls": calls_info, "body": body}

    def _linear_fallback_events(caller_name: str, cname: str, need: int):
        cf = by_name.get(caller_name)
        ce = cf.get("entry") if cf else None
        if not ce:
            return []
        try:
            centry = int(str(ce), 16)
        except (ValueError, TypeError):
            return []
        target = cands[cname]["entry"]
        lo_off, win = _caller_bounds(centry, int(ef_size.get(caller_name, 0)))
        if win <= 0:
            return []
        hi = centry + win
        # G60: 只从当前调用者自身入口线性解码; G59 取 <= centry 的前驱入口作
        # 锚点, 会把上一函数的 CALL 事件算到当前调用者名下.
        anchors = [centry]
        found: list[dict] = []
        for lo in anchors:
            if lo >= hi:
                continue
            pushes: list = []
            regs: dict[str, tuple] = {}
            for ins in md.disasm(img[lo - load_base:hi - load_base], lo):
                mn = ins.mnemonic.lower()
                ops = ins.operands
                if mn == "mov" and len(ops) == 2 and ops[0].type == X86_OP_REG:
                    dn = ins.reg_name(ops[0].reg).lower()
                    if ops[1].type == X86_OP_IMM:
                        regs[dn] = ("c", ops[1].imm & 0xFFFF)
                    elif ops[1].type == X86_OP_REG:
                        regs[dn] = regs.get(ins.reg_name(ops[1].reg).lower())
                    else:
                        regs.pop(dn, None)
                    continue
                if mn in ("xor", "sub") and len(ops) == 2 \
                        and ops[0].type == X86_OP_REG and ops[0].reg == ops[1].reg:
                    regs[ins.reg_name(ops[0].reg).lower()] = ("c", 0)
                    continue
                if mn == "push" and ops:
                    op = ops[0]
                    val = None
                    if op.type == X86_OP_IMM:
                        val = ("c", op.imm & 0xFFFF)
                    elif op.type == X86_OP_REG:
                        rn = ins.reg_name(op.reg).lower()
                        if rn == "cs":
                            val = ("seg", "cs")
                        elif rn == "ss" and dseg_raw is not None:
                            val = ("c", dseg_raw)
                        else:
                            val = regs.get(rn)
                    pushes.append(val)
                    continue
                if mn == "pop" and ops and ops[0].type == X86_OP_REG:
                    rn = ins.reg_name(ops[0].reg).lower()
                    regs[rn] = pushes.pop() if pushes else None
                    continue
                if "call" in mn and ops:
                    t = None
                    if mn == "lcall" and len(ops) >= 2 and ops[0].type == X86_OP_IMM \
                            and ops[1].type == X86_OP_IMM:
                        t = load_base + (((ops[0].imm & 0xFFFF) * 16
                                          + (ops[1].imm & 0xFFFF)) & 0xFFFFF)
                    elif ops[0].type == X86_OP_IMM:
                        # capstone 16 位 near call 的 imm 已是绝对线性地址
                        t = ops[0].imm & 0xFFFFFFFF
                    if t == target and not any(e["site"] == ins.address for e in found):
                        mem = list(reversed(pushes))
                        if mem and mem[0] == ("seg", "cs"):
                            mem = mem[1:]
                        found.append({"site": ins.address, "callee": cname,
                                      "mem": mem, "caller": caller_name})
                    pushes = []
                    regs = {}
                    continue
                if mn.startswith("ret") or mn.startswith("jmp"):
                    pushes = []
                    regs = {}
        found.sort(key=lambda e: (0 if e["site"] >= centry else 1, e["site"]))
        return found[:need]

    synth_locals: set[tuple[str, str]] = set()

    # 收集所有调用者的分析结果
    analyses = {}
    all_events_by_callee: dict[str, list[dict]] = {n: [] for n in cand_names}
    all_refs: set[str] = set()
    for f in functions:
        all_refs |= set(re.findall(r"\b([A-Za-z_]\w*)\b", f.get("body") or ""))
    for f in functions:
        body = f.get("body") or ""
        if not any(re.search(r"\b" + re.escape(n) + r"\s*\(", body) for n in cand_names):
            continue
        # G60: 不得因「静态无引用」跳过调用者分析 — 通过函数指针/回调
        # (CALL_FAR_PTR / 函数表) 间接调用的活函数在 Ghidra 静态调用图里同样
        # 无引用 (实测 f_3264 是 f_317f 的唯一调用者), 跳过会连带抹掉后者的
        # 真实栈参. 死函数坏调用点的连坐已由下方「只替换当前 caller 的事件」
        # 与严格配对阻止, 不再需要在此粗粒度跳过.
        an = _analyze_caller(f)
        if an is None:
            continue
        analyses[f["name"]] = an
        for ev in an["events"]:
            all_events_by_callee[ev["callee"]].append(ev)

    if debug:
        res["debug_events"] = {
            caller: {
                "c_calls": {k: [list(s["args"]) for s in v]
                            for k, v in an["c_calls"].items()},
                "events": [{"site": hex(e["site"]), "callee": e["callee"],
                            "mem": None if e["mem"] is None
                            else [repr(x) for x in e["mem"]]}
                           for e in an["events"]],
            }
            for caller, an in analyses.items()
        }
        res["debug_params"] = {
            n: {"ret_bytes": p["ret_bytes"], "n_reg": p["n_reg"],
                "params": [(q["offset"], q["name"], q["type"]) for q in p["params"]]}
            for n, p in cands.items()
        }

    # 配对机器调用点与 C 调用点
    for cname in cand_names:
        evs = all_events_by_callee[cname]
        # 按 caller 分组配对
        pair_ok = True
        for caller_name, an in analyses.items():
            c_evs = [e for e in evs if e["caller"] == caller_name]
            c_spans = an["c_calls"].get(cname, [])
            if not c_spans and not c_evs:
                continue
            if len(c_evs) > len(c_spans):
                # 优先保留 >= 本函数入口的自身事件; 只替换当前 caller 的事件,
                # 不得连坐删掉其他 caller 的独立证据.
                centry = int(str(by_name.get(caller_name, {}).get("entry", "0x0")), 16)
                own = sorted((e for e in c_evs if e["site"] >= centry),
                             key=lambda e: e["site"])
                pre = sorted((e for e in c_evs if e["site"] < centry),
                             key=lambda e: e["site"])
                c_evs = (own + pre)[:len(c_spans)]
                keep = {id(e) for e in c_evs}
                all_events_by_callee[cname] = [
                    e for e in all_events_by_callee[cname]
                    if e.get("caller") != caller_name or id(e) in keep
                ]
            if len(c_evs) < len(c_spans):
                fb = _linear_fallback_events(caller_name, cname, len(c_spans))
                if fb and len(fb) == len(c_spans):
                    c_evs = fb
                    all_events_by_callee[cname] = [
                        e for e in all_events_by_callee[cname]
                        if e.get("caller") != caller_name or e.get("callee") != cname
                    ] + c_evs
                elif fb and len(c_spans) > 1 \
                        and len({tuple(s["args"]) for s in c_spans}) == 1:
                    # 同一机器调用被多个 Ghidra 碎片 C 体重复引用, 且 C 实参
                    # 完全相同时才允许复用证据最全的一条站点.
                    best = max(fb, key=lambda e: sum(1 for x in (e.get("mem") or []) if x is not None))
                    c_evs = [dict(best) for _ in c_spans]
                    all_events_by_callee[cname] = [
                        e for e in all_events_by_callee[cname]
                        if e.get("caller") != caller_name or e.get("callee") != cname
                    ] + c_evs
                # G60: 证据数量不足时不得复制单一站点凑齐多个调用点 — 那会
                # 把同一组实参强塞给不同站点 (实测 f_000d/f_1000_0000 实参错位).
                # 保留 c_evs 原样, 下方 len 不等即 pair_ok=False, 保守不提升.
            if len(c_evs) != len(c_spans):
                pair_ok = False
                break
            for e, sp in zip(c_evs, c_spans):
                e["span"] = sp
                e["c_args"] = sp["args"]
        if not pair_ok or not evs:
            for e in evs:
                e["pair_fail"] = True

    # ---- 阶段 3: 表达式渲染 ----
    def _resolve_rethi(site: int, callee_name: str, c_args: list[str]):
        cf = by_name.get(callee_name)
        if not cf:
            return None
        cbody = cf.get("body") or ""
        # callee 形参声明 (原参数列表)
        cparams = split_params(cf.get("params", ""))
        hi_exprs = []
        for m in re.finditer(r"\bCONCAT22\s*\(", cbody):
            j, depth = m.end(), 1
            while j < len(cbody) and depth:
                ch = cbody[j]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                j += 1
            args = _split_top_args(cbody[m.end():j - 1])
            if len(args) >= 2:
                hi_exprs.append(args[0].strip())
        if not hi_exprs or len(set(hi_exprs)) != 1:
            return None
        hi = hi_exprs[0]
        mm = re.fullmatch(r"param_(\d+)", hi)
        if mm:
            k = int(mm.group(1)) - 1
            if 0 <= k < len(cparams) and k < len(c_args):
                t, _ = _decl_type_name(cparams[k])
                return ("raw", c_args[k].strip(), ("*" in t))
            return None
        if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", hi):
            return ("c", int(hi, 0) & 0xFFFF)
        if re.fullmatch(r"[A-Za-z_]\w*", hi):
            return ("raw", hi, False)
        return None

    def _render(node, target_type: str | None, ev: dict, ctx: dict) -> str | None:
        if node is None:
            return None
        tgt_ptr = bool(target_type and "*" in target_type)
        tstr = f"({target_type})" if tgt_ptr else None
        kind = node[0]
        if kind == "c":
            v = node[1]
            lit = _mixed_hex(v)
            if dseg_raw is not None and v == dseg_raw:
                lit = "dgroup_seg"
            if tgt_ptr:
                return f"{tstr}({lit})"
            return lit
        if kind == "raw":
            expr, is_ptr = node[1], node[2]
            if tgt_ptr:
                if is_ptr and re.match(r"^\s*\(?\s*[A-Za-z_]\w*\s*\*+\s*\)?\s*$", target_type or ""):
                    return expr
                return f"{tstr}({expr})"
            if is_ptr:
                return f"(unsigned short)({expr})"
            return expr
        if kind == "v":
            _, name, dtype, is_ptr = node
            if tgt_ptr:
                return f"{tstr}({name})"
            if is_ptr:
                return f"(unsigned short)({name})"
            return name
        if kind == "m":
            _, name, dtype, is_ptr, is_array = node
            if is_array:
                rd = f"{name}[0]"
                if tgt_ptr:
                    return f"{tstr}({name})" if not is_ptr else rd
                return f"(unsigned short)({rd})" if is_ptr else rd
            if tgt_ptr:
                return f"{tstr}({name})"
            if is_ptr:
                return f"(unsigned short)({name})"
            return name
        if kind == "aa":
            _, name, dtype = node
            if tgt_ptr:
                return f"{tstr}({name})"
            return f"(unsigned short)({name})"
        if kind == "av":
            _, name, dtype = node
            if tgt_ptr:
                return f"{tstr}(&{name})"
            return f"(unsigned short)(&{name})"
        if kind == "g":
            off = node[1]
            rd = f"(*(unsigned short *)0x{off:04x})"
            if tgt_ptr:
                return f"{tstr}({rd})"
            return rd
        if kind == "and":
            # 8 位清零/掩码路径产生的节点, 语义等价于按位与
            _, a, b = node
            return _render(("bin", "&", a, b), target_type, ev, ctx)
        if kind == "bin":
            _, op, a, b = node
            ra = _render(a, None, ev, ctx)
            rb = _render(b, None, ev, ctx)
            if ra is None or rb is None:
                return None
            expr = f"(({ra}) {op} ({rb}))"
            return f"{tstr}({expr})" if tgt_ptr else expr
        if kind == "ret":
            _, site, which = node
            if which == "hi":
                r = _resolve_rethi(site, ev["callee"], ev.get("c_args") or [])
                if r is None:
                    return None
                return _render(r, target_type, ev, ctx)
            return None
        return None

    # 推导每个候选函数的调用点栈实参
    accepted: dict[str, dict] = {}
    for cname, plan in cands.items():
        evs = all_events_by_callee.get(cname) or []
        if not evs or any(e.get("pair_fail") for e in evs):
            res["skipped"].append({"func": cname,
                                   "why": "no complete call-site evidence"})
            continue
        rendered_by_event = []
        ok = True
        for ev in evs:
            mem = ev.get("mem")
            if mem is None:
                ok = False
                res["unresolved"].append({"func": cname, "site": hex(ev["site"]),
                                          "caller": ev.get("caller"),
                                          "why": "stack unknown"})
                break
            args = []
            for p in plan["params"]:
                k = (p["offset"] - plan["ret_bytes"]) // 2
                node = mem[k] if 0 <= k < len(mem) else None
                expr = _render(node, p["type"], ev, {})
                if expr is None:
                    ok = False
                    res["unresolved"].append({
                        "func": cname, "site": hex(ev["site"]),
                        "caller": ev.get("caller"),
                        "param": p["name"], "offset": p["offset"],
                        "why": "machine value unresolved"})
                    break
                args.append(expr)
            if not ok:
                break
            rendered_by_event.append((ev, args))
        if not ok:
            continue
        accepted[cname] = {"plan": plan, "events": rendered_by_event}

    # G62: 实参表达式里引用调用者自身的 in_stack_* 占位名时, 只有当该调用者
    # 自身也获得提升 (它的 in_stack_* 升级为形参) 或已有声明才是合法 C 标识符.
    # 否则 (例如调用者因证据缺失被跳过提升) 注入的实参会变成未声明符号 E1011;
    # 如果找不到可声明的调用者上下文, 保守放弃该被调函数本次提升 (留待
    # fill/pad 阶段按原签名补 0), 绝不生成引用了未声明变量的代码.
    def _declared_idents(fname: str, amap: dict) -> set[str]:
        fobj = by_name.get(fname) or {}
        ids: set[str] = set()
        for pp in split_params(fobj.get("params", "")):
            _t, _nm = _decl_type_name(pp)
            if _nm:
                ids.add(_nm)
        for _ln in (fobj.get("body") or "").splitlines():
            _di = _decl_line_info(_ln)
            if _di:
                ids.add(_di[1])
        if fname in amap:
            for _p in amap[fname]["plan"]["params"]:
                ids.add(_p["name"])
        return ids

    _changed = True
    while _changed:
        _changed = False
        for _cn in list(accepted):
            _bad_ev = None
            for _ev, _args in accepted[_cn]["events"]:
                _ids = _declared_idents(_ev.get("caller"), accepted)
                for _a in _args:
                    for _idn in re.findall(r"\bin_stack_[0-9a-fA-F]+\b", _a):
                        if _idn not in _ids:
                            _bad_ev = (_ev, _idn)
                            break
                    if _bad_ev:
                        break
                if _bad_ev:
                    break
            if _bad_ev:
                _ev, _idn = _bad_ev
                res["unresolved"].append({
                    "func": _cn, "site": hex(_ev["site"]),
                    "caller": _ev.get("caller"), "why": "arg refs undeclared in_stack",
                    "symbol": _idn})
                del accepted[_cn]
                _changed = True

    if not accepted:
        return res
    res["enabled"] = True
    # ---- 阶段 4a: 先在调用点补实参 (位置基于原始 body) ----
    # 注意必须在 4b 重写 callee body 之前: 被提升的函数自身也可能是别的函数的
    # caller (如 f_317f 既被提升、又调用 f_3069), 删除 in_stack_* 声明行会让
    # 早已算好的 sp["rp"] 源码位置整体前移, 导致实参插到错误的调用上.
    edits_by_caller: dict[str, list[tuple[int, str]]] = {}
    for cname, info in accepted.items():
        for ev, args in info["events"]:
            sp = ev["span"]
            if args:
                cbody = by_name.get(ev["caller"], {}).get("body") or ""
                # Ghidra 对已 trim 的函数调用常残留尾逗号 (f_xxx(a,));
                # 补实参时不能再来一个逗号, 否则变成 f_xxx(a,,b) 编译报错.
                prefix = "," if not cbody[:sp["rp"]].rstrip().endswith(",") else ""
                edits_by_caller.setdefault(ev["caller"], []).append(
                    (sp["rp"], prefix + ",".join(args)))
            res["calls"].append({
                "caller": ev["caller"], "callee": cname,
                "site": hex(ev["site"]), "args": args,
            })
    for caller_name, edits in edits_by_caller.items():
        f = by_name[caller_name]
        body = f.get("body") or ""
        for pos, text in sorted(edits, key=lambda x: x[0], reverse=True):
            body = body[:pos] + text + body[pos:]
        f["body"] = body
    # 补上从机器码 [bp-d] 恢复的 Ghidra 漏标局部栈缓冲声明
    # G62: 必须检查“是否已有声明行”, 不能搜名字是否出现 — 阶段 4a 已把本名
    # 写进调用实参, 之前的 `if re.search(name, body): continue` 会误判成已声明
    # 而漏掉声明, 令调用者编译报 E1011 (f_0006 的 local_1a/local_c).
    for cname, nm in sorted(synth_locals):
        cf = by_name.get(cname)
        if not cf:
            continue
        cbody = cf.get("body") or ""
        if any((_di := _decl_line_info(ln)) and _di[1] == nm
               for ln in cbody.splitlines()):
            continue
        decl = f"  undefined1 {nm}[2];\r\n"
        idx = cbody.find("{")
        if idx < 0:
            continue
        cf["body"] = cbody[:idx + 1] + "\r\n" + decl + cbody[idx + 1:]

    # ---- 阶段 4b: 应用形参提升 (删除 in_stack_* 声明 + 重命名引用) ----
    for cname, info in accepted.items():
        plan = info["plan"]
        f = plan["f"]
        body = f.get("body") or ""
        # 删掉 in_stack_* 声明行, 重命名引用
        new_lines = []
        old2new = {p["old"]: p["name"] for p in plan["params"]}
        for ln in body.splitlines():
            di = _decl_line_info(ln)
            if di and di[1] in old2new:
                continue
            new_lines.append(ln)
        body = "\n".join(new_lines)
        for p in plan["params"]:
            body = re.sub(r"\b" + re.escape(p["old"]) + r"\b", p["name"], body)
        f["body"] = body
        extra = ",".join(f"{p['type']} {p['name']}" for p in plan["params"])
        base = (f.get("params") or "").rstrip().rstrip(",").rstrip()
        f["params"] = base + ("," if base else "") + extra
        res["promoted"].append({
            "func": cname, "n_reg": plan["n_reg"],
            "stack_params": [{"offset": p["offset"], "name": p["name"],
                              "type": p["type"]} for p in plan["params"]],
        })
    return res


FLAG_BITS = {"in_CF": 0, "in_PF": 2, "in_AF": 4, "in_ZF": 6, "in_SF": 7, "in_OF": 11}
FLAG_DECL_RE = r"^\s*(?:bool|byte|undefined1|char)\s+%s\s*;\s*$"


# ---------------------------------------------------------------- G34 extraout 寄存器输出恢复
# Ghidra 伪代码里的 `extraout_DX`/`extraout_DL` 是「调用返回后仍留在该寄存器里的
# 值」的伪变量, 生成 C 后变成未初始化局部 -> 随机分支 (find: f_2792 因此跳过
# INT21 AH=63h 启动初始化). 机器码证据 (machine_flow.ImageFlow):
#   - 被调函数保留该寄存器 (push/pop 或未写) => 它等于调用点前寄存器的值;
#   - 用抽象解释求出该值是常量 / 函数入口 ABI 槽参数 (AX,DX,BX,CX) / 未知;
#   - 槽参数超出已声明形参 (Ghidra 漏标寄存器形参, 如 f_1b24 读 DL) => 提升形参;
#   - 推不出时 (循环变量等): `v = extraout_R;` 视为自赋值用 v 替换, 否则 0.
# 纯机器码证据, 不针对样本/地址.
_EXTRAOUT_DECL_RE = re.compile(
    r"^\s*(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*\s*\**\s*(extraout_[A-Za-z0-9_]+)\s*;\s*$")
_C_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "else", "do",
               "goto", "case", "break", "continue"}


def guard_unresolved_in_stack_pointers(functions: list[dict]) -> dict:
    """G54b: 保守桩化仍含未初始化栈参指针的函数, 预防野指针打坏栈的死循环.

    Ghidra 对 `push reg; lcall 0,0` 一类重定位远调用常把调用者保存的寄存器误认
    为 `in_stack_*` 栈参; promote_mixed_stack_args 在缺少完整调用点证据时跳过,
    生成物里便留下未初始化的指针局部. 只要函数写通过它, 就会破坏栈帧/远返回
    地址: retf 弹出 DGROUP 段值 -> CPU 把数据段当代码执行 -> 掉进段 0 -> 撞上
    C 启动代码并重启整个程序, 表现为"死循环".

    通用预防: 对证据不足、仍留指针型 in_stack_* 的函数一律保守桩化 (返回 0);
    不针对具体样本/函数/地址. 调用方只得到 0 返回值, 不会执行野指针写.
    """
    guarded = []
    for f in functions:
        body = f.get("body") or ""
        if "in_stack_" not in body:
            continue
        ptr_vars = set()
        for ln in body.splitlines():
            di = _decl_line_info(ln)
            if di and di[2] and re.fullmatch(r"in_stack_[0-9a-fA-F]{8}", di[1]):
                ptr_vars.add(di[1])
        if ptr_vars:
            guarded.append({"func": f["name"], "ptr_vars": sorted(ptr_vars)})
    return {"enabled": bool(guarded), "guarded": guarded,
            "names": {g["func"] for g in guarded}}


def _extraout_parent(name: str) -> tuple[str, str] | None:
    """extraout_DX / extraout_DL / extraout_DX_00 -> (父寄存器, 字节部分)."""
    base = name.split("_", 1)[1] if "_" in name else ""
    base = base.split("_")[0].upper()
    m = re.fullmatch(r"(A|B|C|D)([XLH])|(SI|DI)", base)
    if m:
        if m.group(3):
            return m.group(3), "w"
        parent = m.group(1) + "X"
        part = {"X": "w", "L": "l", "H": "h"}[m.group(2)]
        return parent, part
    return None


def _fmt_imm16(v: int) -> str:
    """16 位常量字面量 (高半区用有符号写法, 与原 `== -1` 比较一致)."""
    if v >= 0x8000:
        return str(v - 0x10000)
    return f"0x{v:x}" if v > 9 else str(v)


def _scan_body_calls(body: str, known: set[str]) -> list[dict]:
    """按源码顺序收集 body 里对已知函数/dos_int21 的调用 (start=名, end=')')."""
    out = []
    i, n = 0, len(body)
    pat = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    while i < n:
        m = pat.search(body, i)
        if not m:
            break
        name = m.group(1)
        if name in _C_KEYWORDS or name not in known:
            i = m.end()
            continue
        j, depth, quote = m.end(), 1, None
        while j < n and depth:
            ch = body[j]
            if quote:
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in "\"'":
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            j += 1
        if depth != 0:
            break
        out.append({"name": name, "start": m.start(), "end": j})
        i = j
    return out


def abi_call_fingerprint(export: dict, orig_exe: str | None = None) -> dict:
    """A 支: 从机器码 `ret imm16` 统计调用约定与子函数栈参数字节数 (旁证, 不改生成逻辑).

    资料依据见 machine_flow.py 顶部 (Agner Fog Table 5 / dyncall). 这是 finding 层的
    硬证据: callee 清栈函数数、每个函数栈参数字节数、以及线性扫描假阳性 (suspect).
    只写进 report 供追溯, 不驱动任何降级/提升, 因此零回归风险.
    """
    res = {"enabled": False, "note": "", "convention": "unknown"}
    if not orig_exe or not Path(orig_exe).exists():
        res["note"] = "no orig_exe"
        return res
    try:
        import machine_flow as mf
    except Exception as e:                                    # pragma: no cover
        res["note"] = f"import machine_flow: {type(e).__name__}: {e}"
        return res
    try:
        img = mf.read_mz_image(orig_exe)
        lb = int(str((export.get("program") or {}).get("load_base", "0x10000")), 16)
        prof = mf.call_convention_profile(img, export.get("functions") or [], lb)
        res.update(enabled=True, **prof)
        # 只保留少量可信样本进 report, 全量证据在 machine_flow CLI 可复现.
        clean = [r for r in prof["callee_clean_funcs"] if not r["suspect"]]
        res["callee_clean_funcs"] = clean[:60]
        res["callee_clean_total"] = len(clean)
        res["suspect_total"] = len(prof["suspect_funcs"])
        res["note"] = ("ret imm16 = callee 清栈字节数 = 子函数栈参数字节数; "
                       "suspect 为线性扫描假阳性, 已剔除, 需 Ghidra 函数体交叉核对")
    except Exception as e:                                    # pragma: no cover
        res["note"] = f"profile failed: {type(e).__name__}: {e}"
    return res


def collapse_synthetic_funcs(functions: list[dict], export: dict,
                             orig_exe: str | None,
                             entry_syms: set[str] | None = None) -> dict:
    """G45: 把「数据假函数」的巨型伪代码体折叠成轻量空桩, 根治 DOS 映像膨胀 (E2120).

    Ghidra 会把数据区 (字库/字符串表/填充) 误标成函数: 入口机器码是 `00 00`
    (反汇编成 `add [bx+si],al`), size 仅几字节, 但伪代码把同一句赋值重复上千次,
    生成 1~17 万字符的函数体。这些不是真代码, 编译后撑爆 16 位 DOS 代码段,
    触发 wlink E2120 (映像 > 1MB)。原程序 edit.exe 只有 178KB, 还原却到 2.19MB,
    膨胀几乎全来自这类假函数。

    判据 (纯机器证据, 不硬编码样本/函数):
      1) 伪代码体 > 5000 字符且 size < 64 (膨胀比 > 200);
      2) 从 orig_exe 读该函数入口机器码, 前 2 字节是 00 00 (数据模式, 非真指令);
      3) 不是入口符号本身 (entry/main 的 size 也小但伪代码是真启动逻辑)。
    三条全满足才折叠: 保留函数签名/符号 (3 个假函数确有调用点), 只把 body 换成
    `return 0;` (这些本就是数据, 语义无意义)。默认关闭, 由开关/闭环显式开启。
    """
    res = {"enabled": False, "note": "", "collapsed": [], "kept": [],
           "est_saved_chars": 0}
    if not orig_exe or not Path(orig_exe).exists():
        res["note"] = "no orig_exe"
        return res
    try:
        import machine_flow as mf
        img = mf.read_mz_image(orig_exe)
        lb = int(str((export.get("program") or {}).get("load_base", "0x10000")), 16)
    except Exception as e:                                    # pragma: no cover
        res["note"] = f"image load: {type(e).__name__}: {e}"
        return res
    # orig 名 -> (entry, size) 机器证据
    meta = {f.get("name"): (f.get("entry"), int(f.get("size") or 0))
            for f in export.get("functions", [])}
    entry_syms = set(entry_syms or ())
    # 入口符号: orig 名是 entry/main 的, 或调用方点名的 f_xxx 都排除.
    entry_syms |= {f["name"] for f in functions
                   if (f.get("orig") or "") in ("entry", "main", "_start")}
    collapsed = []
    saved = 0
    for f in functions:
        orig = f.get("orig")
        body = f.get("body") or ""
        if len(body) <= 5000 or f.get("name") in entry_syms:
            continue
        info = meta.get(orig)
        if not info or not info[0]:
            continue
        sz = info[1]
        if sz <= 0 or sz >= 64 or len(body) / sz <= 200:
            continue
        try:
            off = int(str(info[0]), 16) - lb
        except (ValueError, TypeError):
            continue
        if off < 0 or off + 2 > len(img):
            continue
        if img[off] != 0 or img[off + 1] != 0:   # 入口非 00 00 -> 真代码, 保留
            res["kept"].append({"name": f["name"], "orig": orig, "size": sz,
                                "body_chars": len(body),
                                "why": "entry bytes not 00 00"})
            continue
        saved += len(body)
        collapsed.append({"name": f["name"], "orig": orig, "size": sz,
                          "body_chars": len(body)})
        # body 含外层花括号 (translate_function 产出 { ... }), 必须保留完整结构.
        f["body"] = "{\n  return 0;\n}\n"
    res.update(enabled=True, collapsed=collapsed, est_saved_chars=saved,
               note=("入口 00 00 + 膨胀比>200 的数据假函数 -> 空桩; "
                     "保留签名/符号, 语义本为数据无损失"))
    return res


def abi_stack_arg_audit(functions: list[dict], abi_fp: dict) -> dict:
    """任务2: 把 A 支 ret imm16 证据交叉进参数决策, 但只审计、不自动改参数.

    为什么不能直接拿 `ret imm16` 校正 loose 参数 (edit 实测证据):
      - edit 主导约定是 caller_clean (cdecl), callee-clean 函数 80 个与 102 个
        loose 函数 **零交集** → 对 loose 没有可用证据;
      - 80 个 callee-clean 中 68 个 `stack_bytes != ghidra_n*2`, 因为 Watcom
        __watcall 前 4 参走 AX/DX/BX/CX **不占栈**, 栈字节数 != 参数总数*2;
        直接相除会系统性误判 (G41 补 0 回归的前车之鉴).
    因此本函数把证据整理成三类可追溯清单, 供 ARL 闭环/人工判断, 默认不驱动
    任何降级/提升 (零回归). 闭环若要校正, 需通过 hints.force_unloose 显式点名,
    并以真机双跑差异为唯一裁决.
    """
    res = {"enabled": False, "verdict": "insufficient", "note": "",
           "loose_with_stack_evidence": [], "missing_stack_args": [],
           "register_arg_explained": 0, "loose_total": 0, "callee_clean_total": 0}
    if not abi_fp.get("enabled"):
        res["note"] = "abi fingerprint unavailable"
        return res
    res["enabled"] = True
    clean = [r for r in (abi_fp.get("callee_clean_funcs") or []) if not r.get("suspect")]
    by_name = {f.get("name"): f for f in functions}
    res["callee_clean_total"] = len(clean)
    loose_names = [f.get("name") for f in functions if f.get("loose")]
    res["loose_total"] = len(loose_names)
    loose_set = set(loose_names)
    # entry(hex) -> 记录; 用 Ghidra 原名匹配 (clean 里 name 是 FUN_xxxx, functions 是 f_xxxx)
    for r in clean:
        nm = r.get("name") or ""
        f = by_name.get(nm)
        if f is None:
            # 名称映射: FUN_<seg>_<off> -> f_<off> 或冲突时的 f_<seg>_<off>
            f = next((x for x in functions if x.get("orig") == nm), None)
        if f is None:
            suffix = nm.split("_")[-1]
            f = by_name.get("f_" + suffix)
        if f is None:
            continue
        sb = r.get("stack_arg_bytes") or 0
        nparams = len(split_params(f.get("params", "")))
        if f.get("name") in loose_set:
            res["loose_with_stack_evidence"].append({
                "name": f["name"], "stack_arg_bytes": sb,
                "note": "loose 函数有 callee-clean 栈字节证据; 可人工/闭环核对参数个数"})
        if nparams == 0 and sb >= 2:
            res["missing_stack_args"].append({
                "name": f["name"], "stack_arg_bytes": sb,
                "note": "Ghidra 0 形参但机器码明确 callee 清栈; 疑似漏栈参数"})
        elif nparams * 2 > sb and sb >= 0:
            # 形参多于栈字节/2 → 多余的那部分是寄存器参数 (不占栈), 属正常 ABI 现象
            res["register_arg_explained"] += 1
    if res["loose_with_stack_evidence"]:
        res["verdict"] = "actionable"
        res["note"] = ("loose ∩ callee-clean 有交集, 存在可校正参数; "
                       "仍须真机双跑裁决, 本函数不自动改参数")
    elif res["missing_stack_args"]:
        res["verdict"] = "evidence_only"
        res["note"] = ("无 loose 可校正, 但有 0 形参+栈字节证据的疑似漏参数; "
                       "只标注不自动提升 (避免无证据回归)")
    else:
        res["note"] = ("loose 与 callee-clean 无交集且无漏参数证据; "
                       "ret imm16 对当前参数决策无可用校正力")
    return res


def bind_extraout_regs(functions: list[dict], export: dict,
                       orig_exe: str | None = None) -> dict:
    """G34: 用机器码寄存器数据流绑定 extraout_* 伪变量 (返回统计/审计信息)."""
    res = {"enabled": False, "bound": 0, "promoted_params": {},
           "unknown": [], "bindings": {}}
    if not orig_exe or not Path(orig_exe).exists():
        res["gap"] = "no orig_exe"
        return res
    try:
        from machine_flow import ImageFlow, UNK
    except Exception as e:                                    # pragma: no cover
        res["gap"] = f"import machine_flow: {type(e).__name__}: {e}"
        return res
    load_base = int(str((export.get("program") or {}).get("load_base", "0x10000")), 16)
    orig2fn = {f.get("orig"): f["name"] for f in functions}
    off2sym: dict[int, str] = {}
    for ef in export.get("functions", []):
        try:
            off = int(str(ef.get("entry", "0x0")), 16) - load_base
        except ValueError:
            continue
        nm = orig2fn.get(ef["name"]) or (
            "f_" + ef["name"].split("_")[-1]
            if ef["name"].startswith("FUN_") else ef["name"])
        off2sym[off] = nm
    known = {f["name"] for f in functions}
    for f in functions:
        known |= set(re.findall(r"\bdos_int21_[A-Za-z0-9_]+\b", f.get("body") or ""))
    fl = ImageFlow(orig_exe)
    for f in functions:
        body = f.get("body") or ""
        if "extraout_" not in body:
            continue
        try:
            entry_off = int(str(f.get("entry") or "0x0"), 16) - load_base
        except ValueError:
            entry_off = -1
        if entry_off < 0 or entry_off >= len(fl.img):
            # 用 export 函数表按 orig 名兜底
            entry_off = next((o for o, s in off2sym.items() if s == f["name"]), -1)
        if entry_off < 0:
            res["unknown"].append({"func": f["name"], "why": "no entry offset"})
            continue
        # 源码调用序列 ↔ 机器码 calls / int21 序列对齐.
        # C 伪代码分支布局顺序与机器码线性地址顺序可能不同 (if/else 重排),
        # 所以按「同名被调函数的出现次序」匹配, 不按全局顺序指针.
        body_calls = _scan_body_calls(body, known)
        by_name_mcalls: dict[str, list[int]] = {}
        for c in f.get("calls") or []:
            try:
                at = int(str(c.get("at", "0x0")), 16) - load_base
            except ValueError:
                continue
            tgt = None
            toff = _export_call_target_off(c.get("target"), load_base)
            if toff is not None:
                tgt = off2sym.get(toff)
            if tgt:
                by_name_mcalls.setdefault(tgt, []).append(at)
        used: dict[str, int] = {}
        i21 = 0
        for bc in body_calls:
            if bc["name"].startswith("dos_int21_"):
                bc["site"] = ("int21", i21)
                i21 += 1
                continue
            lst = by_name_mcalls.get(bc["name"]) or []
            k = used.get(bc["name"], 0)
            if k < len(lst):
                bc["site"] = ("call", lst[k])
                used[bc["name"]] = k + 1
            else:
                bc["site"] = None
        # 收集 extraout 标识符出现位置 (排除声明行), 按变量名分组:
        # 同一 extraout_DX 的所有引用是同一值 -> 由该变量第一次出现之前的调用定值.
        decl_spans = []
        for dm in re.finditer(r"(?m)^.*$", body):
            ln = dm.group(0)
            if _EXTRAOUT_DECL_RE.match(ln):
                decl_spans.append((dm.start(), dm.end()))
        occ_by_var: dict[str, list[tuple[int, int]]] = {}
        for m in re.finditer(r"\b(extraout_[A-Za-z0-9_]+)\b", body):
            if any(a <= m.start() < b for a, b in decl_spans):
                continue
            occ_by_var.setdefault(m.group(1), []).append((m.start(), m.end()))
        if not occ_by_var:
            continue
        # 形参名列表 (ABI 槽序: AX, DX, BX, CX)
        params = split_params(f.get("params", ""))
        pnames = []
        for p in params:
            mm = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p.strip())
            pnames.append(mm.group(1) if mm else f"param_{len(pnames) + 1}")
        edits: list[tuple[int, int, str]] = []
        fb = res["bindings"].setdefault(f["name"], [])
        # G67: 同一个寄存器在循环内多次以 extraout_R / extraout_R_00 出现时,
        # ImageFlow 的中间状态可能因循环合并丢失; 若其间所有可解析调用都被
        # 机器证据证明保留该寄存器 (fl.preserves), 则沿用此前已定值的表达式,
        # 不再退化为自赋值 (Ghidra 在循环回边常把 mov al,dl 表达为 extraout_DX).
        known_by_reg: dict[str, str] = {}
        known_anchor: dict[str, int] = {}
        for var, spans in occ_by_var.items():
            first_s = min(s for s, _ in spans)
            parent_part = _extraout_parent(var)
            if parent_part is None:
                res["unknown"].append({"func": f["name"], "var": var, "why": "bad reg"})
                continue
            parent, part = parent_part
            prev = None
            for bc in body_calls:
                if bc["end"] <= first_s and bc.get("site"):
                    if prev is None or bc["end"] >= prev["end"]:
                        prev = bc
            regs = None
            if prev is not None:
                kind, arg = prev["site"]
                try:
                    if kind == "call":
                        regs = fl.regs_at_call(entry_off, arg)
                    else:
                        regs = fl.regs_at_int21(entry_off, arg)
                except Exception:                            # noqa: BLE001
                    regs = None
            val = regs.get(parent, UNK) if regs else UNK
            if part != "w" and val[0] == "c":
                val = ("c", (val[1] & 0xFF) if part == "l" else ((val[1] >> 8) & 0xFF))
            expr = None
            if val[0] == "c":
                expr = _fmt_imm16(val[1])
            elif val[0] == "s":
                k, vpart = val[1], val[2]
                if k < len(pnames):
                    expr = pnames[k]
                else:
                    # 提升漏标的寄存器形参
                    newname = f"param_{len(pnames) + 1}"
                    ctype = "undefined1" if part != "w" else "undefined2"
                    params.append(f"{ctype} {newname}")
                    pnames.append(newname)
                    f["params"] = ",".join(params)
                    res["promoted_params"].setdefault(f["name"], []).append(
                        {"slot": k, "reg": parent, "name": newname, "ctype": ctype})
                    expr = newname
            known_expr = expr
            if known_expr is not None:
                known_by_reg[parent] = known_expr
                known_anchor[parent] = prev["start"] if prev else 0
            preserved_expr: str | None = None
            if known_expr is None and parent in known_by_reg:
                anchor = known_anchor[parent]
                limit = min(s for s, _ in spans)
                ok = True
                for bc in body_calls:
                    if not (anchor <= bc["start"] < limit):
                        continue
                    if bc["name"].startswith("dos_int21_"):
                        ok = False
                        break
                    toff = next((_export_call_target_off(c.get("target"), load_base)
                                 for c in (f.get("calls") or [])
                                 if _export_call_target_off(c.get("target"), load_base) is not None
                                 and off2sym.get(_export_call_target_off(c.get("target"), load_base)) == bc["name"]),
                                None)
                    if toff is None or not fl.preserves(toff, parent):
                        ok = False
                        break
                if ok:
                    preserved_expr = known_by_reg[parent]
            for s, e in spans:
                e_use = known_expr or preserved_expr
                if e_use is None:
                    # 推不出: `v = extraout_R;` / `v = extraout_R + k;` 视为自赋值
                    ls = body.rfind("\n", 0, s) + 1
                    le = body.find("\n", s)
                    le = len(body) if le == -1 else le
                    line = body[ls:le]
                    lm = re.match(r"^\s*([A-Za-z_]\w*)\s*=\s*" + re.escape(var)
                                  + r"\s*(?:[+\-].*)?;\s*$", line)
                    if lm:
                        e_use = lm.group(1)
                        res["unknown"].append({"func": f["name"], "var": var,
                                               "call": prev["name"] if prev else None,
                                               "fallback": f"self:{e_use}"})
                    else:
                        e_use = "0"
                        res["unknown"].append({"func": f["name"], "var": var,
                                               "call": prev["name"] if prev else None,
                                               "fallback": "0"})
                elif known_expr is None and preserved_expr is not None:
                    res["unknown"].append({"func": f["name"], "var": var,
                                           "call": prev["name"] if prev else None,
                                           "fallback": f"preserved_reg:{parent}:{e_use}"})
                edits.append((s, e, e_use))
            fb.append({"var": var, "call": prev["name"] if prev else None,
                       "reg": parent, "value": list(val),
                       "expr": known_expr or preserved_expr or "self/0"})
        for s, e, expr in sorted(edits, reverse=True):
            body = body[:s] + expr + body[e:]
            res["bound"] += 1
        f["body"] = body
        res["enabled"] = True
    return res


def _term_cexpr(term, pnames: list[str], dseg_para: int | None = None) -> str | None:
    """G53: 线性组合的结构化项 -> C 表达式."""
    if isinstance(term, str):
        return "psp_seg" if term == "psp_seg" else "dgroup_seg"
    kind = term[0]
    if kind == "seg":
        return "psp_seg" if term[1] == "psp_seg" else "dgroup_seg"
    if kind == "g":
        disp, size = term[1], term[2]
        ty = "unsigned short" if size >= 2 else "unsigned char"
        return f"(*({ty} *)0x{disp:04x})"
    if kind == "slot":
        idx = term[1]
        return pnames[idx] if idx < len(pnames) else None
    if kind in ("shr", "shl"):
        inner = _val_cexpr(term[1], pnames, dseg_para)
        if inner is None:
            return None
        op = ">>" if kind == "shr" else "<<"
        return f"((unsigned short)({inner}) {op} {term[2]})"
    # P0-1: 字节投影/位掩码项的 C 渲染 (机器流已符号化, 不再退化为 UNK)
    if kind in ("lb", "hb", "and"):
        inner = _term_cexpr(term[1], pnames, dseg_para)
        if inner is None:
            return None
        if kind == "lb":
            return f"((unsigned short)({inner}) & 0xff)"
        if kind == "hb":
            return f"(((unsigned short)({inner}) >> 8) & 0xff)"
        return f"((unsigned short)({inner}) & 0x{term[2]:x})"
    return None


def _val_cexpr(val, pnames: list[str], dseg_para: int | None = None) -> str | None:
    """抽象寄存器值 -> C 表达式 (调用者视角: 槽 k 对应 pnames[k])."""
    if val is None:
        return None
    if val[0] == "c":
        # G48: 原镜像里的 DGROUP 基址常量 (重定位前段落值) 在 recon 运行时应为
        # 本程序实际的 DGROUP 段寄存器值 dgroup_seg, 不能写死原版段值.
        if dseg_para is not None and val[1] == dseg_para:
            return "dgroup_seg"
        return _fmt_imm16(val[1])
    if val[0] == "sym":
        return "psp_seg" if val[1] == "psp_seg" else "dgroup_seg"
    if val[0] == "g":
        return _term_cexpr(val, pnames, dseg_para)
    if val[0] in ("shr", "shl"):
        return _term_cexpr(val, pnames, dseg_para)
    if val[0] == "lin":
        c, terms = val[1], val[2]
        out = []
        for name, coef in terms:
            text = _term_cexpr(name, pnames, dseg_para)
            if text is None:
                return None
            if coef == 1:
                out.append(f"+ {text}")
            elif coef == -1:
                out.append(f"- {text}")
            elif coef > 0:
                out.append(f"+ {coef} * {text}")
            else:
                out.append(f"- {-coef} * {text}")
        if not out:
            return _fmt_imm16(c)
        head = _fmt_imm16(c) if c else out[0].lstrip("+ ")
        tail = " ".join(out if c else out[1:])
        return f"({head} {tail})" if tail else f"({head})"
    if val[0] in ("lb", "hb", "and"):
        inner = _val_cexpr(val[1], pnames, dseg_para)
        if inner is None:
            return None
        if val[0] == "lb":
            return f"((unsigned short)({inner}) & 0xff)"
        if val[0] == "hb":
            return f"(((unsigned short)({inner}) >> 8) & 0xff)"
        return f"((unsigned short)({inner}) & 0x{val[2]:x})"
    if val[0] == "s":
        k, part = val[1], val[2]
        if k >= len(pnames):
            return None
        pn = pnames[k]
        if part == "w":
            return pn
        if part == "l":
            return f"((unsigned short)({pn}) & 0xff)"
        if part == "h":
            return f"(((unsigned short)({pn}) >> 8) & 0xff)"
        return None
    if val[0] == "b":
        lo = _val_cexpr(val[1], pnames, dseg_para)
        hi = _val_cexpr(val[2], pnames, dseg_para)
        if lo is None or hi is None:
            return None
        return f"((({hi}) << 8) | ({lo}))"
    return None


def _reg_low_cexpr(val, pnames: list[str], dseg_para: int | None = None) -> str | None:
    """取 16 位寄存器值的低字节表达式 (AX 用: thunk 自己设 AH, 只需 AL)."""
    if val is None:
        return None
    if val[0] == "c":
        if dseg_para is not None and val[1] == dseg_para:
            return "(unsigned short)dgroup_seg & 0xff"
        return _fmt_imm16(val[1] & 0xFF)
    if val[0] == "b":
        return _val_cexpr(val[1], pnames, dseg_para)
    if val[0] in ("sym", "lin"):
        inner = _val_cexpr(val, pnames, dseg_para)
        return f"((unsigned short)({inner}) & 0xff)" if inner else None
    if val[0] in ("lb", "hb", "and"):
        return _val_cexpr(val, pnames, dseg_para)
    if val[0] == "s":
        k, part = val[1], val[2]
        if k >= len(pnames):
            return None
        if part == "l":
            return _val_cexpr(val, pnames)
        if part == "w":
            return f"((unsigned short)({pnames[k]}) & 0xff)"
        return None
    return None


def _int21_ah(val) -> int | None:
    if val is None:
        return None
    if val[0] == "c":
        return (val[1] >> 8) & 0xFF
    if val[0] == "b":
        hi = val[2]
        if hi[0] == "c":
            return hi[1] & 0xFF
    return None


def rewrite_int21_args(functions: list[dict], export: dict,
                       orig_exe: str | None = None,
                       dseg_para: int | None = None,
                       known_ahs: set[int] | None = None) -> dict:
    """G34: 用机器码数据流给 asm INT21 thunk 直调补回寄存器实参.

    `dos_int21_XX()` 由改写器生成时丢了参数; 但机器码在 INT 21h 站点前
    AX/DX/BX/CX 的值可由 ImageFlow 抽象解释求出 (常量 / 函数入口 ABI 槽参数 /
    字节拼装). 按 watcall 槽序 (AX,DX,BX,CX) 把它们作为 C 实参传给 thunk:
    wcc 会用对应寄存器装载实参, thunk 再设 AH 并 int 21h. AX 只取低字节
    (AL: 子功能/模式; AH 由 thunk 设定). 推不出的槽保守传 0, 全推不出则保持
    原样. 纯机器码证据, 不针对样本/地址.
    """
    res = {"enabled": False, "functions": 0, "calls": 0, "bindings": [],
           "renamed": []}
    if not orig_exe or not Path(orig_exe).exists():
        res["gap"] = "no orig_exe"
        return res
    if not any("dos_int21_" in (f.get("body") or "") for f in functions):
        return res
    try:
        from machine_flow import ImageFlow
    except Exception as e:                                    # pragma: no cover
        res["gap"] = f"import machine_flow: {type(e).__name__}: {e}"
        return res
    load_base = int(str((export.get("program") or {}).get("load_base", "0x10000")), 16)
    orig_info: dict[str, tuple[int, int]] = {}
    for ef in export.get("functions", []):
        try:
            off = int(str(ef.get("entry", "0x0")), 16) - load_base
            sz = int(ef.get("size") or 0)
        except ValueError:
            continue
        orig_info[ef["name"]] = (off, sz)
    off2orig = {v[0]: k for k, v in orig_info.items()}
    # G48: 影子模式传 dseg_para -> 启用符号段模式 (DS=PSP 入口/段寄存器/直接位移
    # 内存读写), 启动代码的段基址算术可还原为 psp_seg/dgroup_seg 表达式;
    # 不传则保持原有纯常量/槽数据流行为.
    fl = (ImageFlow(orig_exe, seg_mode=True, dseg_para=dseg_para)
          if dseg_para is not None else ImageFlow(orig_exe))
    for f in functions:
        body = f.get("body") or ""
        if "dos_int21_" not in body:
            continue
        oi = orig_info.get(f.get("orig") or "")
        if oi is None:
            # G53: Ghidra 的 entry 常是 2 字节 jmp 跳板, 却把跳板目标的整个启动体
            # 折进 entry 伪代码; 静态 INT21 站点归属在跳板目标函数上. 沿短/近跳
            # 跟随到真实入口, 使启动代码的 INT21 实参也能由机器流恢复.
            tr = orig_info.get(f.get("orig") or "")
            if tr is not None and 0 < tr[1] <= 32 and 0 <= tr[0] < len(fl.img):
                code = fl.img[tr[0]:tr[0] + tr[1]]
                for i, b in enumerate(code):
                    tgt = None
                    if b == 0xEB and i + 1 < len(code):
                        rel = code[i + 1] - (256 if code[i + 1] > 127 else 0)
                        tgt = tr[0] + i + 2 + rel
                    elif b == 0xE9 and i + 2 < len(code):
                        rel = code[i + 1] | (code[i + 2] << 8)
                        rel -= 0x10000 if rel > 0x7FFF else 0
                        tgt = tr[0] + i + 3 + rel
                    if tgt in off2orig:
                        oi = orig_info.get(off2orig[tgt])
                        break
        if oi is None and f.get("entry"):
            try:
                oi = (int(f["entry"], 16) - load_base, 0x400)
            except ValueError:
                oi = None
        if oi is None:
            continue
        entry_off, size = oi
        try:
            r = fl.analyze(entry_off)
        except Exception:                                    # noqa: BLE001
            continue
        hi = entry_off + size if size else len(fl.img)
        if size and size > 4:
            sites = [(a, rg) for a, rg in r["int21"] if entry_off <= a < hi]
            # G53: Ghidra 有时把函数末尾紧邻的 `cd 21` (int 21h) 划到下一个
            # "函数" 名下, 导致 size 边界正好停在 INT21 指令前 (伪代码里仍有
            # swi(0x21), 但站点 a == hi 被半开区间丢掉 -> 实参恢复整段缺席).
            # 若 hi 处机器码确为 int 21h, 把它纳入本站点集合.
            if 0 <= hi and fl.img[hi:hi + 2] == b"\xcd\x21":
                sites.extend((a, rg) for a, rg in r["int21"] if a == hi)
        else:
            # G48: 入口是 2 字节 jmp 跳板时 (如 entry -> 真正启动函数), Ghidra 把
            # 整段启动体并进了 entry 伪代码; 不按 size 截断, 用跳转流向发现的全集.
            sites = list(r["int21"])
        if not sites:
            continue
        # 形参名按 ABI 槽序: AX, DX, BX, CX
        params = split_params(f.get("params", ""))
        pnames = []
        for p in params:
            mm = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p.strip())
            pnames.append(mm.group(1) if mm else f"param_{len(pnames) + 1}")
        toks = set(re.findall(r"\bdos_int21_[A-Za-z0-9_]+\b", body))
        calls = [c for c in _scan_body_calls(body, toks)
                 if c["name"].startswith("dos_int21_")]
        used: set[int] = set()
        edits: list[tuple[int, int, str]] = []
        fchanged = False
        for bc in calls:
            name = bc["name"]
            ah = None
            if name.startswith("dos_int21_") and name != "dos_int21_raw":
                try:
                    ah = int(name.rsplit("_", 1)[1], 16)
                except ValueError:
                    ah = None
            pick = None
            if ah is not None:
                for idx, (a, rg) in enumerate(sites):
                    if idx in used:
                        continue
                    if _int21_ah(rg.get("AX")) == ah:
                        pick = idx
                        break
            if pick is None:
                pick = next((i for i in range(len(sites)) if i not in used), None)
            if pick is None:
                continue
            used.add(pick)
            rg = sites[pick][1]
            # G71: 选中 raw thunk 时它不设 AH. 机器流若已证明 INT21 前 AX 的高字节
            # (如 `mov ah,0x4a; int 21h`), 改调已生成的 dos_int21_XX thunk 由 thunk
            # 设 AH; 否则按 AL 重装 AX 会把 AH 清零 (4Ah 变 00h/退出, 后续全不走).
            if name == "dos_int21_raw":
                fah = _int21_ah(rg.get("AX"))
                if fah is not None and known_ahs and fah in known_ahs:
                    newname = f"dos_int21_{fah:02x}"
                    edits.append((bc["start"], bc["start"] + len(name), newname))
                    res["renamed"].append({"func": f["name"], "site": sites[pick][0],
                                           "from": name, "to": newname})
                    name = newname
                    ah = fah
            exprs = [
                _reg_low_cexpr(rg.get("AX"), pnames, dseg_para),
                _val_cexpr(rg.get("DX"), pnames, dseg_para),
                _val_cexpr(rg.get("BX"), pnames, dseg_para),
                _val_cexpr(rg.get("CX"), pnames, dseg_para),
            ]
            # 去掉尾部推不出的槽 (不传给 thunk, 保留原有寄存器内容)
            while exprs and exprs[-1] is None:
                exprs.pop()
            if not any(e is not None for e in exprs):
                continue
            args = [e if e is not None else "0" for e in exprs]
            # 定位调用括号 (当前应为空参)
            lp = body.find("(", bc["start"])
            rp = lp + 1
            while rp < len(body) and body[rp].isspace():
                rp += 1
            if rp >= len(body) or body[rp] != ")":
                continue                                  # 已有参数, 不覆盖
            edits.append((lp + 1, lp + 1, ",".join(args)))
            res["bindings"].append({"func": f["name"], "ah": ah,
                                    "site": sites[pick][0], "args": args})
            fchanged = True
        if not fchanged:
            continue
        for s, e, text in sorted(edits, reverse=True):
            body = body[:s] + text + body[e:]
        f["body"] = body
        res["functions"] += 1
        res["calls"] += len(edits)
        res["enabled"] = True
    return res


_ABI_SLOT_REGS = ("AX", "DX", "BX", "CX")


def promote_register_inputs(functions: list[dict]) -> dict:
    """G36: 被调函数声明 0 形参, 但所有调用点都传了 N 个实参 -> 提升形参.

    Ghidra 对 `__regcall` 的小函数常把入参寄存器当成全局寄存器值, 原型写成
    `void f(void)`, 而调用点仍写出 `f(local_xx)`. 生成的 C 保留旧式 `long f();`
    声明后, 调用者设置了 AX/DX 却被 callee 当成无关寄存器: INT21 thunk 读到的
    是上一条指令的残留值 (find 的 f_0f22 就是 INT21 3b 路径全错). 这里只按
    「所有调用点一致地传 N 个实参」这一证据提升形参, 让 wcc 按 ABI 把 N 个槽
    装进 AX/DX/BX/CX. 参数名避开已有局部变量, 不改变函数体语义.
    """
    res: dict = {"enabled": False, "promoted": []}
    known = {f["name"] for f in functions}
    counts: dict[str, list[int]] = {}
    for f in functions:
        for name, args in collect_call_args(f.get("body") or "").items():
            if name in known:
                counts.setdefault(name, []).extend(args)
    local_names = {}
    for f in functions:
        names = set(re.findall(r"\b[A-Za-z_]\w*\b", f.get("body") or ""))
        local_names[f["name"]] = names
    for f in functions:
        if split_params(f.get("params", "")):
            continue
        cs = counts.get(f["name"]) or []
        if not cs or any(c != cs[0] for c in cs):
            continue
        n = cs[0]
        if not 1 <= n <= len(_ABI_SLOT_REGS):
            continue
        used = local_names[f["name"]]
        decls = []
        for k in range(n):
            nm = f"mach_in_{k + 1}"
            while nm in used:
                nm += "_"
            decls.append(f"undefined2 {nm}")
            used.add(nm)
        f["params"] = ",".join(decls)
        res["promoted"].append({"func": f["name"], "n": n})
        res["enabled"] = True
    return res


def fill_args_from_machine(functions: list[dict], export: dict,
                           orig_exe: str | None = None) -> dict:
    """G34: 调用点缺实参时, 用机器码寄存器数据流求出真实实参并补上.

    Ghidra 常把寄存器传参折叠成 0 实参调用 (如 f_1c8a(...) 丢了文件名指针);
    pad_missing_args 一律补 0 会把指针/句柄清零. 这里用 ImageFlow 在调用点求
    每个缺失槽 (按 watcall 槽序 AX,DX,BX,CX) 的抽象值并映射为 C 表达式
    (常量 / 调用者形参 / 字节拼装); 求不出的槽仍返回 None 交给后续补 0.
    纯机器码证据, 不针对样本/地址.
    """
    res = {"enabled": False, "filled": 0, "unknown_slots": 0, "bindings": []}
    if not orig_exe or not Path(orig_exe).exists():
        res["gap"] = "no orig_exe"
        return res
    try:
        from machine_flow import ImageFlow, UNK
    except Exception as e:                                    # pragma: no cover
        res["gap"] = f"import machine_flow: {type(e).__name__}: {e}"
        return res
    load_base = int(str((export.get("program") or {}).get("load_base", "0x10000")), 16)
    orig2fn = {f.get("orig"): f["name"] for f in functions}
    off2sym: dict[int, str] = {}
    for ef in export.get("functions", []):
        try:
            off = int(str(ef.get("entry", "0x0")), 16) - load_base
        except ValueError:
            continue
        nm = orig2fn.get(ef["name"]) or (
            "f_" + ef["name"].split("_")[-1]
            if ef["name"].startswith("FUN_") else ef["name"])
        off2sym[off] = nm
    known = {f["name"] for f in functions}
    for f in functions:
        known |= set(re.findall(r"\bdos_int21_[A-Za-z0-9_]+\b", f.get("body") or ""))
    by_name = {f["name"]: f for f in functions}
    fl = ImageFlow(orig_exe, known_entries=set(off2sym))
    for f in functions:
        body = f.get("body") or ""
        if not body:
            continue
        try:
            entry_off = int(str(f.get("entry") or "0x0"), 16) - load_base
        except ValueError:
            continue
        if entry_off < 0 or entry_off >= len(fl.img):
            continue
        body_calls = _scan_body_calls(body, known)
        by_name_mcalls: dict[str, list[int]] = {}
        for c in f.get("calls") or []:
            try:
                at = int(str(c.get("at", "0x0")), 16) - load_base
            except ValueError:
                continue
            toff = _export_call_target_off(c.get("target"), load_base)
            if toff is None:
                continue
            try:
                tgt = off2sym.get(toff)
            except Exception:                                # noqa: BLE001
                tgt = None
            if tgt:
                by_name_mcalls.setdefault(tgt, []).append(at)
        # 尾调用 (函数末尾 `jmp <另一入口>`) 没有 CALL 记录, 但寄存器仍是实参.
        tail_by_name: dict[str, list[int]] = {}
        try:
            for a, target in (fl.analyze(entry_off).get("tails") or {}).items():
                tgt = off2sym.get(target)
                if tgt:
                    tail_by_name.setdefault(tgt, []).append(a)
        except Exception:                                        # noqa: BLE001
            pass
        used: dict[str, int] = {}
        tail_used: dict[str, int] = {}
        params = split_params(f.get("params", ""))
        pnames = []
        for p in params:
            mm = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p.strip())
            pnames.append(mm.group(1) if mm else f"param_{len(pnames) + 1}")
        edits: list[tuple[int, int, str]] = []
        for bc in body_calls:
            name = bc["name"]
            if name.startswith("dos_int21_"):
                continue
            callee = by_name.get(name)
            if not callee:
                continue
            need = len(split_params(callee.get("params", "")))
            if need <= 0:
                continue
            lst = by_name_mcalls.get(name) or []
            k = used.get(name, 0)
            site = None
            if k < len(lst):
                site = lst[k]
                used[name] = k + 1
            if site is None:
                tl = tail_by_name.get(name) or []
                tk = tail_used.get(name, 0)
                if tk < len(tl):
                    site = tl[tk]
                    tail_used[name] = tk + 1
            if site is None:
                continue
            # 解析当前实参
            lp = body.find("(", bc["start"])
            inner = body[lp + 1:bc["end"] - 1]
            args = _split_top_args(inner) if inner.strip() else []
            n = len(args)
            if n >= need:
                continue
            try:
                regs = fl.regs_at_call(entry_off, site)
            except Exception:                                    # noqa: BLE001
                regs = None
            if not regs:
                continue
            new_args = [a.strip() for a in args]
            added = 0
            for slot in range(n, min(need, len(_ABI_SLOT_REGS))):
                reg = _ABI_SLOT_REGS[slot]
                val = regs.get(reg, UNK)
                expr = _val_cexpr(val, pnames)
                if expr is None:
                    res["unknown_slots"] += 1
                    expr = "0"
                new_args.append(expr)
                added += 1
            # 超过 4 个的栈参数仍交给 pad_missing_args 补 0
            while len(new_args) < need:
                new_args.append("0")
                res["unknown_slots"] += 1
            if added:
                edits.append((lp + 1, bc["end"] - 1, ",".join(new_args)))
                res["bindings"].append({"func": f["name"], "call": name,
                                        "site": site, "args": new_args[n:]})
        if not edits:
            continue
        for s, e, text in sorted(edits, reverse=True):
            body = body[:s] + text + body[e:]
        f["body"] = body
        res["filled"] += len(edits)
        res["enabled"] = True
    return res


def recover_switch_call_args(functions: list[dict], export: dict,
                             orig_exe: str | Path | None) -> dict:
    """G41: 恢复 switch 间接跳转里的 CALL + push 栈实参 (Ghidra calls 漏记).

    背景: Ghidra 对跳转表分发的 CALL 常整条漏记 (calls=[]), 导致调用点写成
    `f_xxxx()` 空参, 真栈参数丢失 -> 输出链断裂 (`?s`). 本函数用纯机器证据:
      1. 线性扫镜像找 `call <callee_entry>` 站点;
      2. 从站点前一小段做局部抽象解释, 取 call 前栈顶 push 的实参;
      3. 栈顶最后压入 = callee 第一个栈参数, 倒序对应形参;
      4. 抽象值经 _val_cexpr 转 C (caller 栈槽 ('s',k) 映射 caller 形参).
    推不出的槽补 0 并记 unknown (保守, 不用 pad_zero_calls 全补).
    """
    res = {"enabled": False, "filled": 0, "unknown_slots": 0, "bindings": []}
    if not orig_exe:
        return res
    try:
        import machine_flow as mf
    except ImportError as e:
        res["gap"] = f"import machine_flow: {e}"
        return res
    try:
        load_base = int(str((export.get("program") or {}).get("load_base", "0x10000")), 16)
    except ValueError:
        load_base = 0x10000
    by_name = {f["name"]: f for f in functions}
    # step1: 全镜像线性扫 call imm, 目标偏移 -> 站点地址列表
    fl = mf.ImageFlow(orig_exe)
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_16
        md = Cs(CS_ARCH_X86, CS_MODE_16)
        md.detail = True
    except ImportError:
        return res
    calls_by_target: dict[int, list[int]] = {}
    for ins in md.disasm(fl.img, 0):
        if ins.mnemonic != "call" or not ins.operands:
            continue
        op = ins.operands[0]
        # capstone x86: X86_OP_IMM=2 (X86_OP_MEM=3)
        if getattr(op, "type", None) == 2 and getattr(op, "imm", None) is not None:
            calls_by_target.setdefault(op.imm & 0xFFFF, []).append(ins.address)
    # 找候选 callee: 有栈参数(prologue 提升过)且存在 0 参调用点
    for f in functions:
        params = split_params(f.get("params", ""))
        if not params:
            continue
        try:
            entry = int(str(f.get("entry") or "0x0"), 16) - load_base
        except (ValueError, TypeError):
            continue
        if entry < 0:
            continue
        csites = calls_by_target.get(entry & 0xFFFF, [])
        if not csites:
            continue
        # 调用点在 caller 的 body 里, 不在 callee 自己 body 里
        pat = re.compile(r"\b" + re.escape(f["name"]) + r"\s*\(\s*\)")
        callers = [(caller, list(pat.finditer(caller.get("body") or "")))
                   for caller in functions]
        callers = [(c, ms) for c, ms in callers if ms]
        if not callers:
            continue
        # step2: 每个 call 站点局部分析取栈, 生成实参列表
        arg_sets: list[list[str]] = []
        kept_sites: list[int] = []
        for site_addr in csites:
            start = max(0, site_addr - 0x10)
            local = fl.analyze(start)
            stack = local.get("stack_sites", {}).get(site_addr)
            if not stack:
                continue
            # step3: 栈顶往前取 N 个 (倒序 = 形参顺序)
            # G45c: _val_cexpr 的 ('s',k) 分支直接返回 pnames[k] 当 C 表达式,
            # 必须传**形参名**而非完整声明 (如 "undefined2 *param_1" 会 E1058).
            caller_pnames = []
            for p in params:
                mm = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p.strip())
                caller_pnames.append(mm.group(1) if mm else f"param_{len(caller_pnames) + 1}")
            args = []
            for val in reversed(stack[-len(params):]):
                e = _val_cexpr(val, caller_pnames)
                if e is None:
                    e = "0"
                    res["unknown_slots"] += 1
                args.append(e)
            while len(args) < len(params):
                args.append("0")
                res["unknown_slots"] += 1
            # G41 保守闸: 全是补 0 (=机器码栈全推不出) 时放弃这个站点.
            # 否则等同 pad_zero_calls 破坏语义 (edit 实测 115 处补 0 -> 134 桩化).
            if not any(a != "0" for a in args):
                res["skipped_no_evidence"] = res.get("skipped_no_evidence", 0) + 1
                continue
            arg_sets.append(args)
            kept_sites.append(site_addr)
        # step4: 按源码顺序把实参填进各 caller 的 0 参调用点
        flat = 0
        for caller, ms in callers:
            body = caller.get("body") or ""
            edits = []
            for m in ms:
                if flat >= len(arg_sets):
                    break
                args = arg_sets[flat]
                newcall = f["name"] + "(" + ",".join(args) + ")"
                edits.append((m.start(), m.end(), newcall))
                res["filled"] += 1
                res["bindings"].append({"func": f["name"], "site": hex(kept_sites[flat]),
                                        "caller": caller["name"], "args": args})
                flat += 1
            for s, e, text in sorted(edits, reverse=True):
                body = body[:s] + text + body[e:]
            caller["body"] = body
    res["enabled"] = res["filled"] > 0
    return res


def bind_input_flags(functions: list[dict]) -> int:
    """Ghidra 在 INT21/算术后的包装函数里把 CPU 标志当成未初始化输入变量
    (`in_CF`/`in_ZF`...). 生成 C 里它们若留在局部变量就是 UB 随机分支.
    只在「函数内从未被赋值」时绑定到 `dos_flags` (asm INT21 thunk 捕获的 FLAGS);
    局部自己赋值的 in_ZF (Ghidra 用变量模拟比较) 保持原样. 返回替换处数.
    """
    changed = 0
    for f in functions:
        body = f.get("body") or ""
        for name, bit in FLAG_BITS.items():
            if not re.search(r"\b" + name + r"\b", body):
                continue
            m = re.search(FLAG_DECL_RE % name, body, re.M)
            if not m:
                continue
            # 检查声明之外是否有赋值 (name = / name |= ...)
            outside = body[:m.start()] + body[m.end():]
            if re.search(r"\b" + name + r"\s*(?:[|&^+\-]?=)", outside):
                continue
            if name == "in_AF":
                expr = "((dos_flags) & 0xff)"   # Ghidra 用 in_AF & 4 检查 PF 位
            else:
                expr = f"(((dos_flags) >> {bit}) & 1)"
            outside = re.sub(r"\b" + name + r"\b", expr, outside)
            # 删掉声明行 (保留换行), 再把引用替换为捕获的 FLAGS 位
            body = re.sub(FLAG_DECL_RE % name + r"\n?", "", body, count=1, flags=re.M)
            body = re.sub(r"\b" + name + r"\b", expr, body)
            f["body"] = body
            changed += 1
    return changed


def capture_live_flags_at_calls(functions: list[dict], enabled: bool = True) -> dict:
    """G51: 在调用「入口标志位仍存活」的函数前捕获真实 CPU FLAGS。

    Ghidra 把跨 CALL 存活的 FLAGS 写成被调函数的 `in_ZF`/`in_CF` 输入变量
    (原程序里 `call` 本身不改 FLAGS，调用者此前的 test/cmp 结果直接传进被调函数)。
    C 里 CALL 会重新生成 FLAGS，上一轮把这些变量统一绑到 dos_flags 只能覆盖
    INT21 thunk 捕获的 FLAGS，普通 CALL 边界仍是过期值 (edit 实测 f_1586 首条
    `jne` 走反分支)。本规则对每个「声明未赋值」的输入标志函数，在所有直接调用
    点前插入 `capture_flags_();`；该 asm 助手只读 FLAGS 到 dos_flags，不改任何
    寄存器/标志位，所以被调函数仍看到调用者原本的 ZF/CF。

    判据完全来自 Ghidra 伪代码结构 (未赋值输入标志) + C 调用图，不含样本名或偏移。
    """
    res: dict = {"enabled": bool(enabled), "sensitive": [], "sites": 0,
                 "bindings": []}
    if not enabled:
        return res
    sensitive: list[tuple[str, list[str]]] = []
    for f in functions:
        body = f.get("body") or ""
        flags: list[str] = []
        for name in FLAG_BITS:
            m = re.search(FLAG_DECL_RE % name, body, re.M)
            if not m:
                continue
            outside = body[:m.start()] + body[m.end():]
            if re.search(r"\b" + name + r"\s*(?:[|&^+\-]?=)", outside):
                continue
            flags.append(name)
        if flags:
            sensitive.append((f["name"], flags))
    res["sensitive"] = [{"function": n, "flags": fl} for n, fl in sensitive]
    if not sensitive:
        return res
    for caller in functions:
        body = caller.get("body") or ""
        positions: dict[int, list[str]] = {}
        for callee, flags in sensitive:
            pat = re.compile(r"(?<![\w])" + re.escape(callee) + r"\s*\(")
            for m in pat.finditer(body):
                positions.setdefault(m.start(), []).append(callee)
        edits: list[tuple[int, int, str]] = []
        for pos, callees in positions.items():
            open_pos = body.find("(", pos)
            if open_pos < 0:
                continue
            close_pos = _match_call_paren(body, open_pos)
            if close_pos < 0:
                continue
            # 用逗号表达式包住整个调用: 既能放进赋值/条件表达式, 又能保证
            # 捕获助手紧邻调用 (语句式插入会在 `x = f(...)` / `if (...)` 里语法错).
            edits.append((pos, close_pos + 1,
                          "(capture_flags_(), " + body[pos:close_pos + 1] + ")"))
            res["sites"] += 1
            res["bindings"].append({"caller": caller["name"],
                                    "callees": sorted(set(callees)),
                                    "at": len(body[:pos].splitlines())})
        for start, end, text in sorted(edits, reverse=True):
            body = body[:start] + text + body[end:]
        caller["body"] = body
    return res


def collect_code_segment_reps(functions: list[dict],
                              orig2name: dict[str, str]) -> dict[int, str]:
    """从 Ghidra 函数名的段号收集「代码段值 → 可代表该段的 C 函数符号」。

    edit 实测: 生成的 entry_ 把 0x3b4/0x29c4 这类 Ghidra 代码段值直接写进
    DGROUP 的 far 指针槽 (0x76fd/0x76ff...), 而 relocate_code_tables_ 在
    entry_ 之前跑, 这些写入把已重定位的段值又改回原坐标 → 跳 0101:7220
    死循环。映射依据只是 Ghidra 导出的段号, 不含样本名/偏移。
    """
    reps: dict[int, str] = {}
    for f in functions:
        m = re.match(r"FUN_([0-9a-fA-F]{4})_", f.get("orig") or "")
        if not m:
            continue
        seg = int(m.group(1), 16)
        reps.setdefault(seg, orig2name.get(f["orig"], f["name"]))
    return reps


def relocate_code_segment_stores(functions: list[dict],
                                  code_segments: dict[int, str]) -> dict:
    """把「写内存的代码段常量」替换为运行时段值助手, 不碰局部/实参里的同值常量。

    只改 LHS 是 `*(...)=` 的赋值: 这类写法在 Ghidra 里就是把 far 指针的段字
    写进 DGROUP。像 `uVar7 = 0x29c4;` / `f_4211(0x29c4,0)` 是参数或局部值,
    必须保留原语义, 不在此规则内。
    """
    res: dict = {"rewritten": 0, "sites": []}
    if not code_segments:
        return res
    pat = re.compile(r"(\*\([^\n;=]*\)[^\n;=]*=\s*)0x([0-9a-fA-F]+)\s*;")
    for f in functions:
        body = f.get("body") or ""

        def repl(m: re.Match) -> str:
            seg = int(m.group(2), 16)
            if seg not in code_segments:
                return m.group(0)
            res["rewritten"] += 1
            res["sites"].append({"function": f["name"], "seg": hex(seg),
                                 "rep": code_segments[seg]})
            return m.group(1) + f"code_seg_{seg:04x}();"

        new = pat.sub(repl, body)
        if new != body:
            f["body"] = new
    return res


def _match_call_paren(text: str, open_pos: int) -> int:
    """返回与 open_pos 处 '(' 匹配的 ')' 下标; 跳过字符串/字符常量里的括号."""
    depth = 0
    quote: str | None = None
    esc = False
    for i in range(open_pos, len(text)):
        ch = text[i]
        if quote:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _ptr_globals_by_assignment(functions: list[dict], names: set[str]) -> set[str]:
    """G48: 全局若在赋值里和指针变量互传 (piVar = g_x; g_x = ptrVar;) 则可能是
    2 字节 near 指针, 否则会被宽度推断误判成 byte (g_771c 堆链表头).
    G53: 但"被赋过指针"不等于"是指针": Ghidra 常把一个 word (如堆段值 0xad70)
    用 `char *` 局部变量中转再赋给全局. 若该全局从无指针消费用法 (下标/解引用/
    指针强转/成员访问/与 (T*)0 比较), 却有 >0xff 的整数字面量赋值, 则它是 word
    而不是指针, 否则 `g <= 参数` 之类比较会 E1010 把整个函数桩化."""
    ptr_uses = [
        r"\b{g}\s*\[",
        r"\*\s*\([^;\n]*\b{g}\b[^;\n]*\)",
        r"\*\s*{g}\b",
        r"\b{g}\s*->",
        r"\(\s*[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\*+\s*\)\s*{g}\b",
        r"\b{g}\s*(?:==|!=)\s*\(\s*[A-Za-z_]\w*\s*\*+\s*\)\s*0",
    ]

    def has_pointer_use(g: str, text: str) -> bool:
        return any(re.search(p.format(g=re.escape(g)), text) for p in ptr_uses)

    def has_word_literal_assign(g: str, text: str) -> bool:
        for m in re.finditer(
                r"\b" + re.escape(g) + r"\s*=(?!=)\s*(?:\(\s*(?:unsigned\s+|signed\s+)?\w+\s*\)\s*)?"
                r"(-?(?:0x[0-9a-fA-F]+|\d+))\s*;", text):
            try:
                v = int(m.group(1), 0)
            except ValueError:
                continue
            if v > 0xFF or v < 0:
                return True
        return False

    all_text = "\n".join(f.get("body") or "" for f in functions)
    hits: set[str] = set()
    for f in functions:
        body = f.get("body") or ""
        ptr_vars: set[str] = set()
        for m in re.finditer(
                r"\b(?:undefined2|int|uint|char|undefined1|byte|void|code)\s*\*+\s*([A-Za-z_]\w*)",
                body):
            ptr_vars.add(m.group(1))
        if not ptr_vars:
            continue
        for m in re.finditer(r"\b(g_[0-9a-fA-F]+)\b", body):
            g = m.group(1)
            if g not in names or g in hits:
                continue
            pre = body[max(0, m.start() - 60):m.start()]
            post = body[m.end():m.end() + 80]
            mm = re.search(r"([A-Za-z_]\w*)\s*=\s*(?:\([^;=]*\)\s*)?$", pre)
            if mm and mm.group(1) in ptr_vars:
                hits.add(g)
                continue
            mm2 = re.match(r"\s*=(?!=)\s*\(?\s*([A-Za-z_]\w*)\s*\)?\s*;", post)
            if mm2 and mm2.group(1) in ptr_vars:
                hits.add(g)
                continue
    return {g for g in hits
            if has_pointer_use(g, all_text) or not has_word_literal_assign(g, all_text)}


def _infer_global_width(name: str, bodies: str, ptrs: set[str]) -> str:
    """影子 DGROUP 别名宽度: 'ptr' / 'word' / 'byte'.

    判据来自生成 C 对符号的实际写法 (赋值常量大小 / 形如 `(byte)` 的截断 /
    来源变量声明宽度), 不针对具体地址. 默认 1 字节, 只有出现 16 位证据才升 word.
    """
    if name in ptrs:
        return "ptr"
    # 收集局部变量声明宽度 (byte / word). 同名局部在不同函数里声明可能不同
    # (Ghidra 的 param_1/iVar1 命名复用), 必须记录全部出现过的宽度, 不能只留
    # 第一次 setdefault —— 否则某处 `char *param_1` 会把全局推断污染成 byte
    # (G48: edit 的 g_771c 堆链表头因此被定义成 unsigned char, 写入降位截断).
    var_w: dict[str, set[str]] = {}
    for m in re.finditer(
            r"\b(byte|char|undefined1|bool)\s+\*?\s*([A-Za-z_]\w*)", bodies):
        var_w.setdefault(m.group(2), set()).add("byte")
    for m in re.finditer(
            r"\b(undefined2|int|uint|unsigned|word|ushort|short|long|ulong|code)\s+\*?\s*([A-Za-z_]\w*)",
            bodies):
        var_w.setdefault(m.group(2), set()).add("word")
    for m in re.finditer(
            r"\b(?:undefined2|int|uint|char|undefined1|byte|void|code)\s*\*+\s*([A-Za-z_]\w*)",
            bodies):
        var_w.setdefault(m.group(1), set()).add("ptr")
    word_ev = False
    byte_ev = False
    for m in re.finditer(r"(?<!\w)" + re.escape(name) + r"(?!\w)", bodies):
        pre = bodies[max(0, m.start() - 40):m.start()]
        post = bodies[m.end():m.end() + 160]
        # 字符字面量比较 / 赋值 -> byte
        if re.match(r"\s*(?:==|!=)\s*'", post) or re.match(r"\s*=\s*'", post):
            byte_ev = True
        if re.search(r"=\s*\((?:byte|char|undefined1)\)", post):
            byte_ev = True
        # 赋值表达式
        am = re.match(r"\s*=(?!=)\s*([^;]+);", post)
        if am:
            expr = am.group(1).strip()
            if re.match(r"^\((?:byte|char|undefined1)\)", expr):
                byte_ev = True
            elif re.match(r"^\((?:char\s*\*|undefined2|int|uint|word)\)", expr):
                word_ev = True
            elif expr.startswith("'") and len(expr) <= 5:
                byte_ev = True
            elif re.match(r"^-?(?:0x[0-9a-fA-F]+|\d+)$", expr):
                try:
                    v = int(expr, 0)
                except ValueError:
                    v = 0
                if abs(v) > 0xff or v < 0:
                    word_ev = True
            else:
                if "<<" in expr or ">>" in expr or "(" in expr and ")" in expr:
                    word_ev = True
                elif re.match(r"^([A-Za-z_]\w*)", expr):
                    v = var_w.get(re.match(r"^([A-Za-z_]\w*)", expr).group(1)) or set()
                    if "word" in v or "ptr" in v:
                        word_ev = True
                    elif "byte" in v:
                        byte_ev = True
                if re.search(r"unaff_[A-Z]{2}\b", expr):
                    word_ev = True
                if re.match(r"^g_", expr):
                    word_ev = True
        # 与 16 位常量比较
        if re.match(r"\s*(?:==|!=|<=|>=|<|>)\s*(?:0x[0-9a-fA-F]{3,}|\d{4,})", post):
            word_ev = True
    if word_ev:
        return "word"
    if byte_ev:
        return "byte"
    return "byte"


def _direct_ptr_use(name: str, text: str) -> bool:
    """G70: 生成 C 里该全局是否被当作指针直接消费.

    只认真指针用法: 解引用 `*g`, 下标 `g[`, 成员 `g->`, 经指针调用 `g(`, 或
    直接把符号自身强转成指针 `(T *)g`. 单纯与 `(T *)0xNNNN` 比较、经指针
    临时变量中转赋值, 都可能只是 Ghidra 把 16 位整数误标成指针, 不算证据.
    """
    g = re.escape(name)
    pats = (
        r"\*\s*" + g + r"\b",
        r"\b" + g + r"\s*\[",
        r"\b" + g + r"\s*->",
        r"\b" + g + r"\s*\(",
        r"\(\s*[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\*+\s*\)\s*" + g + r"\b",
    )
    return any(re.search(p, text) for p in pats)


def _machine_dgroup_widths(orig_exe: str | None, export: dict,
                           load_base: int, dseg_seg: int, window: int,
                           named_offsets: set[int] | None = None) -> dict[int, str]:
    """G49 硬证据: 反汇编原 MZ, 记录 DGROUP 绝对偏移 [imm16] 的访问宽度.

    `mov bx, word ptr [0x7711]` => 0x7711 是 word; `mov byte ptr [x],al` => byte.
    另检测相邻两条 `mov [off],ax; mov [off+2],dx` (同一 long 值的高低字) => off
    是 4 字节对象, 避免 Ghidra 把一个 long 别名成 1 字节变量而截断写入.
    返回 {offset: "word"/"byte"/"long"}; 只统计落在 DGROUP 窗口内的偏移.
    """
    out: dict[int, str] = {}
    if not orig_exe or not Path(orig_exe).exists():
        return out
    try:
        import capstone
        from capstone.x86 import X86_OP_MEM, X86_OP_REG
        from machine_flow import read_mz_image
    except Exception:
        return out
    try:
        img = read_mz_image(orig_exe)
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
        md.detail = True
    except Exception:
        return out

    def add(off: int, w: str):
        rank = {"byte": 1, "word": 2, "long": 3}
        if rank[w] > rank.get(out.get(off, "byte"), 0):
            out[off] = w

    for ef in export.get("functions") or []:
        try:
            entry = int(str(ef["entry"]), 16)
            size = int(ef.get("size") or 0)
        except (ValueError, TypeError, KeyError):
            continue
        start = entry - load_base
        if start < 0 or start >= len(img) or size <= 0:
            continue
        insns = list(md.disasm(img[start:start + min(size, 0x2000)], entry))
        for i, ins in enumerate(insns):
            memops = [o for o in ins.operands
                      if o.type == X86_OP_MEM and not o.mem.base and not o.mem.index]
            for o in memops:
                off = o.mem.disp & 0xFFFF
                if off < window:
                    add(off, "word" if o.size == 2 else "byte")
                # 相邻 mov [off],reg16 / mov [off+2],reg16 => 4 字节对象
                if o.size == 2 and ins.mnemonic.lower() == "mov" and len(ins.operands) == 2 \
                        and ins.operands[0].type == X86_OP_MEM \
                        and ins.operands[1].type == X86_OP_REG and i + 1 < len(insns):
                    nxt = insns[i + 1]
                    hi_off = (o.mem.disp + 2) & 0xFFFF
                    # 若高字偏移也被 Ghidra 单独命名 (独立 DAT 符号), 说明这是两个
                    # 独立的 word 变量 (如 0x7711/0x7713 各存一段寄存器), 不能合并
                    # 成 long —— 否则读 0x7711 会连带读到 0x7713 的值.
                    hi_named = bool(named_offsets and hi_off in named_offsets)
                    if nxt.mnemonic.lower() == "mov" and len(nxt.operands) == 2 \
                            and nxt.operands[0].type == X86_OP_MEM \
                            and nxt.operands[1].type == X86_OP_REG \
                            and (nxt.operands[0].mem.disp & 0xFFFF) == hi_off \
                            and not nxt.operands[0].mem.base and not hi_named:
                        add(off, "long")
    return out


def shadow_global_aliases(export: dict, functions: list[dict],
                          smap: dict[str, str], lay: dict,
                          ptr_globals: set[str],
                          orig_exe: str | None = None) -> dict[str, dict]:
    """G23 影子模式修正: `DAT_12ba_02c0` 等命名全局是**原 DGROUP 里的绝对偏移**,
    不能生成独立 `_DATA` 变量 (会与 SHADOW 镜像脱节, 启动代码写的标志/指针读不到).
    这里把每个属于当前 DGROUP 段的命名符号映射到 `*(TYPE *)(offset)` 宏, 直接读写
    SHADOW 段内对应偏移; 宽度按生成 C 里的赋值/比较证据推断.
    """
    load_base = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
    dseg_seg = ((load_base + int(lay["dseg_off"])) >> 4) & 0xFFFF
    dseg_linear = load_base + int(lay["dseg_off"])
    window = int(lay.get("window") or 0x10000)
    bodies = "\n".join(f["body"] for f in functions)
    out: dict[str, dict] = {}
    raw_text = "\n".join(f.get("pseudocode") or "" for f in export.get("functions", []))
    # G49: 机器码硬证据 (DGROUP 绝对偏移访问宽度) 优先于生成 C 的启发式.
    # 相邻两字是否被 Ghidra 各起一个 DAT 名, 用来区分"两个独立 word"和"一个 long".
    named_offsets = {int(m.group(3), 16)
                     for m in re.finditer(r"\b(DAT|UNK|PTR)_([0-9a-fA-F]+)_([0-9a-fA-F]+)\b",
                                          raw_text)
                     if int(m.group(2), 16) == dseg_seg}
    mach_w = _machine_dgroup_widths(orig_exe, export, load_base, dseg_seg, window,
                                    named_offsets=named_offsets)
    ctype_of = {"ptr": "char *", "long": "unsigned long", "word": "unsigned short",
                "byte": "unsigned char"}

    def add_sym(val: str, off: int, src: str):
        width = _infer_global_width(val, bodies, ptr_globals)
        if off in mach_w:
            mw = mach_w[off]
            # 机器码证实为 word/long 时升宽 (硬证据压过 C 文本启发式); 指针维持 ptr,
            # 但 G70: 若生成 C 中没有任何直接指针消费, 且机器码按 word 访问该槽,
            # 则 ptr 只是 Ghidra 把 16 位整数与 (T*) 比较/中转造成的误判 -> 回落 word.
            if width != "ptr" and mw in ("word", "long"):
                width = mw
            elif (width == "ptr" and mw in ("word", "long")
                  and not _direct_ptr_use(val, bodies)):
                width = mw
        out[val] = {"seg": dseg_seg, "off": off, "width": width,
                    "ctype": ctype_of[width], "src": src}

    cand_names = {("g_" + m.group(3).lower())
                  for m in re.finditer(r"\b(DAT|UNK|PTR)_([0-9a-fA-F]+)_([0-9a-fA-F]+)\b", raw_text)}
    ptr_globals = set(ptr_globals) | _ptr_globals_by_assignment(functions, cand_names)
    seen: set[str] = set()
    for m in re.finditer(r"\b(DAT|UNK|PTR)_([0-9a-fA-F]+)_([0-9a-fA-F]+)\b", raw_text):
        pre, seg_s, off_s = m.group(1), m.group(2), m.group(3)
        if int(seg_s, 16) != dseg_seg:
            continue
        val = {"DAT": "g_", "UNK": "u_", "PTR": "p_"}[pre] + off_s.lower()
        if val in seen:
            continue
        seen.add(val)
        add_sym(val, int(off_s, 16), f"{pre}_{seg_s}_{off_s}")

    # G49: Ghidra `uRam0003b1f4` 一类符号是线性地址 (load_base + DGROUP 偏移),
    # 之前被当独立 unsigned char 全局生成, 与原 SHADOW 镜像脱节. 线性地址落在
    # DGROUP 窗口内的一律别名到 SHADOW 偏移; 宽度用机器码证据定 (0x8c38 是 long).
    for m in re.finditer(r"\b([iupc]?Ram)([0-9a-fA-F]{5,})\b", bodies):
        name, addr_s = m.group(1) + m.group(2), m.group(2)
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        off = addr - dseg_linear
        if not (0 <= off < window):
            continue
        if name in seen:
            continue
        seen.add(name)
        width = "word"
        if off in mach_w:
            width = mach_w[off]
        if name in ptr_globals:
            width = "ptr"
        out[name] = {"seg": dseg_seg, "off": off, "width": width,
                     "ctype": ctype_of[width], "src": f"{name}@linear:0x{addr:x}"}
    return out


_ORIG_IMG_CACHE: dict[str, bytes] = {}


def _orig_image_bytes(shadow_lay: dict) -> bytes:
    """读取原 MZ 镜像 (去掉头部后的 load module 字节). 供重定位时核对目标字节."""
    path = str(shadow_lay["orig_exe"])
    cache = _ORIG_IMG_CACHE.get(path)
    if cache is not None:
        return cache
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"not MZ: {path}")
    cparhdr = struct.unpack_from("<H", data, 8)[0]
    img = data[cparhdr * 16:]
    _ORIG_IMG_CACHE[path] = img
    return img


def _bare_ret_target(img: bytes, off: int) -> bool:
    """off 处是否为 "什么也不做就返回" 的极小桩 (ret / retf, 允许前导 nop).
    这类地址常被赋给函数指针 (Watcom 空钩子), Ghidra 不把它当函数入口."""
    if off < 0 or off >= len(img):
        return False
    i = off
    while i < len(img) and img[i] == 0x90 and i - off < 8:
        i += 1
    if i >= len(img):
        return False
    return img[i] in (0xC3, 0xCB, 0xC2, 0xCA)


def _dgroup_code_ptr_cells(export: dict) -> set[int]:
    """G31b: 从 Ghidra 伪代码里找 "把 DGROUP 某字当函数指针调用" 的证据.

    Ghidra 对 `call word ptr [0x2b4]` 生成 `(*(code *)*(undefined2 *)0x2b4)()`,
    其中 0x2b4 是原 DGROUP 偏移. 返回这些单元偏移集合; 只重定位有证据的单元,
    避免把恰好等于代码偏移的普通数据字也改写."""
    cells: set[int] = set()
    pats = [
        r"\(\s*code\s*\*+\s*\)\s*\*\s*\(\s*(?:undefined2|undefined|word|ushort|short|int|uint)\s*\*\s*\)\s*(0x[0-9a-fA-F]+)",
        r"\(\s*code\s*\*\*\s*\)\s*(0x[0-9a-fA-F]+)",
    ]
    for f in export.get("functions", []):
        pc = f.get("pseudocode") or ""
        for pat in pats:
            for m in re.finditer(pat, pc):
                cells.add(int(m.group(1), 16))
    return cells


def _mz_far_code_ptr_cells(shadow_lay: dict) -> list[tuple[int, int, int]]:
    """G48: 解析原 exe 的 MZ 重定位表, 找出影子 DGROUP init 区里 far 代码指针.

    判据: 重定位表项指向的字落在 DGROUP init 区内, 且当前裸值 == MZ e_cs
    (代码段段值, 运行时 loader 会加上装载段). 该字是 far 指针的段字, 其前
    2 字节 (DGROUP 偏移 dg-2) 是偏移字. 返回 [(DGROUP偏移(off字), off字, 裸段字)].
    """
    path = str(shadow_lay.get("orig_exe") or "")
    if not path:
        return []
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        return []
    crlc = struct.unpack_from("<H", data, 6)[0]
    roff = struct.unpack_from("<H", data, 0x18)[0]
    raw_cs = struct.unpack_from("<H", data, 0x16)[0]
    init: bytes = shadow_lay.get("init_bytes") or b""
    dseg = int(shadow_lay["dseg_off"])
    out: list[tuple[int, int, int]] = []
    if roff + crlc * 4 > len(data):
        return out
    for i in range(crlc):
        off, seg = struct.unpack_from("<HH", data, roff + i * 4)
        mod = seg * 16 + off
        if mod < dseg or mod + 2 > dseg + len(init):
            continue
        dg = mod - dseg
        w = init[dg] | (init[dg + 1] << 8)
        if w != raw_cs or dg < 2:
            continue
        offw = init[dg - 2] | (init[dg - 1] << 8)
        out.append((dg - 2, offw, raw_cs))
    return out


def code_table_relocations(export: dict, functions: list[dict],
                           shadow_lay: dict) -> tuple[list[dict], list[dict]]:
    """G31/G31b: 影子 DGROUP 里保存的是**原程序**的代码指针 (near 偏移),
    重编译后的函数布局与原来不同, 直接间接调用会跳到错误地址。分两类来源:
      1) Watcom 6 字节 init/exit 记录 (flag, priority, near 代码偏移, pad);
      2) Ghidra 伪代码里以 `(*(code *)*(undefined2 *)0xNNNN)()` 形态读取的
         DGROUP 字 (如 find 的 0x2b4/0x2b6 指向空钩子 0xdc6).
    对每个单元: 值恰好等于某已翻译函数原偏移 -> 指向该符号; 否则若原镜像该
    偏移是裸 ret 空桩 -> 生成同语义 stub; 其余记入 unresolved 供审计.
    返回 ([{off, sym, orig, orig_off, kind}], [unresolved...])。
    """
    init: bytes = shadow_lay.get("init_bytes") or b""
    lb = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
    off2sym: dict[int, tuple[str, str]] = {}
    mod2sym: dict[int, tuple[str, str]] = {}
    for f in functions:
        if f.get("orig", "").startswith("(unexported"):
            continue
        for ef in export.get("functions", []):
            if ef.get("name") == f["orig"]:
                off = int(ef["entry"], 16) - lb
                if 0 <= off < 0x10000:
                    off2sym[off] = (f["name"], f["orig"])
                if 0 <= off < 0x100000:
                    mod2sym[off] = (f["name"], f["orig"])
                break
    img = _orig_image_bytes(shadow_lay) if shadow_lay.get("orig_exe") else b""
    out: list[dict] = []
    unresolved: list[dict] = []
    seen: set[int] = set()

    def add_cell(cell: int, kind: str) -> None:
        if cell in seen or cell < 0 or cell + 2 > len(init):
            return
        w = init[cell] | (init[cell + 1] << 8)
        if w == 0:
            return
        if w in off2sym:
            sym, orig = off2sym[w]
        elif img and _bare_ret_target(img, w):
            sym, orig = f"stub_ret_{w:04x}", f"orig_ret_stub@0x{w:x}"
        else:
            unresolved.append({"off": cell, "orig_off": w, "kind": kind})
            return
        seen.add(cell)
        out.append({"off": cell, "sym": sym, "orig": orig,
                    "orig_off": w, "kind": kind})

    # 1) Watcom 6 字节 init/exit 记录: byte0==0 (近调用), byte1!=0, pad==0
    for i in range(0, max(0, len(init) - 5), 2):
        if init[i] != 0:
            continue
        if init[i + 1] == 0:
            continue
        w = init[i + 2] | (init[i + 3] << 8)
        pad = init[i + 4] | (init[i + 5] << 8)
        if pad != 0 or w == 0 or w not in off2sym:
            continue
        if (i + 2) in seen:
            continue
        sym, orig = off2sym[w]
        seen.add(i + 2)
        out.append({"off": i + 2, "sym": sym, "orig": orig,
                    "orig_off": w, "kind": "init_record"})

    # 2) 伪代码证据: 作为 code 指针读取的 DGROUP 字
    for cell in sorted(_dgroup_code_ptr_cells(export)):
        add_cell(cell, "data_code_ptr")
    # 3) G48 far 代码指针 (4 字节 off+seg, seg 字经 MZ 重定位到代码段):
    #    Watcom 6 字节 init/exit 记录 [flag, prio, off_word, seg_word] 里的
    #    far 指针, 及数据段里其它 far 函数指针. 影子 DGROUP 拷贝的是重定位前
    #    的裸值, 必须改写成 recon 中对应符号的 far 地址 (off + seg).
    for cell, offw, raw_seg in _mz_far_code_ptr_cells(shadow_lay):
        if cell in seen:
            continue
        target_mod = (raw_seg << 4) + offw
        if target_mod in mod2sym:
            sym, orig = mod2sym[target_mod]
        else:
            unresolved.append({"off": cell, "orig_off": offw, "seg_raw": raw_seg,
                               "kind": "far_code_ptr"})
            continue
        seen.add(cell)
        out.append({"off": cell, "sym": sym, "orig": orig, "orig_off": offw,
                    "kind": "far_code_ptr", "far": True})
    return out, unresolved


def bind_runtime_segments(functions: list[dict], shadow_lay: dict,
                          export: dict) -> dict:
    """G48: 影子模式入口 PSP/段寄存器运行时段语义绑定.

    原程序入口 DS=ES=PSP: Watcom 启动代码在切入 DGROUP 之前用 DS 读 PSP 的
    0002(可用内存顶)/002C(环境段)/0080(命令行长度)/0081(命令行尾). Ghidra 把
    这些 DS 相对访问拍平成裸偏移 `*(int *)0x2` / `*(byte *)0x80` /
    `*(undefined2 *)0x2c` / `(char *)0x81`; recon 里 DS 恒为 DGROUP, 直接编译
    会误读 SHADOW 镜像低地址 (0x0..0x20 是 DGROUP 数据, 不能覆盖).
    启动桩在 DOS 入口保存 PSP 段并把 PSP/环境块拷进 C 全局 psp_copy/env_copy;
    本函数只做「有机器证据的伪代码形态」改写 (不针对函数名):
      * 含上述裸偏移 PSP 访问的启动类函数: 访问改到 psp_copy/env_copy,
        `unaff_DS` 绑定为 psp_seg;
      * 其它读 `unaff_DS` (未自行赋值) 的函数: 绑为 dgroup_seg (C 侧 DS 恒
        为 DGROUP);
      * 伪代码里的 DGROUP 段常量 (导出坐标, 如 0x3259; 对应原 exe 里被 MZ
        重定位的立即数) 在赋值/比较/传参/CONCAT22 位置换成运行段变量 dgroup_seg;
        位运算/加法里的同值常量可能是真数据常量, 不动.
    """
    load_base = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
    dseg_seg = ((load_base + int(shadow_lay["dseg_off"])) >> 4) & 0xFFFF
    # Ghidra 坐标段 (dseg_seg) 与原 exe 里 MZ 装载前的运行段常量差 load_base>>4:
    # 例如 dseg_seg=0x3259 而机器码立即数是 0x2259 (`mov ax,0x2259; mov ds,ax`).
    # 两者都是 DGROUP 段, 生成 C 里都该绑到运行时 dgroup_seg.
    run_seg = ((int(shadow_lay["dseg_off"]) >> 4)) & 0xFFFF
    lit = re.escape(f"0x{dseg_seg:x}")
    seg_hexes = sorted({format(dseg_seg, "x"), format(run_seg, "x")},
                       key=len, reverse=True)
    lit_re = re.compile(r"\b0x(?:" + "|".join(seg_hexes) + r")\b", re.I)
    deref_re = re.compile(
        r"\*\(\s*(int|byte|undefined2|undefined1|char|undefined)\s*\*\s*\)\s*"
        r"0x(0*2|0*2c|0*80)\b", re.I)
    ptr81_re = re.compile(r"\(\s*char\s*\*\s*\)\s*0x81\b")
    env_ptr_re = re.compile(
        r"(=\s*\*\(\s*undefined2\s*\*\s*\)\s*\(psp_copy \+ 0x2c\);"
        r"\s*\r?\n\s*\w+\s*=\s*)\(uint \*\)0x0\b")
    stats = {"dseg_seg": dseg_seg, "startup_functions": [],
             "unaff_ds_psp": [], "unaff_ds_dgroup": [],
             "psp_access_rewrites": 0, "env_copy_rewrites": 0,
             "dgroup_seg_literal_rewrites": 0}

    def _sub_lit(body: str) -> tuple[str, int]:
        n = 0
        for hx in seg_hexes:
            rules = [
                (re.compile(r"=\s*0x" + hx + r"\s*;", re.I), "= dgroup_seg;"),
                (re.compile(r"=\s*0x" + hx + r"\s*,", re.I), "= dgroup_seg,"),
                (re.compile(r"(==|!=)\s*0x" + hx + r"\b", re.I), r"\1 dgroup_seg"),
                (re.compile(r",\s*0x" + hx + r"\s*\)", re.I), ",dgroup_seg)"),
                (re.compile(r"\(\s*0x" + hx + r"\s*,", re.I), "(dgroup_seg,"),
                (re.compile(r"CONCAT22\(\s*0x" + hx + r"\s*,", re.I),
                 "CONCAT22(dgroup_seg,"),
            ]
            for rx, rep in rules:
                body, k = rx.subn(rep, body)
                n += k
        return body, n

    for f in functions:
        body = f.get("body") or ""
        touches_psp = bool(deref_re.search(body) or ptr81_re.search(body))
        has_unaff = bool(re.search(r"\bunaff_DS\b", body))
        has_decl = bool(re.search(r"(?:undefined2|uint|ushort|int)\s+unaff_DS\s*;", body))
        assigned = bool(re.search(r"\bunaff_DS\s*=(?!=)", body))
        if touches_psp:
            stats["startup_functions"].append(f["name"])
            for _ in range(8):
                def _rep(m):
                    stats["psp_access_rewrites"] += 1
                    off = int(m.group(2), 16)
                    return f"*({m.group(1)} *)(psp_copy + 0x{off:x})"
                nb = deref_re.sub(_rep, body)
                nb, k = ptr81_re.subn("(char *)(psp_copy + 0x81)", nb)
                stats["psp_access_rewrites"] += k
                nb, k = env_ptr_re.subn(r"\1(uint *)env_copy", nb)
                stats["env_copy_rewrites"] += k
                if nb == body:
                    break
                body = nb
            if has_decl and re.search(r"undefined2 unaff_DS;", body):
                body = body.replace("undefined2 unaff_DS;", "undefined2 unaff_DS = psp_seg;", 1)
                stats["unaff_ds_psp"].append(f["name"])
        elif has_decl and has_unaff and not assigned:
            body = body.replace("undefined2 unaff_DS;", "undefined2 unaff_DS = dgroup_seg;", 1)
            stats["unaff_ds_dgroup"].append(f["name"])
        # G53: 影子构建里 C 代码运行在 DS=ES=SS=DGROUP. Ghidra 把未赋值的
        # 「读 SS/ES 寄存器」拍成 unaff_SS/unaff_ES 局部变量; 未初始化会导致
        # 依赖它的条件 (如 CARRY2(x, unaff_SS - g_76ee)) 随机取值分支跑偏.
        # 与 C 侧实际段寄存器一致绑定为 dgroup_seg (函数内已自行赋值的保持原样).
        for _seg in ("SS", "ES"):
            _nm = f"unaff_{_seg}"
            if re.search(r"\b" + _nm + r"\b", body) \
                    and not re.search(r"\b" + _nm + r"\s*=(?!=)", body):
                body, _k = re.subn(
                    r"\b((?:undefined2|uint|ushort|int)\s+" + _nm + r")\s*;",
                    r"\1 = dgroup_seg;", body, count=1)
                if _k:
                    stats.setdefault(f"unaff_{_seg.lower()}_dgroup", []).append(f["name"])
        if lit_re.search(body):
            body, k = _sub_lit(body)
            stats["dgroup_seg_literal_rewrites"] += k
        f["body"] = body
    return stats


_LOCAL_DECL_RE = re.compile(
    r"^(\s*)((?:unsigned|signed|char|short|int|long|byte|word|dword|bool|code|void"
    r"|undefined[124]?|uint|ushort|uchar|ulong|sbyte|uint3)"
    r"(?:\s+[A-Za-z_]\w*|\s*\*\s*)*?)\s*(local_[0-9a-fA-F]+)\s*(\[[^\]]*\])?\s*;\s*$")


def postprocess_locals(body: str, zero_init: bool = False, volatile: bool = False) -> str:
    """ARL 修复动作: 对伪代码局部变量做保守、可审计的源码级变换.

    - zero_init: 未初始化的 local_* 标量声明补 `= 0` (消除翻译后读垃圾值/随机分支);
    - volatile:  含取地址局部变量的函数里, 给 local_* 加 volatile, 阻止 wcc 把
      "寄存器帧按固定偏移写入" 当作死代码删除 (f_0ace 类缺陷的源码级修复).
    """
    if not (zero_init or volatile):
        return body
    lines: list[str] = []
    for ln in body.splitlines():
        m = _LOCAL_DECL_RE.match(ln)
        if m:
            indent, typ, name, arr = (m.group(1), m.group(2).strip(),
                                      m.group(3), m.group(4) or "")
            sep = "" if typ.endswith("*") else " "
            if volatile:
                lines.append(f"{indent}volatile {typ}{sep}{name}{arr};")
                continue
            if zero_init and not arr:
                lines.append(f"{indent}{typ}{sep}{name} = 0;")
                continue
        lines.append(ln)
    return "\n".join(lines)


def _code_seg_helper_lines(code_segments: dict[int, str] | None,
                           definitions: bool = False) -> list[str]:
    """G51b: 把 Ghidra 代码段常量翻译成 recon 运行时段号的助手。"""
    if not code_segments:
        return []
    out: list[str] = []
    for seg, rep in sorted(code_segments.items()):
        name = f"code_seg_{seg:04x}"
        if definitions:
            out += [f"unsigned short {name}(void)",
                    "{",
                    "    farcode _fp;",
                    f"    _fp = (farcode){rep};",
                    "    return *((unsigned short *)&_fp + 1);",
                    "}"]
        else:
            out.append(f"extern unsigned short {name}(void);")
    return out


def _strip_param_shadow_decls(body: str, params: str) -> str:
    """G29/G65: 剔除函数体内与形参同名的局部声明行 (E1034 'already defined').

    来源: Ghidra 伪代码自带, 或 promote_stack_args 把 in_stack 提升为形参后 body
    里残留旧声明, 或 loose/unloose 往返. 只认真正的声明形态, 不误删 `return ...;`.
    emit_c 与 emit_parts 共用, 防止分片/影子路径漏掉这一步.
    """
    param_names = []
    for p in split_params(params):
        p = p.strip()
        m = re.search(r"([A-Za-z_]\w*)\s*(?:\[\s*\])?\s*$", p)
        if m:
            param_names.append(m.group(1))
    if not param_names:
        return body
    decl_re = re.compile(
        r"^(?!(?:return|goto|break|continue|else|if|while|for|switch|"
        r"case|default|do|sizeof)\b)"
        r"[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*|\s*\*\s*)*(?:\s+|\*)("
        + "|".join(re.escape(p) for p in param_names)
        + r")\s*(?:\[\s*\])?\s*;\s*$")
    return "\n".join(ln for ln in body.splitlines()
                     if not decl_re.match(ln.strip()))


def emit_c(functions: list[dict], order: list[str], smap: dict[str, str],
           stubbed: set[str], main_sym: str | None, strings: list[str] | None = None,
           globals_extra: list[str] | None = None,
           ptr_globals: set[str] | None = None,
           zero_init_globals: bool = False,
           string_xrefs: dict | None = None,
           shadow_globals: dict[str, dict] | None = None,
           code_relocs: list[dict] | None = None,
           zero_init_locals: bool = False,
           volatile_locals: set[str] | None = None,
           runtime_segs: bool = False,
           code_segments: dict[int, str] | None = None) -> str:
    by_name = {f["name"]: f for f in functions}
    out = [PRELUDE, ""]
    sh = shadow_globals or {}
    # asm INT21 thunk 捕获的 FLAGS + 影子 DGROUP 命名全局别名
    out.append("unsigned short dos_flags = 0;")
    out.append("extern void capture_flags_(void);")
    if runtime_segs:
        # G48: 启动桩在 DOS 入口捕获的运行时段寄存器 + PSP/环境块副本
        out.append("unsigned char psp_copy[0x100];")
        out.append("unsigned char env_copy[0x800];")
        out.append("unsigned short psp_seg;")
        out.append("unsigned short dgroup_seg;")
    for sym, spec in sorted(sh.items()):
        out.append(f"#define {sym} (*( {spec['ctype']} *)0x{spec['off']:04x})  "
                   f"/* {spec['src']} @DGROUP:{spec['off']:04x} */")
    out.append("")
    # 预声明: 空参声明, 降低调用处参数个数不匹配的硬错误 (C89 无原型兼容)
    for n in order:
        f = by_name.get(n)
        if not f:
            continue
        out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else _clean_params(f['params'])});")
    out.append("")
    # G31: 影子 DGROUP 代码指针重定位 (启动桩在 entry_ 之前调用)
    if code_relocs is not None:
        stubs = []
        for r in code_relocs:
            if r["sym"].startswith("stub_ret_") and r["sym"] not in {x["sym"] for x in stubs}:
                stubs.append(r)
        for r in stubs:
            off = int(r["sym"].split("_")[-1], 16)
            out.append(f"/* G31b: 原镜像 @0x{off:04x} 为裸 ret 空桩, 生成同语义函数 */")
            out.append(f"long {r['sym']}(void) {{ return; }}")
            out.append("")
        out.append("/* G31 code-pointer relocation (DGROUP -> recon symbols) */")
        out.append("void relocate_code_tables(void)")
        out.append("{")
        for r in code_relocs:
            if r.get("far"):
                out.append(f"    {{ farcode _fp; _fp = (farcode){r['sym']}; "
                           f"*(unsigned short *)0x{r['off']:04x} = *(unsigned short *)&_fp; "
                           f"*(unsigned short *)0x{r['off'] + 2:04x} = *((unsigned short *)&_fp + 1); }}"
                           f"  /* {r['orig']} @0x{r['orig_off']:04x} [far_code_ptr] */")
            else:
                out.append(f"    *(unsigned short *)0x{r['off']:04x} = "
                           f"(unsigned short)(void *){r['sym']};  /* {r['orig']} @0x{r['orig_off']:04x} [{r.get('kind','')}] */")
        out.append("    return;")
        out.append("}")
        out.append("")
    out.extend(_code_seg_helper_lines(code_segments, definitions=True))
    if code_segments:
        out.append("")
    # 全局数据符号 (Ghidra DAT_): 未落在影子 DGROUP 的才给实体
    gnames = {sym for sym in smap.values() if sym.startswith("g_")}
    gnames |= set(globals_extra or [])
    gnames -= set(sh)
    ptrs = ptr_globals or set()
    for sym in sorted(gnames):
        init = " = 0" if zero_init_globals else ""
        out.append(f"unsigned short *{sym}{init};" if sym in ptrs else f"unsigned char {sym}{init};")
    if strings:
        out.append("/* 字符串常量表: 从 exe 字符串区恢复 (xref 未绑定) */")
        out.extend(strings)
    if string_xrefs:
        out.append("/* G22 string xrefs (机器码 MOV reg,imm16 取证, 仅标注不强行改 C) */")
        for x in (string_xrefs.get("xrefs") or [])[:200]:
            name = smap.get(x.get("function"), x.get("function", "?"))
            val = str(x.get("value") or "").replace("\n", "\\n").replace("\r", "\\r").replace("*/", "* /")
            out.append(f"/* {name} <- {x.get('string')} @{x.get('site')} "
                       f"{x.get('reg')} [{x.get('kind', 'mov_imm16')}]: {val[:120]} */")
    out.append("")
    for n in order:
        f = by_name.get(n)
        if not f:
            continue
        out.append(f"/* {f['name']}  <-  {f['orig']}  (orig_ret: {f.get('decl_ret','?')}) */")
        if n in stubbed:
            out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else _clean_params(f['params'])}) {{ return 0; }}")
        else:
            out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else _clean_params(f['params'])})")
            body = _strip_param_shadow_decls(f["body"], f["params"])
            if f.get("loose"):
                decls = params_as_locals(f["params"])
                if decls:
                    body = "{\n  " + "\n  ".join(decls) + "\n" + body.lstrip().lstrip("{")
            _vol = bool(volatile_locals and f["name"] in volatile_locals)
            if zero_init_locals or _vol:
                body = postprocess_locals(body, zero_init=zero_init_locals, volatile=_vol)
            out.append(body)
        out.append("")
    if main_sym and main_sym in by_name:
        mf = by_name[main_sym]
        inv = _main_invocation(mf)
        ret = mf.get("ret", "void")
        if ret.strip() == "void":
            out.append(f"int main(void) {{ {inv}; return 0; }}")
        else:
            out.append(f"int main(void) {{ return (int){inv}; }}")
    else:
        out.append("int main(void) { return 0; }")
    return "\n".join(out) + "\n"


def _clean_params(params: str) -> str:
    """Ghidra 漏标/裁剪后的形参串可能残留尾逗号 (..,param_3,), Watcom 报 E1127."""
    return (params or "").rstrip().rstrip(",").rstrip()


def _proto(f: dict) -> str:
    return f"extern {f['ret']} {f['name']}({'' if f.get('loose') else _clean_params(f['params'])});"


def _main_invocation(f: dict) -> str:
    """main thunk 调用串: 按 user main 的形参个数补实参 0.

    WATCOM CRT thunk 实测 `FUN_29c4_0647(0)` (G29 签名字节反推), 且 C89 下
    `long f(param);` 的原型要求调用实参个数一致, 否则 E1151. 之前 main() 写死
    无参调用, 一旦 P12-a 把 user main (f_0647) 设为入口就必崩 —— 这里按形参
    个数生成零实参, 既匹配 CRT 语义又保证编译闭合.
    """
    n = 0 if f.get("loose") else len(split_params(f.get("params", "")))
    return f["name"] + "(" + ",".join(["0"] * n) + ")"


def plan_block_chunks(order: list[str], functions: list[dict],
                      blocks: dict[str, int], budget_lines: int = 2000,
                      ) -> tuple[list[list[str]], list[str]]:
    """按**段**分组后再按行数在段内细分 (P12-b/c).

    与 plan_chunks 的本质区别: 分片边界来自二进制的段表 (seg_layout),
    不是累计行数 —— 同段函数留在一个 TU 里, 跨段调用才变 far。
    段内超预算时细分, 细分片改用 `<SEG>_b<n>_TEXT` 段名 (仍是独立 64KB 段), 如实记录.

    返回 (groups, seg_names), 两者下标一一对应。
    """
    by_name = {f["name"]: f for f in functions}
    grouped: dict[int, list[str]] = {}
    for n in order:
        grouped.setdefault(blocks.get(n, -1), []).append(n)

    groups: list[list[str]] = []
    seg_names: list[str] = []
    for bid in sorted(grouped):
        base = f"B{bid}" if bid >= 0 else "BX"          # BX = 段表未覆盖 (兜底)
        cur, cur_lines, sub = [], 0, 0
        for n in grouped[bid]:
            f = by_name.get(n)
            lines = len(f["body"].splitlines()) if f else 1
            if cur and cur_lines + lines > budget_lines:
                groups.append(cur)
                seg_names.append(f"{base}_TEXT" if sub == 0 else f"{base}_b{sub + 1}_TEXT")
                cur, cur_lines = [], 0
                sub += 1
            cur.append(n)
            cur_lines += lines
        if cur:
            groups.append(cur)
            seg_names.append(f"{base}_TEXT" if sub == 0 else f"{base}_b{sub + 1}_TEXT")
    return groups, seg_names


def reachable_from(order: list[str], functions: list[dict],
                   roots: list[str]) -> set[str]:
    """从入口/根做可达闭包 (G25/G26 裁剪用). 环安全, 单遍建边后 BFS."""
    bodies = {f["name"]: f["body"] for f in functions}
    names = set(bodies)
    edges: dict[str, set[str]] = {}
    for n, b in bodies.items():
        edges[n] = {m.group(1) for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", b)} & names
    seen: set[str] = set()
    stack = [r for r in roots if r in names]
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        stack.extend(edges.get(n, ()))
    return seen


def plan_chunks(order: list[str], functions: list[dict], target_lines: int = 2000) -> list[list[str]]:
    """按累计函数体行数分片: 保证每片代码段 < 64KB (small 模型硬限制)."""
    by_name = {f["name"]: f for f in functions}
    chunks, cur, cur_lines = [], [], 0
    for n in order:
        f = by_name.get(n)
        lines = len(f["body"].splitlines()) if f else 1
        if cur and cur_lines + lines > target_lines:
            chunks.append(cur)
            cur, cur_lines = [], 0
        cur.append(n)
        cur_lines += lines
    if cur:
        chunks.append(cur)
    return chunks


def emit_parts(functions: list[dict], order: list[str], smap: dict[str, str],
               stubbed: set[str], main_sym: str | None,
               strings: list[str] | None = None,
               globals_extra: list[str] | None = None,
               target_lines: int = 2000,
               groups: list[list[str]] | None = None,
               seg_names: list[str] | None = None,
               ptr_globals: set[str] | None = None,
               zero_init_locals: bool = False,
               volatile_locals: set[str] | None = None,
               shadow_globals: dict[str, dict] | None = None,
               code_relocs: list[dict] | None = None,
               zero_init_globals: bool = False,
               emit_main: bool = True,
               runtime_segs: bool = False,
               code_segments: dict[int, str] | None = None) -> list[str]:
    """大程序分片发射: 每个 TU 只定义 chunk 个函数, 其余用 extern 声明.

    groups/seg_names 给出时按二级制的段表分组, 每片打 `#pragma code_seg`
    → 一个功能块 = 一个独立 64KB 段 (P12-b); 否则退回按累计行数分片 (G24 兜底).
    shadow_globals / code_relocs / zero_init_globals / emit_main 供「影子 DGROUP +
    分片」组合使用 (G47): 每片都要有 DGROUP 命名全局别名宏 (宏是 TU 局部), 实体的
    定义只放首片; emit_main=False 时由 asm 启动桩直接调 entry_, 不生成 CRT main.
    """
    by_name = {f["name"]: f for f in functions}
    gnames = {sym for sym in smap.values() if sym.startswith("g_")}
    gnames |= set(globals_extra or [])
    sh = shadow_globals or {}
    gnames -= set(sh)
    chunks = groups if groups is not None else plan_chunks(order, functions, target_lines)
    chunks = chunks or [[]]
    parts: list[str] = []
    for idx, names in enumerate(chunks):
        out = [PRELUDE]
        for sym, spec in sorted(sh.items()):
            out.append(f"#define {sym} (*( {spec['ctype']} *)0x{spec['off']:04x})  "
                       f"/* {spec['src']} @DGROUP:{spec['off']:04x} */")
        if seg_names and idx < len(seg_names):
            out.append(f'#pragma code_seg ("{seg_names[idx]}")   /* 段级功能块 */')
        out.append(f"/* ---- part {idx + 1}/{len(chunks)} ---- */")

        for n in order:
            f = by_name.get(n)
            if f:
                out.append(_proto(f))
        ptrs = ptr_globals or set()
        for g in sorted(gnames):
            decl = "unsigned short *" if g in ptrs else "unsigned char "
            init = " = 0" if (zero_init_globals and idx == 0) else ""
            out.append(f"{decl}{g}{init};" if idx == 0 else f"extern {decl}{g};")
        # P13-G43b: INT21 asm thunk 捕获的 FLAGS 全局. emit_c(单段) 在 2236 行定义,
        # 但分段路径 emit_parts 漏了 → 用了 dos_flags 的 part 全部 E1011 未声明而桩化
        # (edit round1 60 处). 与 g_* 同构: 首片定义, 其余片 extern, 链接期共享同一符号.
        out.append("unsigned short dos_flags = 0;" if idx == 0
                   else "extern unsigned short dos_flags;")
        # G51: asm 启动桩提供只读 FLAGS 助手；只在有跨 CALL 标志输入时被引用，
        # 始终声明不会造成未解析符号。
        out.append("extern void capture_flags_(void);")
        out.extend(_code_seg_helper_lines(code_segments))
        if runtime_segs:
            if idx == 0:
                out.append("unsigned char psp_copy[0x100];")
                out.append("unsigned char env_copy[0x800];")
                out.append("unsigned short psp_seg;")
                out.append("unsigned short dgroup_seg;")
            else:
                out.append("extern unsigned char psp_copy[];")
                out.append("extern unsigned char env_copy[];")
                out.append("extern unsigned short psp_seg;")
                out.append("extern unsigned short dgroup_seg;")
        if idx == 0 and code_relocs is not None:
            # G31: 影子 DGROUP 代码指针重定位 (启动桩在 entry_ 之前调用)
            stubs = []
            for r in code_relocs:
                if r["sym"].startswith("stub_ret_") and r["sym"] not in {x["sym"] for x in stubs}:
                    stubs.append(r)
            for r in stubs:
                off = int(r["sym"].split("_")[-1], 16)
                out.append(f"/* G31b: 原镜像 @0x{off:04x} 为裸 ret 空桩, 生成同语义函数 */")
                out.append(f"long {r['sym']}(void) {{ return; }}")
            out.append("/* G31 code-pointer relocation (DGROUP -> recon symbols) */")
            out.append("void relocate_code_tables(void)")
            out.append("{")
            for r in code_relocs:
                if r.get("far"):
                    out.append(f"    {{ farcode _fp; _fp = (farcode){r['sym']}; "
                               f"*(unsigned short *)0x{r['off']:04x} = *(unsigned short *)&_fp; "
                               f"*(unsigned short *)0x{r['off'] + 2:04x} = *((unsigned short *)&_fp + 1); }}"
                               f"  /* {r['orig']} @0x{r['orig_off']:04x} [far_code_ptr] */")
                else:
                    out.append(f"    *(unsigned short *)0x{r['off']:04x} = "
                               f"(unsigned short)(void *){r['sym']};  "
                               f"/* {r['orig']} @0x{r['orig_off']:04x} [{r.get('kind','')}] */")
            out.append("    return;")
            out.append("}")
            out.extend(_code_seg_helper_lines(code_segments, definitions=True))
        if idx == 0 and strings:
            out.append("/* 字符串常量表: 从 exe 字符串区恢复 (xref 未绑定) */")
            out.extend(strings)
        out.append("")
        for n in names:
            f = by_name.get(n)
            if not f:
                continue
            out.append(f"/* {f['name']}  <-  {f['orig']}  (orig_ret: {f.get('decl_ret','?')}) */")
            if n in stubbed:
                out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else _clean_params(f['params'])}) {{ return 0; }}")
            else:
                out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else _clean_params(f['params'])})")
                body = _strip_param_shadow_decls(f["body"], f["params"])
                if f.get("loose"):
                    decls = params_as_locals(f["params"])
                    if decls:
                        body = "{\n  " + "\n  ".join(decls) + "\n" + body.lstrip().lstrip("{")
                _vol = bool(volatile_locals and f["name"] in volatile_locals)
                if zero_init_locals or _vol:
                    body = postprocess_locals(body, zero_init=zero_init_locals, volatile=_vol)
                out.append(body)
            out.append("")
        if idx == 0 and emit_main:
            if main_sym and main_sym in by_name:
                out.append(f"int main(void) {{ {_main_invocation(by_name[main_sym])}; return 0; }}")
            else:
                out.append("int main(void) { return 0; }")
            out.append("")
        parts.append("\n".join(out) + "\n")
    return parts


def watcom_root() -> Path:
    """OpenWatcom 安装目录: WATCOM_HOME / WATCOM 可覆盖, 跨平台默认候选探测."""
    return penv.watcom_root()


def compile_cc(c_path: Path, work: Path, timeout: int = 300, model: str = "-ms",
               flags: list[str] | None = None) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    obj = work / (c_path.stem + ".obj")
    try:
        cmd = [str(penv.watcom_bin(tool="wcc")), "-0", model, "-zq", "-w0", "-e100"]
        cmd += list(flags or [])
        cmd += ["-fo=" + str(obj), str(c_path)]
        p = subprocess.run(cmd,
                           cwd=str(work), env=wcc_env(), capture_output=True, text=True,
                           errors="replace", timeout=timeout)
    except (FileNotFoundError, OSError) as e:
        # Tier-0 fork 用户可能没装 Open Watcom: 生成器仍产出 recon.c, 只报告未编译
        return {"ok": False, "returncode": None, "errors": [], "obj": None,
                "tool_missing": True, "raw_tail": f"wcc unavailable: {e}"[:300]}
    lines = (p.stdout or "") + (p.stderr or "")
    errs = []
    for line in lines.splitlines():
        m = ERR_RE.search(line)
        if m:
            errs.append({"line": int(m.group(1)), "code": m.group(2), "msg": m.group(3)[:200]})
    return {"ok": p.returncode == 0 and not errs, "returncode": p.returncode,
            "errors": errs, "obj": str(obj) if obj.exists() and obj.stat().st_size else None,
            "raw_tail": lines[-1500:]}


UNDEF_RE = re.compile(r"E2028:\s*(\w+)\s+is an undefined reference")


def _c_ident(link_sym: str) -> str | None:
    """链接名 → 可定义的 C 标识符.

    WATCOM 16 位(C 调用约定)把 C 标识符 name 修饰成 `name + "_"` 作为链接名
    (实测: `LOCK`→`LOCK_`, `_small_code`→`_small_code_`, `f_1_`→`f_1__`)。
    因此反向去掉恰好一个尾部下划线即可精准补桩; 不以 `_` 结尾的是库内部
    已修饰符号(如 `__CHP`), 无法用 C 复现, 交由 libpath 解析.
    """
    if link_sym.endswith("_"):
        return link_sym[:-1]
    return None


def link_objs(objs: list[str], out_exe: Path, work: Path, timeout: int = 300,
              retries: int = 12) -> dict:
    """链接; 若存在 undefined reference, 自动补桩后重试 (Ghidra 内建助手等).

    桩必须**累积**: 每轮只写当轮新出现的未定义符号会「打地鼠」——
    上一轮已补的桩丢失, 链接又回到同一批错误 (edit 实测 6 轮耗尽仍失败).
    """
    extra_c = work / "recon_linkstub.c"
    extra_obj = None
    tail = ""
    known: set[str] = set()
    for _ in range(retries + 1):
        cmd_objs = objs + ([str(extra_obj)] if extra_obj else [])
        res = _link_once(cmd_objs, out_exe, work, timeout)
        tail = res.pop("tail", "")
        if res["ok"]:
            return {**res, "tail": tail[-800:]}
        undef = sorted(set(UNDEF_RE.findall(tail)))
        undef = [u for u in undef if (not u.startswith("__") or u == "__STK")]
        new = [u for u in undef if u not in known]
        if not undef or not new:
            return {**res, "tail": tail[-1200:]}
        known |= set(new)
        idents = sorted({_c_ident(u) for u in known if _c_ident(u)})
        if not idents:
            return {**res, "tail": tail[-1200:]}
        body = [PRELUDE, "/* 链接期自动补桩: Ghidra 内建/未导出助手 (累积, 名字装饰已还原) */"]
        for u in idents:
            body.append(f"long {u}();")
        body.append("")
        for u in idents:
            body.append(f"long {u}() {{ return 0; }}")
        extra_c.write_text("\n".join(body) + "\n", encoding="utf-8")
        r = compile_cc(extra_c, work)
        if not r["obj"]:
            return {**res, "tail": (tail + "\n[stub compile failed] " + str(r["errors"][:2]))[-1500:]}
        extra_obj = r["obj"]
    return {"ok": False, "returncode": -1, "tail": tail[-1200:]}


def _link_once(objs: list[str], out_exe: Path, work: Path, timeout: int) -> dict:
    # wlink 的 file 列表用逗号分隔; 一次传多个裸参数会 E3033
    w = watcom_root()
    cmd = [str(penv.watcom_bin(w, tool="wlink")), "format", "dos",
           "libpath", str(w / "lib286" / "dos"), "libpath", str(w / "lib286"),
           "option", "stack=8192", "name", str(out_exe), "file", ",".join(objs)]
    p = subprocess.run(cmd, cwd=str(work), env=wcc_env(), capture_output=True,
                       text=True, errors="replace", timeout=timeout)
    txt = (p.stdout or "") + (p.stderr or "")
    return {"ok": p.returncode == 0 and out_exe.exists() and out_exe.stat().st_size > 0,
            "returncode": p.returncode, "tail": txt[-6000:]}


# ---------------------------------------------------------------- L6 编译闭环
def wcc_env() -> dict:
    w = watcom_root()
    return penv.watcom_env(w)


ERR_RE = re.compile(r"\((\d+)\):\s*(?:Error|Fatal)!?\s*(\w+\d+):?\s*(.*)")


def compile_c(c_path: Path, work: Path, timeout: int = 180,
              flags: list[str] | None = None) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    obj = work / (c_path.stem + ".obj")
    try:
        cmd = [str(penv.watcom_bin(tool="wcc")), "-0", "-ms", "-zq", "-w0", "-e100"]
        cmd += list(flags or [])
        cmd += ["-fo=" + str(obj), str(c_path)]
        p = subprocess.run(cmd,
                           cwd=str(work), env=wcc_env(), capture_output=True, text=True,
                           errors="replace", timeout=timeout)
    except (FileNotFoundError, OSError) as e:
        return {"ok": False, "returncode": None, "errors": [], "obj": None,
                "tool_missing": True, "raw_tail": f"wcc unavailable: {e}"[:300]}
    lines = (p.stdout or "") + (p.stderr or "")
    errs = []
    for line in lines.splitlines():
        m = ERR_RE.search(line)
        if m:
            errs.append({"line": int(m.group(1)), "code": m.group(2), "msg": m.group(3)[:200]})
    return {"ok": p.returncode == 0 and not errs, "returncode": p.returncode,
            "errors": errs, "obj": str(obj) if obj.exists() else None,
            "raw_tail": lines[-1500:]}


def _norm_newlines(text: str) -> str:
    """G53: 统一生成物换行符为 LF.

    Ghidra 伪代码常带 CRLF; Windows 下 Path.write_text 会把每个 '\\n' 再转成
    '\\r\\n' -> '\\r\\r\\n', 磁盘行号与内存 text.splitlines() 行号错位,
    编译错误会被 function_ranges 归到无关函数头上 (导致错误桩化).
    """
    return text.replace("\r\n", "\n").replace("\r", "\n")


def function_ranges(c_text: str) -> dict[int, str]:
    """生成物行号 → 函数名 (按 emit 的注释标记)."""
    ranges: dict[int, str] = {}
    cur = None
    for i, line in enumerate(c_text.splitlines(), 1):
        m = re.match(r"/\* (f_[0-9a-fA-F]+(?:_[0-9a-fA-F]+)?|entry|main)\s+<-", line)
        if m:
            cur = m.group(1)
        if cur:
            ranges[i] = cur
    return ranges


def load_layout(path: str | None) -> dict | None:
    """读 seg_layout.py 产出的 segments.json."""
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def load_main_entry(path: str | None) -> str | None:
    """读 main_entry.json 的 chosen —— CRT 签名锁定的 user main (Ghidra 原名).

    G29 之前 --prune 的根是 jmp 目标 FUN_29c4_0135, 但它自身反编译失败、函数体
    无调用边 → 可达闭包只有它自己, 裁剪形同虚设. 改用二进制签名找到的 user main
    (FUN_29c4_0647) 作根, 其 0445/0555/376e 调用链完整, 可达闭包才覆盖真实用户逻辑.
    """
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return None
    d = json.loads(p.read_text(encoding="utf-8"))
    return d.get("chosen") or (d.get("crt_main_signature") or {}).get("main_body_name")


def _block_map_from_blocks(export: dict) -> dict[str, int]:
    """Ghidra memory_blocks(其 DOS loader 按段切) → {函数名: 块号}."""
    blocks = export.get("memory_blocks") or []
    if len(blocks) < 2:
        return {}
    load_base = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
    ranges = []
    for b in sorted(blocks, key=lambda x: int(str(x.get("start", "0")), 16)):
        s = int(str(b.get("start", "0")), 16) - load_base
        e = int(str(b.get("end", "0")), 16) - load_base
        ranges.append((s, e, str(b.get("name", ""))))
    out: dict[str, int] = {}
    for i, f in enumerate(export.get("functions") or []):
        try:
            pos = int(str(f.get("entry", "0")), 16) - load_base
        except ValueError:
            continue
        for idx, (s, e, _name) in enumerate(ranges):
            if s <= pos < e + 1:
                out[f.get("name", f"#{i}")] = idx
                break
    return out


def block_map(export: dict, lay: dict | None) -> dict[str, int]:
    """函数 → 段号. 优先段表(重定位表真值), 退 Ghidra memory_blocks."""
    if lay:
        segs = lay.get("segments") or []
        load_base = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
        out: dict[str, int] = {}
        for i, f in enumerate(export.get("functions") or []):
            try:
                pos = int(str(f.get("entry", "0")), 16) - load_base
            except ValueError:
                continue
            for s in segs:
                if s["start_linear"] <= pos < s["end_linear"]:
                    out[f.get("name", f"#{i}")] = int(s["index"])
                    break
        if out:
            return out
    return _block_map_from_blocks(export)


def resolve_entry(export: dict, lay: dict | None, follow_jmp: bool = False) -> dict:
    """解析真实入口 (G26). 入口是 `jmp` 时跟随, 目标才是启动代码 (edit: EB 35)."""
    load_base = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
    fns = export.get("functions") or []
    info: dict = {"method": "unknown", "layout": None, "followed_jmp": False}
    target = None
    if lay:
        e = lay.get("entry") or {}
        cs, ip = int(e.get("cs", 0)), int(e.get("ip", 0))
        info["layout"] = {"cs": cs, "ip": ip, "kind": e.get("kind"),
                          "jump": e.get("jump"),
                          "true_ip": int(e.get("true_ip", ip))}
        if follow_jmp and e.get("kind", "").startswith("jmp"):
            target = load_base + cs * 16 + int(e.get("true_ip", ip))
            info["followed_jmp"] = True
        else:
            target = load_base + cs * 16 + ip

    # 导出侧 entry 函数现状 (Ghidra 失败时 size 只有 1-2 字节)
    entry_fn = next((f for f in fns if f.get("name") == "entry"), None)
    if entry_fn:
        info["export_entry_size"] = entry_fn.get("size")
    if target is None:
        if entry_fn:
            info.update(method="export_entry", address=entry_fn.get("entry"))
        return info

    # 目标地址上是否有函数 (建根用)
    hit = next((f for f in fns if int(str(f.get("entry", "0")), 16) == target), None)
    if hit:
        info.update(method="jmp_target_function" if info["followed_jmp"] else "entry_function",
                    address=hex(target), function=hit.get("name"))
    else:
        inside = next((f for f in fns
                       if int(str(f.get("entry", "0")), 16) <= target
                       < int(str(f.get("entry", "0")), 16) + int(f.get("size") or 0)), None)
        if inside:
            info.update(method="jmp_target_inside", address=hex(target),
                        function=inside.get("name"),
                        note="目标落在已导出函数体内, 被其覆盖")
        else:
            info.update(method="unrepaired", address=hex(target),
                        note="该地址无导出函数: 需在 Ghidra 侧按跳转目标建函数")
    return info


def shadow_layout(export: dict, orig_exe: str | Path) -> dict:
    """G23 影子 DGROUP 布局: 从原 MZ 镜像 + Ghidra memory_blocks 还原原程序数据段.

    原始 Watcom 16 位程序把数据段 DGROUP 放在 load module 内部(紧跟代码段之后),
    启动代码 (entry/__astart) 用 DS/SS 绝对偏移读写它: 字符串表在偏移 0 起,
    BSS 清零区 [init_len, 0x2b0b), 栈在其上方直到 stack_top。
    - large-model 重编译把这些常量当 far 指针(段 0)访问 → `mov ds,0` 后直接写
      线性低地址: 启动 BSS 清零 0x27a7 字节会抹掉段 0 的 DOS 内核/BDA, 随后
      DOSBox-X 报 Illegal Unhandled Interrupt 21 并卡死在 INT 6 (G23 崩溃根因);
    - small-model 重编译虽是 DS 相对, 但 recon 自己的栈/globals 在 DGROUP 低偏移,
      同样被启动清零抹掉。
    影子模式把原 DGROUP 镜像放到 DGROUP:0 的 SHADOW 段 (init 数据 + 清零区),
    栈顶 = 原程序 SS:SP 换算到 DGROUP 的偏移, recon 自己的 C 数据排在 window 之后。
    """
    data = Path(orig_exe).read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"not MZ: {orig_exe}")
    (cblp, cp, crlc, cparhdr, minalloc, maxalloc, ss, sp, csum,
     ip, _cs, lfarlc, ovno) = struct.unpack_from("<13H", data, 2)
    hdr = cparhdr * 16
    img = data[hdr:]
    load_base = 0x10000
    blocks = []
    for b in export.get("memory_blocks") or []:
        if b.get("name") == "HEADER":
            continue
        blocks.append((int(str(b["start"]), 16) - load_base,
                       int(str(b["end"]), 16) - load_base,
                       bool(b.get("initialized"))))
    un = next((x for x in blocks if not x[2] and x[1] >= 0), None)
    if un is None:
        raise ValueError("export 缺少未初始化的 DATA memory_block, 无法确定 DGROUP 窗口")
    data_blocks = [x for x in blocks if x[2] and x[1] >= 0 and x[1] + 1 == un[0]]
    if not data_blocks:
        raise ValueError("export 中未找到紧邻 DATA 的已初始化数据段块")
    dseg = data_blocks[0][0]
    init_len = un[0] - dseg
    if init_len <= 0 or dseg + init_len > len(img):
        raise ValueError(f"DGROUP 镜像范围异常: dseg={dseg:#x} init_len={init_len:#x} img={len(img):#x}")
    init_bytes = img[dseg:dseg + init_len]
    stack_top = ss * 16 + sp - dseg
    if not (init_len <= stack_top < 0xFF00):
        raise ValueError(f"栈顶偏移异常: stack_top={stack_top:#x} init_len={init_len:#x}")
    window = max(stack_top + 0x100, un[1] - dseg + 1)
    window = min(window, 0xF000)
    return {
        "orig_exe": str(orig_exe), "dseg_off": dseg, "init_len": init_len,
        "init_bytes": init_bytes, "stack_top": stack_top, "window": window,
        "ss": ss, "sp": sp, "cparhdr": cparhdr, "image_len": len(img),
    }


def int21_service_map(export: dict, orig_exe: str | Path | None = None,
                      overrides: dict | None = None) -> dict:
    """P13/G27: 把 Ghidra 的 `swi(0x21)` 调用点映射回真实 INT 21h 服务号.

    Ghidra 把 `mov ah,NN; int 21h` 反编译成 `(code *)swi(0x21)` 调用,  AH 赋值
    被折叠进返回值 (`CONCAT11(0x4c, ...)`), 生成的 C 里没有 AH —— 旧 swi 桩因此
    永远返回 0, recon 从不产生真实 DOS 中断 (emu_probe 300k 预算 intrs=0).
    静态导出 `int21_static` 保留了 site 地址 + ah + 所属函数, 可用「同函数内出现
    次序」一一对应到伪代码里的 swi 调用点。

    entry 是 2 字节 jmp 桩时, Ghidra 把 entry 与 jmp 目标函数分别导出; 这里跟随
    MZ 里的短跳, 把目标函数的 ah 序列别名给 entry (find: entry → FUN_1000_1147).
    """
    sites = export.get("int21_static") or []
    ah_by_fn: dict[str, list[int | None]] = {}
    for s in sites:
        fn = s.get("function")
        if not fn:
            continue
        ah_by_fn.setdefault(fn, []).append(s.get("ah"))
    aliases: dict[str, str] = {}
    if orig_exe:
        try:
            data = Path(orig_exe).read_bytes()
            hdr = struct.unpack_from("<H", data, 8)[0] * 16  # cparhdr 在 MZ offset 8
            base = int(str((export.get("program") or {}).get("load_base", "0x0")), 16)
            fns = export.get("functions") or []
            by_addr = {int(str(f.get("entry", "0")), 16): f for f in fns}

            def jmp_targets(ea: int, size: int) -> list[int]:
                off = hdr + ea - base
                code = data[off:off + size]
                out: list[int] = []
                for i, c in enumerate(code):
                    if c == 0xEB and i + 1 < len(code):  # jmp rel8
                        rel = code[i + 1] - (256 if code[i + 1] > 127 else 0)
                        out.append(ea + i + 2 + rel)
                    elif c == 0xE9 and i + 2 < len(code):  # jmp rel16
                        rel = code[i + 1] | (code[i + 2] << 8)
                        rel -= 0x10000 if rel > 0x7FFF else 0
                        out.append(ea + i + 3 + rel)
                return out

            # 小跳板函数 (entry 2B, FUN_1000_1e68 23B) 的伪代码其实是 jmp 目标的
            # 代码; INT21 静态归属也在目标函数上, 按跳板→目标补别名.
            for f in fns:
                name = f.get("name")
                if not name or name in ah_by_fn:
                    continue
                size = int(f.get("size") or 0)
                if size <= 0 or size > 32:
                    continue
                ea = int(str(f.get("entry", "0")), 16)
                if not (0 <= ea - base < len(data)):
                    continue
                for target in jmp_targets(ea, size):
                    hit = by_addr.get(target)
                    if not hit or hit.get("name") not in ah_by_fn:
                        continue
                    if len(ah_by_fn[hit["name"]]) < 2:
                        continue
                    aliases[name] = hit["name"]
                    ah_by_fn[name] = list(ah_by_fn[hit["name"]])
                    break
        except (OSError, struct.error, ValueError):
            pass
    # G48: Ghidra 可能把恰好位于 int21 指令处的地址误切成独立函数 (edit:
    # FUN_29c4_8885 的 int21 4A 指令 0x32500 同时是后建 FUN_29c4_88c0 的 entry),
    # 静态 site 只归属后建函数, 原函数 swi 数对上却拿到空列表 -> raw thunk.
    # 按 [entry, next_entry] (含 next entry 边界) 重新收集该函数伪代码里的 site.
    try:
        fns = export.get("functions") or []
        ent = sorted((int(str(f.get("entry", "0")), 16), f.get("name"))
                     for f in fns if f.get("name"))
        pcs = {f.get("name"): (f.get("pseudocode") or "") for f in fns}
        for idx, (ea, name) in enumerate(ent):
            sc = pcs.get(name, "").count("swi(0x21)")
            if sc == 0 or len(ah_by_fn.get(name, [])) == sc:
                continue
            nxt = ent[idx + 1][0] if idx + 1 < len(ent) else ea + 0x10000
            cand = sorted((s for s in sites
                           if ea <= int(str(s.get("addr", "0")), 16) <= nxt),
                          key=lambda s: int(str(s.get("addr", "0")), 16))
            if len(cand) == sc:
                ah_by_fn[name] = [s.get("ah") for s in cand]
    except (ValueError, TypeError):
        pass
    applied = []
    for name, vals in (overrides or {}).items():
        if isinstance(vals, list):
            ah_by_fn[name] = list(vals)
            applied.append(name)
    return {"ah_by_fn": ah_by_fn, "aliases": aliases,
            "ah_values": sorted({a for v in ah_by_fn.values() for a in v if a is not None}),
            "sites_total": len(sites), "overrides_applied": sorted(applied)}


def rewrite_real_int21(functions: list[dict], svc: dict) -> dict:
    """把每个函数体中的 `swi(0x21)` 调用点替换为带 AH 的 asm thunk 直调.

    直调 (`dos_int21_4a()`) 而不是经 `code *` 函数指针: 函数指针会被 wcc 编译成
    `mov bx,<ptr>; call [bx]`, 破坏 DOS BX 入参; 直调保留全部寄存器, AH 由 thunk
    里的 `mov ah,NN` 设置。数量对不上的函数保留裸 thunk (不设置 AH), 并计入 gap。

    Ghidra 会把 swi 写成多种形态, 必须按站点配对而不是按文本正则盲替:
      1) `pcVar = (code *)swi(0x21); (*pcVar)();`
      2) `pcVar = (code *)swi(0x21); v = (*pcVar)();`
      3) `pcVar = (code *)swi(0x21); v = (*pcVar)(a, b);`
      4) `swi(0x21);`
    关键: 只替换 swi(...) 词元会把形态 1/2 变成 `pcVar = (code *)dos_int21_xx();`
    或留下 `(*pcVar)()`, 让 INT21 返回的 AX 被当成函数指针 call [bx], 跳到随机
    地址 (find entry 实测 `dos_int21_30()` 返回 3 → call DS:3 → 启动桩重入).
    """
    stats = {"functions": 0, "replaced": 0, "ah_set": 0, "raw": 0,
             "unmapped": []}
    ah_by_fn = svc.get("ah_by_fn") or {}
    token = "swi(0x21)"
    ptr_assign_re = re.compile(r"\b(\w+)\s*=\s*\(code \*\)\s*$")

    for f in functions:
        body = f.get("body") or ""
        sites = body.count(token)
        if not sites:
            continue
        stats["functions"] += 1
        orig = f.get("orig") or ""
        # thunk_FUN_xxxx 是 Ghidra 的跳板名, 静态 INT21 归属在原 FUN_xxxx 上
        ahs = list(ah_by_fn.get(orig, []))
        if not ahs and orig.startswith("thunk_"):
            ahs = list(ah_by_fn.get(orig[6:], []))
        if len(ahs) != sites:
            stats["unmapped"].append({"function": orig, "swi_sites": sites,
                                      "static_sites": len(ahs)})
        it = iter(ahs)

        def pick() -> str:
            ah = next(it, None)
            stats["replaced"] += 1
            if ah is None:
                stats["raw"] += 1
                return "dos_int21_raw"
            stats["ah_set"] += 1
            return f"dos_int21_{ah:02x}"

        spans = [m.span() for m in re.finditer(re.escape(token), body)]
        edits: list[tuple[int, int, str]] = []
        for pos, (ts, te) in enumerate(spans):
            name = pick()
            head = body[max(0, ts - 80):ts]
            ma = ptr_assign_re.search(head)
            var = ma.group(1) if ma else None
            span = (ts, te)
            call_span = None
            call_args = None
            if var:
                call_pat = re.compile(r"\(\*\s*" + re.escape(var) + r"\s*\)\s*\(")
                cm = call_pat.search(body, te)
                # 同一 var 可能在后续站点被重新赋值; 只绑定到下一个 swi 之前
                next_swi = spans[pos + 1][0] if pos + 1 < len(spans) else len(body)
                if cm and cm.start() < next_swi:
                    call_span = cm.span()
                    # 找到该间接调用的右括号 (支持嵌套参数)
                    depth, j = 1, cm.end()
                    while j < len(body) and depth:
                        ch = body[j]
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth -= 1
                        j += 1
                    call_args = body[cm.end():j - 1] if j > cm.end() else ""
                    trailing = j
                    semi = ""
                    if trailing < len(body) and body[trailing] == ";":
                        trailing += 1
                        semi = ";"
                    # 原伪代码里 `(*pcVar)(args)` 的 args 是 Ghidra 补的寄存器伪变量
                    # (如 unaff_DX/unaff_CX), 不是真实 C 入参; 传给无参 thunk 会
                    # 破坏寄存器布局, 这里只保留返回值表达式, 参数丢弃.
                    replacement = f"{name}(){semi}"
                    edits.append((cm.start(), trailing, replacement))
            # 指针赋值语句: var = (code *)swi(0x21); 整条移除
            if var:
                assign_start = max(0, ts - 80) + ma.start()
                semi = body.find(";", te)
                assign_end = semi + 1 if semi != -1 else te
                if call_span is not None:
                    # 删掉赋值语句, 保留后续换行/缩进
                    edits.append((assign_start, assign_end, ""))
                    continue
                # 找不到配对调用时保守地只替换词元, 不删赋值 (等待 gap 暴露)
                edits.append((ts, te, name + "()"))
                continue
            edits.append((ts, te, name + "()"))
        # 从后往前应用, 避免偏移错位
        for a, b, text in sorted(edits, key=lambda x: x[0], reverse=True):
            body = body[:a] + text + body[b:]
        f["body"] = body
    return stats


def rewrite_frame_int21(functions: list[dict]) -> dict:
    """G27b: Watcom 16 位 "寄存器帧" INT 21 包装函数的语义还原.

    原始机器码形态 (find FUN_1000_1976 / 类似 stdio 底层):
        mov di, ax            ; AX = 帧指针 (帧: AX,BX,CX,DX,SI,DI 六个 word)
        mov ax,[di] ... mov di,[di+0xa]   ; 从帧装载寄存器
        clc; int 21h          ; 执行 DOS 服务 (AH 来自帧!)
        ... mov [di],ax ...   ; 把 AX,BX,CX,DX,SI,DI,CF 写回帧 (CF=0/1)
    Ghidra 伪代码把这套寄存器装载/写回折叠成 unaff_* 变量, 直接编译后
    INT 21 入口寄存器 (DL/BX/...) 全是垃圾 (find putchar 实测全输出 NUL).
    这里识别 "从 param_1 帧读寄存器 + 调用 dos_int21_* + 写回 7 word"
    形态的函数, 把函数体替换为对 asm 助手 dos_frame_int21(param_1) 的调用:
    助手按帧装载 AX/BX/CX/DX/SI/DI, clc, int 21h, 再把结果+CF 写回同一帧
    (Watcom 调用方 AX=DX=同帧指针). AH 由帧内容决定, 不再依赖静态 AH 猜测.
    只改写单帧指针形态; 带第二参数 (段环境结构) 的变体 (如 13a6) 暂记 skipped.
    """
    stats = {"wrapped": [], "skipped": []}
    call_re = re.compile(r"\bdos_int21_(?:raw|[0-9a-f]{2})\s*\(")
    for f in functions:
        body = f.get("body") or ""
        if not call_re.search(body):
            continue
        if not all(re.search(r"param_1\s*\+\s*" + str(off) + r"\b", body)
                   for off in (2, 4, 8, 10)):
            continue
        if re.search(r"\bparam_2\b", (f.get("params") or "") + "\n" + body):
            stats["skipped"].append({"function": f["name"], "orig": f["orig"],
                                     "why": "extra_param_seg_frame"})
            continue
        f["body"] = "{\n  dos_frame_int21(param_1);\n  return;\n}"
        stats["wrapped"].append({"function": f["name"], "orig": f["orig"]})
    return stats


def apply_frame_layout(functions: list[dict],
                       frame_callees: set[str] | None = None,
                       frame_bytes: int = 14,
                       extra_frames: dict[str, int] | None = None) -> dict:
    """G33: 把调用方传给寄存器帧助手的 ``&local_XX`` 改写为显式字节帧.

    原始机器码 (find FUN_1000_0ace 实测):
        sub sp, 0xe
        mov byte ptr [bp-0xd], 2      ; AH=2 -> 帧 +1
        mov byte ptr [bp-8], al       ; DL   -> 帧 +6
        lea dx/ax, [bp-0xe]           ; 帧基址
        call FUN_1000_1976            ; dos_frame_int21 助手 (帧内布局: AX,BX,CX,DX,SI,DI,CF 共 7 word)
    Ghidra 把帧拆成独立标量 local_12/local_11/local_c; 生成的 C 只把
    ``&local_12`` 传给助手, 编译器 (Watcom) 会重排栈布局并把对 local_11/local_c
    的写入当死代码删掉 -> 助手读到 AX=0, DOS 服务号错乱.
    本函数只依赖 Ghidra 局部名里保留的帧内相对偏移
    (``local_XX`` 的十六进制后缀; 内存地址越低后缀越大, 因此帧内字节位置 = 基址后缀 - 变量后缀),
    把整块帧改写成连续数组 ``undefined1 frame[frame_bytes] = {0};``:
    所有落在帧范围内的标量局部读写改成按偏移访问, 取地址改成 ``&frame[p]``.
    只处理能确定布局/大小且调用了已识别帧助手的函数; 其余记 skipped 不改.
    """
    stats: dict = {"rewritten": [], "skipped": []}
    callees = set(frame_callees or ())
    extra = extra_frames or {}
    # G66: 即使没有识别到寄存器帧助手, 只要存在被调函数写越界的连续帧需求,
    # 仍须进入重写流程; 此时 callee_re 不能匹配空串.
    if not callees and not extra:
        return stats
    callee_re = (re.compile(r"\b(" + "|".join(sorted(map(re.escape, callees), key=len, reverse=True))
                            + r")\s*\(") if callees else None)
    decl_re = re.compile(
        r"^(\s*)((?P<type>[A-Za-z_][A-Za-z0-9_ ]*?)\s*(?P<ptr>\*)?)\s*"
        r"(?P<name>local_[0-9a-fA-F]+)\s*(?P<arr>\[[^\]]*\])?\s*;\s*$")
    type_size = {"undefined1": 1, "undefined": 1, "byte": 1, "char": 1, "bool": 1,
                 "bool_t": 1, "undefined2": 2, "word": 2, "ushort": 2, "short": 2,
                 "int": 2, "uint": 2, "undefined4": 4, "long": 4, "ulong": 4}

    def _scalar_size(t: str) -> int | None:
        toks = t.split()
        if not toks:
            return None
        key = toks[-1]
        if key in ("int", "short", "long", "char") and len(toks) > 1 and toks[-2] in ("unsigned", "signed"):
            pass
        return type_size.get(key)

    def _call_first_args(body: str) -> list[str]:
        out: list[str] = []
        if callee_re is None:
            return out
        for m in callee_re.finditer(body):
            i, depth, quote = m.end(), 1, None
            while i < len(body) and depth:
                ch = body[i]
                if quote:
                    if ch == "\\" and i + 1 < len(body):
                        i += 2
                        continue
                    if ch == quote:
                        quote = None
                elif ch in "\"'":
                    quote = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                i += 1
            if depth:
                continue
            args = _split_top_args(body[m.end():i - 1])
            if args:
                out.append(args[0])
        return out

    # G66: 任意被调函数的指针形参若按 [k] 写入超出 Ghidra 标量局部组,
    # 调用方也须用连续字节帧承载; 此时 &local_XX 可出现在任意实参位.
    pat_any = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    for f in functions:
        name = f.get("name") or ""
        if name in callees:
            continue
        if name in extra:
            fb = extra[name]
            body = f.get("body") or ""
            bases: list[str] = []
            for m in pat_any.finditer(body):
                cn = m.group(1)
                if cn in callees or cn in ("if", "while", "for", "switch", "sizeof", "return"):
                    continue
                j, depth = m.end(), 1
                while j < len(body) and depth:
                    if body[j] == "(":
                        depth += 1
                    elif body[j] == ")":
                        depth -= 1
                    j += 1
                for arg in _split_top_args(body[m.end():j - 1]):
                    bm = re.search(r"&\s*(local_[0-9a-fA-F]+)\b", arg)
                    if bm:
                        bases.append(bm.group(1))
            bases = sorted(set(bases))
        else:
            if not callees:
                continue
            fb = frame_bytes
            body = f.get("body") or ""
            bases = []
            for arg in _call_first_args(body):
                bm = re.search(r"&\s*(local_[0-9a-fA-F]+)\b", arg)
                if bm:
                    bases.append(bm.group(1))
            bases = sorted(set(bases))
        if not bases:
            continue
        if len(bases) > 1:
            stats["skipped"].append({"function": name, "why": "multiple_frame_bases",
                                     "bases": bases})
            continue
        base = bases[0]
        bm = re.match(r"local_([0-9a-fA-F]+)$", base)
        if not bm:
            continue
        off_base = int(bm.group(1), 16)
        lines = body.splitlines(keepends=True)
        decls: dict[str, dict] = {}
        decl_line: dict[str, int] = {}
        parse_failed = False
        for idx, ln in enumerate(lines):
            raw = ln.rstrip("\r\n")
            dm = decl_re.match(raw)
            if not dm:
                continue
            vname = dm.group("name")
            if vname in decls:
                parse_failed = True
                break
            is_ptr = bool(dm.group("ptr")) or "*" in dm.group("type")
            arr = dm.group("arr")
            size = None if (is_ptr or arr) else _scalar_size(dm.group("type"))
            decls[vname] = {"line": idx, "type": dm.group("type").strip(),
                            "ptr": is_ptr, "arr": arr, "size": size,
                            "indent": dm.group(1)}
            decl_line[vname] = idx
        if parse_failed or base not in decls:
            stats["skipped"].append({"function": name, "why": f"base_not_declared:{base}"})
            continue
        # 帧范围内局部: 位置 p = off_base - 变量后缀; 占 [p, p+size)
        mapping: dict[str, dict] = {}
        used: dict[int, str] = {}
        bad_why = None
        for vname, d in decls.items():
            vm = re.match(r"local_([0-9a-fA-F]+)$", vname)
            if not vm:
                continue
            p = off_base - int(vm.group(1), 16)
            if d["size"] is None:
                if 0 <= p < fb:
                    bad_why = f"unknown_size_in_frame:{vname}"
                    break
                continue
            if p + d["size"] <= 0 or p >= fb:
                continue                      # 帧外的相邻局部, 保持原样
            if p < 0 or p + d["size"] > fb:
                bad_why = f"frame_boundary_overlap:{vname}"
                break
            for q in range(p, p + d["size"]):
                if q in used:
                    bad_why = f"frame_slot_collision:{used[q]}:{vname}"
                    break
                used[q] = vname
            if bad_why:
                break
            mapping[vname] = {"pos": p, "size": d["size"], "type": d["type"]}
        if bad_why:
            stats["skipped"].append({"function": name, "why": bad_why})
            continue
        if len(mapping) < 2:
            stats["skipped"].append({"function": name, "why": "no_frame_fields"})
            continue
        arr_name = "frame"
        while re.search(r"\b" + arr_name + r"\b", body):
            arr_name += "_0"
        nbytes = max([fb] + [v["pos"] + v["size"] for v in mapping.values()])
        first_line = min(decls[v]["line"] for v in mapping)
        new_lines: list[str | None] = list(lines)
        for vname in mapping:
            idx = decls[vname]["line"]
            if idx == first_line:
                new_lines[idx] = (decls[vname]["indent"] + f"undefined1 {arr_name}[{nbytes}] = {{0}};"
                                  + ("\n" if lines[idx].endswith("\n") else ""))
            else:
                new_lines[idx] = None
        body = "".join(ln for ln in new_lines if ln is not None)
        # 先替换取地址, 再替换值读写 (长名优先避免前缀误伤, 用 \b 边界)
        for vname in sorted(mapping, key=len, reverse=True):
            info = mapping[vname]
            p, sz, typ = info["pos"], info["size"], info["type"]
            addr_expr = f"&{arr_name}[{p}]"
            val_expr = (f"{arr_name}[{p}]" if sz == 1
                        else f"(*( {typ} *)(&{arr_name}[{p}]))")
            # 先处理 &name, 再处理裸 name
            body = re.sub(r"&\s*\b" + re.escape(vname) + r"\b",
                          f"({typ} *)(&{arr_name}[{p}])", body)
            body = re.sub(r"\b" + re.escape(vname) + r"\b", val_expr, body)
        f["body"] = body
        stats["rewritten"].append({
            "function": name, "base": base, "frame_bytes": nbytes,
            "fields": {k: v["pos"] for k, v in sorted(mapping.items(),
                                                       key=lambda kv: kv[1]["pos"])}})
    return stats


def expand_local_frame_buffers(functions: list[dict]) -> dict[str, int]:
    """G66: 被调函数按指针形参写入超出调用方标量局部组时, 改为连续字节帧.

    Ghidra 常把栈帧拆成一组独立标量 `local_1c/local_1a/.../local_a`, 调用方只把
    `&local_1c` 传给助手; 但助手若按 `param_k[9]` 写入, 需要的连续空间 (20 字节)
    可能超过 Watcom 给这组标量实际分配的栈空间, 直接覆写栈上的远返回地址 ->
    跳进 PAD/CRT 零区重启程序. 纯结构证据: 从被调函数对指针形参的下标写求所需
    字节数, 从调用方 `&local_XX` 实参 + 同名局部后缀求跨度, 返回需要重写的
    {调用方名: 帧字节数}, 由 apply_frame_layout 统一改写成连续数组.
    """
    by_name = {f.get("name"): f for f in functions}
    pidx: dict[str, dict[str, int]] = {}
    for f in functions:
        d = {}
        for i, p in enumerate(split_params(f.get("params", ""))):
            m = re.search(r"\b(param_\d+)\b", p)
            if m:
                d[m.group(1)] = i
        pidx[f.get("name") or ""] = d
    max_write: dict[str, dict[int, int]] = {}
    for f in functions:
        body = f.get("body") or ""
        for pname, k in pidx.get(f.get("name") or "", {}).items():
            need = 0
            for m in re.finditer(r"\b" + re.escape(pname)
                                 + r"\s*\[\s*(\d+)\s*\]\s*=(?!=)", body):
                need = max(need, (int(m.group(1)) + 1) * 2)
            if re.search(r"\*\s*" + re.escape(pname) + r"\s*=(?!=)", body):
                need = max(need, 2)
            if need >= 8:
                max_write.setdefault(f.get("name") or "", {})[k] = need
    if not max_write:
        return {}
    out: dict[str, int] = {}
    decl_re = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_ ]*?\s+(local_[0-9a-fA-F]+)\s*;\s*$")
    pat = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    for f in functions:
        body = f.get("body") or ""
        offs = {}
        for ln in body.splitlines():
            m = decl_re.match(ln)
            if m:
                offs[m.group(1)] = int(m.group(1)[6:], 16)
        if len(offs) < 2:
            continue
        span = max(offs.values()) - min(offs.values()) + 2
        for m in pat.finditer(body):
            cn = m.group(1)
            if cn not in max_write or (by_name.get(cn) or {}).get("loose"):
                continue
            j, depth = m.end(), 1
            while j < len(body) and depth:
                if body[j] == "(":
                    depth += 1
                elif body[j] == ")":
                    depth -= 1
                j += 1
            args = _split_top_args(body[m.end():j - 1])
            for k, arg in enumerate(args):
                need = max_write[cn].get(k, 0)
                if not need or k >= len(pidx.get(cn, {})):
                    continue
                bm = re.search(r"&\s*(local_[0-9a-fA-F]+)\b", arg)
                if not bm or bm.group(1) not in offs:
                    continue
                # 帧基址是该组里后缀最大的局部 (最低栈地址)
                if offs[bm.group(1)] != max(offs.values()):
                    continue
                want = max(need, span)
                out[f.get("name") or ""] = max(out.get(f.get("name") or "", 0), want)
    return out


def real_int21_decls(svc: dict) -> str:
    decls = [f"extern long dos_int21_{a:02x}();" for a in svc.get("ah_values") or []]
    decls.append("extern long dos_int21_raw();")
    decls.append("extern long dos_frame_int21();")
    return "\n".join(decls)


def emit_shadow_asm(lay: dict, svc: dict | None = None,
                    call_relocs: bool = False,
                    large_code: bool = False,
                    runtime_segs: bool = False,
                    pad_code_bytes: int = 0) -> str:
    """生成无 CRT 的启动桩汇编 (wasm): 布置 SHADOW 段 + 自建栈 + 调 entry_.

    svc 非 None 时追加 INT 21h thunk: 每个 AH 一个近过程, `mov ah,NN; int 21h; ret`.
    由 C 侧直调, 不经函数指针, 避免破坏 DS/DX/BX 的 DOS 入参寄存器。
    large_code=True (G47): 分片影子构建用 far code 的 medium model (-mm: far code
    + near data), C 代码分布在多个 far 代码段, entry_/relocate_code_tables_ 必须
    按 far 外部符号调用, 并定义 wcc far-code 生成代码引用的 `_big_code_` 标记
    (对应 near-code small model 的 _small_code_)。不用 large model (-ml) 是因为
    large 的数据指针也变 far, 会让伪代码里的 near 绝对偏移/函数指针调用跑飞。
    """
    init: bytes = lay["init_bytes"]
    tail = lay["window"] - len(init)
    # G47: far-code 分片链接会拉 clib, 其 _NULL/_AFTERNULL (BEGDATA) 排在
    # DGROUP 头部, SHADOW(DATA 类) 被挤到 DGROUP:0022 → 绝对偏移别名全错位.
    # 把 SHADOW 放进 BEGDATA 类且作为首个目标文件, 再用 para 对齐: 否则前一段
    # 代码以非段对齐地址结尾时 (如 ...004) wlink 会给 DGROUP 一个非零组偏移
    # (DGROUP 1c90:0004), near 偏移整体 +4, 绝对偏移别名依然错位.
    # 实测 (para + BEGDATA + 首对象) SHADOW 落在 DGROUP:0000.
    shadow_align = "para" if large_code else "word"
    shadow_class = "BEGDATA" if large_code else "DATA"
    lines = []
    if pad_code_bytes > 0:
        # G64: 把影子 DGROUP 段起点对齐回原版 MZ 映像的段偏移 (见
        # link_shadow_aligned_dgroup). 填充段放在所有段之前, 只占真实代码/数据
        # 空间, 不改写任何 INT21 实参或样本常量.
        lines += ["PAD_DGROUP segment para public 'CODE'",
                  f"    db {pad_code_bytes} dup (0)",
                  "PAD_DGROUP ends"]
    lines += ["DGROUP group SHADOW",
              f"SHADOW segment {shadow_align} public '{shadow_class}'"]
    for i in range(0, len(init), 16):
        chunk = init[i:i + 16]
        lines.append("    db " + ",".join(f"0{b:02X}h" for b in chunk))
    if tail > 0:
        lines.append(f"    db {tail} dup (0)")
    lines += [
        "SHADOW ends",
        "_TEXT segment word public 'CODE'",
        "    assume cs:_TEXT, ds:DGROUP, ss:DGROUP",
        f"    extrn entry_:{'far' if large_code else 'near'}",
    ]
    if call_relocs:
        lines.append(f"    extrn relocate_code_tables_:{'far' if large_code else 'near'}")
    if runtime_segs:
        # G48: C 侧运行时段变量/PSP+环境块副本 (DGROUP 内实体定义在首片 C TU)
        lines += [
            "    extrn _psp_seg:word",
            "    extrn _dgroup_seg:word",
            "    extrn _psp_copy:byte",
            "    extrn _env_copy:byte",
        ]
    lines += [
        "    public _cstart_",
        f"    public _{'big' if large_code else 'small'}_code_",
        "_cstart_ proc near",
    ]
    if runtime_segs:
        # 入口寄存器语义: DOS 加载 EXE 时 DS=ES=PSP. Watcom 启动代码在切到
        # DGROUP 之前读 PSP:0002/002C/0080/0081; Ghidra 把这些拍成裸偏移.
        # 这里保存入口 PSP 段/DGROUP 段, 把 PSP(256B) 与环境块(双 NUL 或
        # 上限 0x800B) 拷进 C 全局 psp_copy/env_copy; 之后 C 代码恒以
        # DS=ES=DGROUP 运行 (所有绝对偏移别名/全局变量都按 DGROUP 寻址),
        # entry_ 的裸偏移访问已由 bind_runtime_segments 改指向副本.
        lines += [
            "    mov bp, ds",
            "    mov bx, DGROUP",
            "    mov es, bx",
            f"    mov di, {len(init)}",
            f"    mov cx, {max(0, tail)}",
            "    xor al, al",
            "    cld",
            "    rep stosb",
            "    mov ds, bx",
            "    mov ss, bx",
            f"    mov sp, {lay['stack_top']}",
            "    mov word ptr ds:_psp_seg, bp",
            "    mov word ptr ds:_dgroup_seg, bx",
        ]
        if call_relocs:
            lines.append("    call relocate_code_tables_")
        lines += [
            "    mov ds, bp",
            "    mov si, 0",
            "    mov di, offset _psp_copy",
            "    mov cx, 128",
            "    rep movsw",
            "    mov ax, ds:[0x2c]",
            "    or ax, ax",
            "    jz L_env_done",
            "    mov ds, ax",
            "    mov si, 0",
            "    mov di, offset _env_copy",
            "    mov dx, 0x800",
            "    xor bl, bl",
            "L_env_loop:",
            "    lodsb",
            "    mov es:[di], al",
            "    inc di",
            "    test al, al",
            "    jnz L_env_reset",
            "    inc bl",
            "    cmp bl, 2",
            "    jae L_env_done",
            "    jmp L_env_next",
            "L_env_reset:",
            "    xor bl, bl",
            "L_env_next:",
            "    dec dx",
            "    jnz L_env_loop",
            "L_env_done:",
            "    mov bx, DGROUP",
            "    mov ds, bx",
            "    mov es, bx",
            "    mov ax, bp",
            "    call entry_",
            "    mov bx, DGROUP",
            "    mov ds, bx",
            "    mov ax, 4c00h",
            "    int 21h",
            "_cstart_ endp",
        ]
    else:
        lines += [
            "    mov bx, DGROUP",
            "    mov es, bx",
            f"    mov di, {len(init)}",
            f"    mov cx, {max(0, tail)}",
            "    xor al, al",
            "    cld",
            "    rep stosb",
            "    mov ds, bx",
            "    mov ss, bx",
            f"    mov sp, {lay['stack_top']}",
        ]
        if call_relocs:
            lines.append("    call relocate_code_tables_")
        lines += [
            "    call entry_",
            "    mov ax, 4c00h",
            "    int 21h",
            "_cstart_ endp",
        ]
    lines += [
        f"_{'big' if large_code else 'small'}_code_ label byte",
        "_TEXT ends",
        "    end",
    ]
    # G51: 阴影构建下 C 入口/调用边界都可读 CPU FLAGS。dos_flags 既被 INT21
    # thunk 写，也被 capture_flags_ 在普通 CALL 边界写；thunk 与 C 片共享 DGROUP。
    # G53: medium 模型 (-mm, large_code) 下 C 函数一律是 far 函数: wcc 用
    # `push cs; call near` 调用, callee 必须 `retf` 弹出返回 IP+CS. asm 助手
    # 若仍用 near `ret`, 每次调用都会在栈上残留 2 字节 CS, 后续 pop/retf 取到
    # 错值跳到垃圾地址 (recon f_8885 调 dos_int21_4a 后实测跳飞). 小模型保持 ret.
    thunk_ret = "    retf" if large_code else "    ret"
    thunks = ["    extrn _dos_flags:word"]
    thunks.extend([
        "    public capture_flags_",
        "capture_flags_ proc near",
        "    push ax", "    pushf", "    pop ax",
        "    mov word ptr ds:_dos_flags, ax", "    pop ax", thunk_ret,
        "capture_flags_ endp",
    ])
    if svc:
        # 捕获 INT21 后的 FLAGS 到 C 全局 dos_flags (保持 AX/DX 返回值不变):
        # Ghidra 把 `if (in_CF)` 作为包装函数输入, C 侧无法跨 call 读 CPU CF.
        for ah in svc.get("ah_values") or []:
            thunks.append(f"    public dos_int21_{ah:02x}_")
            thunks.append(f"dos_int21_{ah:02x}_ proc near")
            thunks.append(f"    mov ah,{ah:02x}h")
            thunks.append("    int 21h")
            thunks.extend(["    push ax", "    pushf", "    pop ax",
                           "    mov word ptr ds:_dos_flags, ax", "    pop ax"])
            thunks.append(thunk_ret)
            thunks.append(f"dos_int21_{ah:02x}_ endp")
        # G27b: 寄存器帧 INT21 助手 (AX=帧指针; 帧: AX,BX,CX,DX,SI,DI,CF 七 word)
        thunks.extend([
            "    public dos_frame_int21_",
            "dos_frame_int21_ proc near",
            "    push bx", "    push cx", "    push dx", "    push si",
            "    push di", "    push es", "    push ds", "    push bp",
            "    mov bp, ax",
            "    mov ax, [bp]", "    mov bx, [bp+2]", "    mov cx, [bp+4]",
            "    mov dx, [bp+6]", "    mov si, [bp+8]", "    mov di, [bp+10]",
            "    clc", "    int 21h",
            "    mov [bp], ax", "    mov [bp+2], bx", "    mov [bp+4], cx",
            "    mov [bp+6], dx", "    mov [bp+8], si", "    mov [bp+10], di",
            "    pushf", "    pop ax", "    and ax, 1", "    mov [bp+12], ax",
            "    mov ax, [bp]",
            "    pop bp", "    pop ds", "    pop es", "    pop di",
            "    pop si", "    pop dx", "    pop cx", "    pop bx",
            thunk_ret,
            "dos_frame_int21_ endp",
        ])
        thunks.append("    public dos_int21_raw_")
        thunks.append("dos_int21_raw_ proc near")
        thunks.append("    int 21h")
        thunks.extend(["    push ax", "    pushf", "    pop ax",
                       "    mov word ptr ds:_dos_flags, ax", "    pop ax"])
        thunks.append(thunk_ret)
        thunks.append("dos_int21_raw_ endp")
    # thunk 必须放进 _TEXT 段 (在 _TEXT ends 之前)
    lines[-3:-3] = thunks
    return "\n".join(lines) + "\n"


def assemble_shadow(work: Path, asm_text: str, timeout: int = 120) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    asm_path = work / "shadow_start.asm"
    asm_path.write_text(asm_text, encoding="utf-8")
    obj = work / "shadow_start.obj"
    if obj.exists():
        obj.unlink()
    w = watcom_root()
    p = subprocess.run([str(penv.watcom_bin(w, tool="wasm")), "-0", asm_path.name],
                       cwd=str(work), env=wcc_env(), capture_output=True, text=True,
                       errors="replace", timeout=timeout)
    txt = (p.stdout or "") + (p.stderr or "")
    return {"ok": p.returncode == 0 and obj.exists(),
            "obj": str(obj) if obj.exists() else None, "tail": txt[-800:]}


def link_shadow(start_obj: str, objs: list[str], out_exe: Path, work: Path,
                timeout: int = 300, libraries: list[str] | None = None) -> dict:
    """无 CRT 链接: 启动桩对象排第一 → SHADOW 段固定在 DGROUP:0; 默认库只按需
    拉 __U4D 等算术助手, 不会拉 cstart ( _cstart_ 已由 asm 定义 ).
    libraries (G47): far-code 分片目标必须显式列库 (medium→clibm), 否则 wcc 对象
    里的默认库指令未被 wlink 采纳, outp/inp/__U4M 等未定义 (实测)。"""
    w = watcom_root()
    mp = work / "shadow.map"
    cmd = [str(penv.watcom_bin(w, tool="wlink")), "format", "dos",
           "libpath", str(w / "lib286" / "dos"), "libpath", str(w / "lib286"),
           "option", "start=_cstart_", "option", f"map={mp}"]
    for lib in libraries or []:
        cmd += ["library", lib]
    cmd += ["name", str(out_exe), "file", ",".join([start_obj] + objs)]
    p = subprocess.run(cmd, cwd=str(work), env=wcc_env(), capture_output=True,
                       text=True, errors="replace", timeout=timeout)
    txt = (p.stdout or "") + (p.stderr or "")
    ok = p.returncode == 0 and out_exe.exists() and out_exe.stat().st_size > 0
    return {"ok": ok, "returncode": p.returncode,
            "map": str(mp) if mp.exists() else None, "tail": txt[-1500:]}


def link_shadow_objs(start_obj: str, objs: list[str], out_exe: Path, work: Path,
                      timeout: int = 300, retries: int = 12,
                      cflags: list[str] | None = None,
                      library: str = "clibl", model: str = "-ml") -> dict:
    """影子分片链接 + 未定义符号自动补桩 (与 link_objs 同构, 走 link_shadow).

    library/model: 分片模型对应库 (medium=-mm→clibm, large=-ml→clibl). G47 影子
    分片用 medium (far code + near data): code 跨段以满足 64KB 上限, 数据指针保持
    2 字节 near, 与 Ghidra 伪代码/DGROUP 绝对偏移别名的 near 语义一致 (large 的
    far 指针会让启动代码 far call 跳到垃圾段, 实测)。
    """
    extra_c = work / "shadow_linkstub.c"
    extra_obj = None
    known: set[str] = set()
    for _ in range(retries + 1):
        cmd_objs = objs + ([str(extra_obj)] if extra_obj else [])
        res = link_shadow(start_obj, cmd_objs, out_exe, work, timeout=timeout,
                          libraries=[library])
        tail = res.get("tail") or ""
        if res["ok"]:
            return res
        undef = sorted(set(UNDEF_RE.findall(tail)))
        undef = [u for u in undef if (not u.startswith("__") or u == "__STK")]
        new = [u for u in undef if u not in known]
        if not undef or not new:
            return res
        known |= set(new)
        idents = sorted({_c_ident(u) for u in known if _c_ident(u)})
        if not idents:
            return res
        body = [PRELUDE, "/* 影子分片链接期自动补桩: Ghidra 内建/未导出助手 (累积) */"]
        for u in idents:
            body.append(f"long {u}();")
        body.append("")
        for u in idents:
            body.append(f"long {u}() {{ return 0; }}")
        extra_c.write_text("\n".join(body) + "\n", encoding="utf-8")
        r = compile_cc(extra_c, work, model=model, flags=cflags)
        if not r["obj"]:
            return {**res, "tail": (tail + "\n[stub compile failed] "
                                    + str(r["errors"][:2]))[-1500:]}
        extra_obj = r["obj"]
    return {"ok": False, "returncode": -1, "tail": "shadow linkstub retries exhausted"}


def parse_shadow_map(map_path: str | Path) -> dict:
    """从 wlink map 抽取 SHADOW 段地址/大小 (校验它确实落在 DGROUP:0)."""
    try:
        txt = Path(map_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    info: dict = {}
    m = re.search(r"^SHADOW\s+(?:BEGDATA|DATA)\s+DGROUP\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s+([0-9a-fA-F]{8})",
                  txt, re.M)
    if m:
        info["shadow_para"] = int(m.group(1), 16)
        info["shadow_off"] = int(m.group(2), 16)
        info["shadow_size"] = int(m.group(3), 16)
    return info


def dgroup_pad_bytes(cur_para: int | None, target_para: int) -> int:
    """G64: 把影子 DGROUP 段起点推到原版段偏移所需的纯代码填充字节数.

    只前移、不回缩 (压缩已生成的 C 代码不在本规则范围内); 目标已满足时返回 0.
    """
    if cur_para is None or target_para <= 0 or cur_para >= target_para:
        return 0
    return max(0, (target_para - cur_para) * 16)


def link_shadow_aligned_dgroup(work: Path, lay: dict, svc: dict | None,
                               objs: list[str], target_para: int,
                               call_relocs: bool = False,
                               large_code: bool = True,
                               runtime_segs: bool = True,
                               library: str = "clibm", model: str = "-mm",
                               cflags: list[str] | None = None) -> dict:
    """G64: 链接影子 exe, 并把 DGROUP 段对齐到原版 MZ 映像的段偏移.

    原版 Watcom CRT 启动代码用重定位后的 DGROUP 段值 (如 `mov cx,0x2a7b;
    mov es,cx`) 计算首次 INT21 4A 的请求块大小 `BX = (0xad70>>4) + ES - PSP`;
    这里 ES-PSP 实际就是原版映像的代码段大小 (DGROUP 相对加载基址的段偏移).
    自编译的 recon 代码更紧凑, 若链接器把 DGROUP 放在更低的段, 运行时
    `dgroup_seg` 变小, 启动 4A 的 BX 变小 → 后续堆段/分配序列全部分叉.

    修复是通用布局对齐: 从 Ghidra memory_blocks 还原的 `dseg_off >> 4` 取目标
    段偏移, 读 wlink map 的实际 SHADOW 段地址, 不足时在前置 CODE 填充段补差
    (只重新汇编启动桩 + 重链接, 不重写任何样本常量/INT21 实参), 最多迭代 2 次.
    """
    def _link(pad: int):
        asm = emit_shadow_asm(lay, svc, call_relocs=call_relocs,
                              large_code=large_code, runtime_segs=runtime_segs,
                              pad_code_bytes=pad)
        ar = assemble_shadow(work, asm)
        if not ar["ok"]:
            return ar, None, {}
        li = link_shadow_objs(ar["obj"], objs, work / "new.exe", work,
                              cflags=cflags, library=library, model=model)
        mp = parse_shadow_map(li["map"]) if li.get("map") else {}
        return ar, li, mp

    ar, li, mp = _link(0)
    cur = mp.get("shadow_para")
    stats = {"target_para": target_para, "before_para": cur,
             "pad_bytes": 0, "after_para": cur,
             "aligned": bool(cur == target_para)}
    if li and li.get("ok") and cur is not None and cur != target_para:
        # wlink 对 BEGDATA/CODE 的排序会随前置填充段变化 (SHADOW 可能从
        # DGROUP 最前移到所有 CODE 段之后), 因此用 map 实测斜率迭代收敛,
        # 而非假设 DGROUP 线性后移 pad 字节.
        pad_paras = max(0, target_para - cur)
        prev = (0, cur)
        for _ in range(4):
            pad = pad_paras * 16
            ar2, li2, mp2 = _link(pad)
            after = mp2.get("shadow_para")
            if not (ar2["ok"] and li2 and li2.get("ok")) or after is None:
                break
            ar, li, mp = ar2, li2, mp2
            stats["pad_bytes"] = pad
            stats["after_para"] = after
            if after == target_para:
                stats["aligned"] = True
                break
            dpad, dpara = pad_paras - prev[0], after - prev[1]
            if dpad == 0 or dpara <= 0:
                break
            slope = dpara / dpad
            nxt = max(0, round(pad_paras + (target_para - after) / slope))
            if nxt == pad_paras:
                break
            prev = (pad_paras, after)
            pad_paras = nxt
    return {"asm": ar, "link": li, "map": mp, "align": stats,
            "ok": bool(ar["ok"] and li and li.get("ok"))}


def build(ghidra_json: str, out_c: str, max_rounds: int = 10,
          seg_layout: str | None = None, entry_from_jmp: bool = False,
          prune: bool = False, blocks_out: str | None = None,
          budget_lines: int = 2000, drop_data_funcs: bool = False,
          collapse_synthetic: bool = False,
          main_entry: str | None = None, prune_root: str | None = None,
          int21_json: str | None = None, shadow_mem: bool = False,
          orig_exe: str | None = None, string_xrefs_json: str | None = None,
          real_int21: bool = False, int21_ah_map: str | None = None,
          hints: dict | None = None) -> dict:
    """hints: 试错闭环注入的通用逆向决策 (无源代码、不针对具体样本).
        - force_unloose: [sym] 强制函数保留完整形参 (不降级为无形参局部)
        - force_loose:   [sym] 强制降级为无形参局部 (C89 变参兼容)
        - force_unstub:  [sym] 禁止把该函数降级成 return 0 空桩
        - force_stub:    [sym] 强制降级成空桩
        - abi_override:  dict|None 覆盖指纹给出的 ABI 决策 (切换调用约定)
        - pad_zero_calls: [sym] 仅对这些被调函数补齐零实参调用点 (不改变 loose)
        - zero_init_locals: bool 所有 local_* 标量声明初始化为 0 (去未初始化垃圾值)
        - volatile_locals: [sym] 给这些函数里的 local_* 加 volatile (保住寄存器帧写入)
        - prune / drop_data_funcs / entry_from_jmp / main_entry / prune_root:
          整程序结构类修复动作 (裁剪不可达 / 丢弃数据段假函数 / 入口跟随 jmp 等)
    这些开关只改"降级/恢复"的方向, 闭环依据真机双跑差异自行选择, 不含任何
    具体 exe/函数名的硬编码。
    """
    hints = hints or {}
    force_loose = set(hints.get("force_loose") or [])
    force_unloose = set(hints.get("force_unloose") or [])
    force_stub = set(hints.get("force_stub") or [])
    force_unstub = set(hints.get("force_unstub") or [])
    pad_zero_calls = set(hints.get("pad_zero_calls") or [])
    zero_init_locals = bool(hints.get("zero_init_locals"))
    volatile_locals = set(hints.get("volatile_locals") or [])
    if hints.get("prune") and not prune:
        prune = True
    if hints.get("drop_data_funcs") and not drop_data_funcs:
        drop_data_funcs = True
    if hints.get("entry_from_jmp") and not entry_from_jmp:
        entry_from_jmp = True
    if hints.get("main_entry") and not main_entry:
        main_entry = hints["main_entry"]
    if hints.get("prune_root") and not prune_root:
        prune_root = hints["prune_root"]
    export = json.loads(Path(ghidra_json).read_text(encoding="utf-8"))
    string_xrefs = (json.loads(Path(string_xrefs_json).read_text(encoding="utf-8"))
                    if string_xrefs_json and Path(string_xrefs_json).exists() else None)
    shadow_lay = None
    if shadow_mem:
        if not orig_exe:
            raise ValueError("--shadow-mem 需要 --orig-exe 指向原始 MZ 可执行文件")
        shadow_lay = shadow_layout(export, orig_exe)
    raw = split_functions(export)
    # P13/G21: 恢复后的 switch 伪代码补丁 (重复目标丢 case / trivial 回退地址标签)
    switch_recovery = apply_switch_recovery(raw, export)
    smap = symbol_map(export.get("functions", []))
    func0x_map = resolve_func0x_refs(export, orig_exe) if orig_exe else {}
    call_name_map = resolve_call_name_refs(export, orig_exe) if orig_exe else {}
    pushcs_tgts = pushcs_call_targets(orig_exe) if orig_exe else set()
    # G55: func_0x 未知远调用被 Ghidra 丢弃的寄存器实参 (机器码基本块求值 +
    # pcode 导出寄存器 HighVariable 名). 纯机器/pcode 证据, 不针对样本.
    func0x_reg = (recover_func0x_reg_args(
                      export, orig_exe, func0x_map,
                      dseg_para=((shadow_lay["dseg_off"] >> 4) & 0xFFFF)
                      if shadow_lay else None)
                  if orig_exe else {"enabled": False, "sites": [], "rewrites": {}})
    func0x_reg_rewrites = func0x_reg.get("rewrites") or {}
    func0x_reg_applied: dict[str, int] = {}
    functions, skipped = [], []
    pushcs_stripped: dict[str, int] = {}
    for name, info in raw.items():
        pc = info["pc"]
        # G54: 必须在 func_0x 名字替换之前剥掉 push cs 伪实参 (替换后无 func_0x 可匹配)
        pc, _ncs = strip_push_cs_call_args(name, pc, pushcs_tgts)
        if _ncs:
            pushcs_stripped[name] = _ncs
        if func0x_reg_rewrites.get(name):
            pc, _nra = apply_func0x_reg_args(name, pc, func0x_reg_rewrites)
            if _nra:
                func0x_reg_applied[name] = _nra
        _rep = func0x_map.get(name)
        if _rep:
            pc = re.sub(r"\bfunc_0x([0-9a-fA-F]+)\b",
                        lambda mm: _rep.get(int(mm.group(1), 16), mm.group(0)), pc)
        _crep = call_name_map.get(name)
        if _crep:
            _cpat = re.compile(r"\b(" + "|".join(
                sorted(map(re.escape, _crep), key=len, reverse=True)) + r")\b")
            pc = _cpat.sub(lambda mm: _crep[mm.group(1)], pc)
        tr = translate_function(name, pc, smap, info)
        if tr is None:
            skipped.append({"orig": name, "why": "no signature match / thunk"})
        else:
            functions.append(tr)
    # P13/G27: 影子模式下把 Ghidra 折叠掉 AH 的 swi(0x21) 还原为真实中断直调.
    # 只影响函数体源码 (不改语义控制流); 数量对不上的站点落裸 thunk 并计入 gap.
    ah_overrides = None
    if int21_ah_map and Path(int21_ah_map).exists():
        doc = json.loads(Path(int21_ah_map).read_text(encoding="utf-8"))
        ah_overrides = doc.get("functions", doc)
    svc = (int21_service_map(export, orig_exe, ah_overrides)
           if (real_int21 and shadow_mem) else None)
    int21_rewrite = rewrite_real_int21(functions, svc) if svc else None
    frame_rewrite = rewrite_frame_int21(functions) if svc else None
    frame_callees = ({w["function"] for w in frame_rewrite.get("wrapped") or []}
                     if frame_rewrite else set())
    # G66: 栈帧局部组传给按指针下标深写的被调时, 扩成连续字节帧, 防覆写远返回地址
    extra_frames = expand_local_frame_buffers(functions)
    frame_layout = (apply_frame_layout(functions, frame_callees,
                                       extra_frames=extra_frames)
                    if (frame_callees or extra_frames) and hints.get("frame_layout", True)
                    else None)
    # P13/G34: extraout_* 寄存器输出恢复 (机器码数据流; 纯机器证据, 不针对样本).
    # 必须在 trim_extra_args 之前: 漏标的寄存器形参被提升后, 调用点原有多余实参
    # 才能按新原型保留下来.
    extraout_binding = (bind_extraout_regs(functions, export, orig_exe)
                        if orig_exe else {"enabled": False, "gap": "no orig_exe"})
    # P13/G28: 编译器指纹驱动的机器码证据恢复。只有识别出编译器且 ABI 已知
    # 时才启用; 证据不足的函数保持原样交给后续保守降级。不硬编码具体样本/函数。
    abi_decision = (export.get("compiler_fingerprint") or {}).get("abi_decision")
    if hints.get("abi_override") is not None:
        abi_decision = hints["abi_override"]      # 闭环切换调用约定, 下游恢复器用此值
    # P13/G36: 必须在 trim_extra_args 之前: 原型写 void 但调用点一致传参时,
    # 先提升形参, 否则 trim 会把这些真实入参当成多余实参丢掉.
    register_inputs = promote_register_inputs(functions)
    # P13/G34: INT21 asm thunk 直调的寄存器实参恢复 (机器码数据流求 INT21 站点
    # 前 AX/DX/BX/CX -> watcall 4 槽实参; 纯机器证据, 不针对样本).
    # 放在形参提升之后: 提升出来的槽才有名字可写进实参表达式.
    int21_args = (rewrite_int21_args(
                      functions, export, orig_exe,
                      dseg_para=((shadow_lay["dseg_off"] >> 4) & 0xFFFF)
                      if shadow_lay else None,
                      known_ahs=set(svc.get("ah_values") or []))
                  if (svc and orig_exe) else None)
    arity_trimmed = trim_extra_args(functions)
    arity_recovered = recover_missing_call_args(functions)
    machine_recovered = recover_args_from_machine(functions, export, abi_decision)
    stack_recovered = promote_stack_args(functions, export, abi_decision)
    # G49: 混合寄存器+栈参数函数 (Ghidra 只声明前 4 个寄存器形参, 栈参数留成体内
    # 未初始化 in_stack_*): 用机器码压栈证据补尾随形参和调用点实参. 必须在
    # trim_extra_args/mark_loose 之后不能修的位置之前完成 (形参数与新实参数同步).
    mixed_stack = (promote_mixed_stack_args(
                       functions, export, orig_exe,
                       int(str((export.get("program") or {}).get("load_base", "0x10000")), 16),
                       smap, bool(shadow_mem),
                       dseg_raw=((int(shadow_lay["dseg_off"]) >> 4) & 0xFFFF)
                       if shadow_lay else None)
                   if shadow_mem else None)
    # P13/G34: 缺实参调用用机器码寄存器数据流求真实实参 (替代一律补 0).
    machine_args_filled = (fill_args_from_machine(functions, export, orig_exe)
                           if orig_exe else None)
    # G41: switch 间接跳转里的 CALL 被 Ghidra 漏记 -> 机器码栈 push 补实参
    switch_args = (recover_switch_call_args(functions, export, orig_exe)
                   if orig_exe else None)
    # A 支: 调用约定机器码指纹 (只写 report, 不参与生成), 供大程序主/子调用关系追溯.
    abi_fp = abi_call_fingerprint(export, orig_exe)
    # 任务2: 把 ret imm16 证据交叉进参数决策审计. 纯审计字段, 不自动改参数;
    # 闭环若要校正须显式 force_unloose 点名 + 真机双跑裁决 (见函数 docstring).
    abi_audit = abi_stack_arg_audit(functions, abi_fp)
    # G45: 数据假函数折叠 (根因修 E2120: 巨型假函数体撑爆 DOS 1MB 映像).
    # 默认关闭; 由 CLI --collapse-synthetic / ARL 闭环显式开启. 纯机器证据判据.
    collapse = (collapse_synthetic_funcs(functions, export, orig_exe)
                if (collapse_synthetic or hints.get("collapse_synthetic")) else
                {"enabled": False, "note": "disabled (opt-in)", "collapsed": [],
                 "est_saved_chars": 0})
    arity_padded = pad_missing_args(functions, allow_zero_arg=force_unloose | pad_zero_calls)
    mark_loose(functions)
    # G53: 保留原型的非 loose 函数, 其不可达幽灵调用点里的 0 参调用仍需补 0
    # 才能通过编译 (否则该调用点所在函数会被编译失败桩化/或误连)。
    loose_fix_padded = pad_missing_args(
        functions,
        allow_zero_arg={f["name"] for f in functions
                        if not f.get("loose") and split_params(f.get("params", ""))})
    # ARL 闭环旋钮: 覆盖降级决策. force_unloose 只把降级方向拨回; 是否真能
    # 编译存活由后续编译轮次决定 (存活则保留完整参数语义, 失败仍会被桩化)。
    applied_unloose: list[str] = []
    if force_unloose or force_loose:
        for f in functions:
            if f["name"] in force_unloose and f.get("loose"):
                f["loose"] = False
                applied_unloose.append(f["name"])
            elif f["name"] in force_loose:
                f["loose"] = True
    # 被引用但 Ghidra 未导出的符号 (thunk/外部): 补桩, 保证链接闭合
    defined = {f["name"] for f in functions}
    refs = set()
    for f in functions:
        refs |= set(re.findall(r"\bf_[0-9a-fA-F]+(?:_[0-9a-fA-F]+)?\b", f["body"]))
        refs |= set(re.findall(r"\bg_[0-9a-fA-F]+\b", f["body"]))
    missing = sorted(r for r in refs if r not in defined and not r.startswith("g_"))
    for mname in missing:
        functions.append({"orig": f"(unexported {mname})", "name": mname, "ret": "long",
                          "decl_ret": "unknown", "params": "", "body": "{ return 0; }",
                          "loose": True})
    global_refs = sorted(r for r in refs if r.startswith("g_"))
    extra_globals = [g for g in global_refs if g not in {v for k, v in smap.items() if k.startswith("DAT_")}]
    # G23: Ghidra 的无名 RAM 引用 (iRam00039ca8) 与 UNK_ 映射出的 u_xxxx 也是全局,
    # 但不在 functions/refs 里 -> 编译 E1011 -> 关键函数被降级成 return 0 -> main 空转.
    # 扫描全部函数体补声明为 unsigned short 全局, 让 f_0445/f_376e 等编译存活.
    allbody = "\n".join(f["body"] for f in functions)
    ram_globals = set(re.findall(r"\biRam[0-9a-fA-F]+\b", allbody))
    unk_globals = set(re.findall(r"\bu_[0-9a-fA-F]{3,}\b", allbody))
    # P13/G23b: Ghidra 的 RAM/寄存器伪符号出现在地址算术或读值里
    # (register0x00000010 栈指针; uRam0000005e 用户内存; cRam000ffffe 代码内存),
    # 未声明会 E1011 桩化整个函数.
    ram_syms = set(re.findall(r"\b[A-Za-z]{1,4}Ram[0-9a-fA-F]+\b", allbody))
    reg_globals = set(re.findall(r"\bregister0x[0-9a-fA-F]+\b", allbody))
    extra_globals = sorted(set(extra_globals) | ram_globals | unk_globals | reg_globals | ram_syms)

    order = call_graph({f["name"]: f["body"] for f in functions})
    # main 入口: 优先 entry
    main_sym = "entry" if any(f["orig"] == "entry" for f in functions) else None

    # ---- P12-b: 入口逐跳解析 (G26) + 段表分块 + 可达裁剪 (G25) ----
    lay = load_layout(seg_layout)
    entry_info = resolve_entry(export, lay, entry_from_jmp)
    blocks = block_map(export, lay)
    # 块表按 Ghidra 原名建立; 翻译后统一改名 f_xxxx, 这里重映射 (含入口函数)
    orig2name = {f["orig"]: f["name"] for f in functions}
    blocks = {orig2name[k]: v for k, v in blocks.items() if k in orig2name}
    if entry_info.get("function"):
        entry_info["function_sym"] = orig2name.get(entry_info["function"])
    pruned: list[str] = []
    dropped_data: list[str] = []
    if drop_data_funcs and lay:
        # 数据段里的「函数」是 Ghidra 把字符串/表当指令的产物 (edit 实测 328 个, 均 29 B)
        data_ids = {int(s["index"]) for s in lay.get("segments") or [] if s.get("kind") == "data"}
        dropped_data = sorted(n for n, b in blocks.items() if b in data_ids and n in orig2name.values())
        if dropped_data:
            functions = [f for f in functions if f["name"] not in set(dropped_data)]
            order = [n for n in order if n not in set(dropped_data)]
            blocks = {k: v for k, v in blocks.items() if k not in set(dropped_data)}
    # P12-a 收尾: 根优先级 user main (CRT 签名) > 显式 prune_root > jmp 目标 > entry.
    # user main 的调用链完整, 可达闭包才真正生效 (FUN_29c4_0135 反编译失败无出边).
    user_main_ghidra = load_main_entry(main_entry) if main_entry else None
    user_main_sym = orig2name.get(user_main_ghidra) if user_main_ghidra else None
    if prune_root:
        # prune_root 可给 C 符号名 (f_xxxx) 或 Ghidra 原名 (FUN_xxxx)
        explicit = orig2name.get(prune_root, prune_root)
        if explicit in {f["name"] for f in functions}:
            user_main_sym = explicit
    root_info = {
        "user_main_ghidra": user_main_ghidra,
        "user_main_sym": user_main_sym,
        "explicit_prune_root": prune_root,
        "effective_roots": [r for r in (user_main_sym, entry_info.get("function_sym"),
                                        main_sym) if r],
    }
    roots = [r for r in (user_main_sym, main_sym, entry_info.get("function_sym")) if r]
    if prune and roots:
        keep = reachable_from(order, functions, roots)
        pruned = sorted(f["name"] for f in functions if f["name"] not in keep)
        if pruned:
            functions = [f for f in functions if f["name"] in keep]
            order = [n for n in order if n in keep]
    # main 符号优先级: user main (CRT 签名) > jmp 目标 > entry.
    main_sym = next((n for n in (user_main_sym, entry_info.get("function_sym"), main_sym)
                     if n and n in {f["name"] for f in functions}), None)
    root_info["chosen_main"] = main_sym
    # G23: 被当指针用的 DAT 全局声明为指针型 (裁剪后只分析存活函数).
    ptr_globals = detect_pointer_globals(functions, extra_globals)
    # P13/G23c: 影子模式下命名 DGROUP 全局 (DAT_/UNK_) 必须直接别名到 SHADOW 偏移,
    # 否则会生成独立 _DATA 副本, 与原镜像/启动代码读写脱节; in_CF 等输入标志
    # 绑定到 asm INT21 thunk 捕获的 dos_flags, 否则是未初始化局部 (随机分支).
    shadow_globals = (shadow_global_aliases(export, functions, smap, shadow_lay,
                                            ptr_globals, orig_exe=orig_exe)
                      if shadow_lay else {})
    code_relocs, code_ptr_unresolved = (
        code_table_relocations(export, functions, shadow_lay)
        if shadow_lay else ([], []))
    # G48: 影子模式入口寄存器语义 (PSP 段/环境段/DGROUP 段) 绑定 + 裸偏移改写
    runtime_segs_stats = (bind_runtime_segments(functions, shadow_lay, export)
                          if shadow_lay else None)
    # G51b: 影子构建里 entry_ 会把 Ghidra 代码段值直接写进 DGROUP far 指针槽,
    # 覆盖启动桩已做的重定位 → 跳回原坐标段执行全 0 (edit: 0101:7220 死循环).
    code_segments = collect_code_segment_reps(functions, orig2name) if shadow_mem else {}
    code_seg_rewrites = relocate_code_segment_stores(functions, code_segments)
    # G51: 阴影构建有 asm 启动桩, 可在普通 CALL 边界读真实 FLAGS。必须先于
    # bind_input_flags 调用: 检测依据正是「未被函数体赋值的 in_* 声明」。
    live_flag_captures = capture_live_flags_at_calls(functions,
                                                    enabled=bool(shadow_mem))
    flags_bound = bind_input_flags(functions)
    # P13: 指针实参→指针形参处的类型不匹配 (E1176) 用显式强转修掉, 不桩化函数.
    arg_casts = cast_pointer_args(functions)

    stubbed: set[str] = set(force_stub)      # ARL 旋钮: 初始强制桩化集合
    # G54b: 无法可靠恢复的栈参指针一律保守桩化, 防止未初始化野指针写打坏栈帧
    # 与远返回地址 (跳进数据段 -> 段 0 -> 重启 C 启动代码的"死循环").
    in_stack_guard = guard_unresolved_in_stack_pointers(functions)
    stubbed |= in_stack_guard["names"]
    out_path = Path(out_c)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    work = out_path.parent / "build"
    history = []
    total_lines = sum(len(f["body"].splitlines()) for f in functions)
    total_chars = sum(len(f["body"]) for f in functions)
    groups = seg_names = None
    if blocks:
        groups, seg_names = plan_block_chunks(order, functions, blocks, budget_lines)
    if shadow_mem:
        # G47: 影子模式小样本仍走单 TU (small model, 既有行为不变, 如 find 约 9 万字符);
        # 大样本 (edit 折叠后仍约 98 万字符, 单 TU 代码段 >64KB 必撞 E1118) 走分片
        # large model + shadow 启动桩. 判据用源码体量估算代码段上限 (约 4 字符/C 字节).
        chunked = total_lines > 40000 or total_chars > 200000
        if not chunked:
            groups = seg_names = None
    else:
        chunked = total_lines > 40000 or groups is not None
    parts: list[str] = []
    part_paths: list[Path] = []
    link_info = None
    shadow_build = None
    part_cache: dict[str, tuple[int, str | None, bool]] = {}
    if chunked:
        n_parts = len(groups) if groups else len(plan_chunks(order, functions))
        part_paths = [out_path.with_name(f"{out_path.stem}_p{i + 1}.c") for i in range(n_parts)]
        for rnd in range(max_rounds):
            parts = emit_parts(functions, order, smap, stubbed, main_sym,
                               None if shadow_mem else string_table(export),
                               globals_extra=extra_globals,
                               groups=groups, seg_names=seg_names,
                               ptr_globals=ptr_globals,
                               zero_init_locals=zero_init_locals,
                               volatile_locals=volatile_locals,
                               shadow_globals=(shadow_globals if shadow_mem else None),
                               code_relocs=(code_relocs if shadow_mem else None),
                               zero_init_globals=bool(shadow_mem),
                               runtime_segs=bool(shadow_lay),
                               code_segments=code_segments)
            parts = [_norm_newlines(p) for p in parts]
            if svc:
                parts = [p.replace("#include <dos.h>",
                                   real_int21_decls(svc) + "\n#include <dos.h>", 1)
                         for p in parts]

            if len(part_paths) != len(parts):
                part_paths = [out_path.with_name(f"{out_path.stem}_p{i + 1}.c")
                              for i in range(len(parts))]
            all_errs, bad = 0, set()
            objs = []
            for cpath, text in zip(part_paths, parts):
                cpath.write_bytes(text.encode("utf-8"))
                h = hash(text)
                prev = part_cache.get(str(cpath))
                if prev and prev[0] == h and prev[2] and prev[1]:
                    objs.append(prev[1])
                    continue
                # G47: 影子分片用 medium model (far code/near data), 普通分片用 large.
                part_model = "-mm" if shadow_mem else "-ml"
                r = compile_cc(cpath, work, model=part_model,
                               flags=["-s"] if shadow_mem else None)
                part_cache[str(cpath)] = (h, r["obj"], bool(r["obj"]))
                all_errs += len(r["errors"])
                ranges = function_ranges(text)
                bad |= {ranges.get(e["line"], "?") for e in r["errors"]}
                if r["obj"]:
                    objs.append(r["obj"])
            bad -= {"?", "main"}
            history.append({"round": rnd + 1, "errors": all_errs,
                            "bad_functions": sorted(bad)[:20], "parts": len(parts)})
            if all_errs == 0 and objs:
                if shadow_mem:
                    # G47: far 代码段 + shadow 启动桩 (far call entry_) + 无 CRT 链接
                    # G64: 按原版 DGROUP 段偏移对齐影子段布局, 保证启动 4A 的 BX 一致
                    lay = dict(shadow_lay)
                    init_bytes = lay.pop("init_bytes")
                    aligned = link_shadow_aligned_dgroup(
                        work, {**lay, "init_bytes": init_bytes}, svc, objs,
                        target_para=(int(shadow_lay["dseg_off"]) >> 4) & 0xFFFF,
                        call_relocs=bool(code_relocs), large_code=True,
                        runtime_segs=True, library="clibm", model="-mm",
                        cflags=["-s"])
                    asm_res = aligned["asm"]
                    link_info = aligned["link"]
                    shadow_build = {
                        "asm_ok": asm_res["ok"], "asm_tail": asm_res["tail"][-300:],
                        "link": link_info,
                        "ok": aligned["ok"],
                        "far_code": True,
                        "dgroup_align": aligned["align"],
                    }
                    if aligned["map"]:
                        shadow_build["map"] = aligned["map"]
                    if shadow_build["ok"]:
                        break
                    # 链接失败不是函数级错误 (无 bad_functions), 再桩化无意义
                    if not bad:
                        break
                else:
                    link_info = link_objs(objs, work / "new.exe", work)
                    if link_info["ok"]:
                        break
            if not bad:
                break
            stubbed |= bad
            stubbed -= force_unstub           # ARL 旋钮: 禁止桩化的函数始终剔除
        ok = bool(link_info and link_info["ok"])
        obj_path = str(work / "new.exe") if ok else None
        r = {"ok": ok, "errors": [], "obj": obj_path}
    else:
        pass
    if not chunked:
        # G23 影子模式: 不用 CRT(main/cstart), 由 asm 启动桩建好原 DGROUP 镜像后
        # 直接调 entry_; 编译加 -s 去掉 __STK 栈检查 (栈由启动桩自管).
        extra_flags = ["-s"] if shadow_mem else None
        strings = None if shadow_mem else string_table(export)
        for rnd in range(max_rounds):
            text = emit_c(functions, order, smap, stubbed, main_sym, strings,
                          globals_extra=extra_globals, ptr_globals=ptr_globals,
                          zero_init_globals=bool(shadow_mem), string_xrefs=string_xrefs,
                          shadow_globals=shadow_globals, code_relocs=code_relocs,
                          zero_init_locals=zero_init_locals,
                          volatile_locals=volatile_locals,
                          runtime_segs=bool(shadow_lay),
                          code_segments=code_segments)
            text = _norm_newlines(text)
            if svc:
                text = text.replace("#include <dos.h>",
                                    real_int21_decls(svc) + "\n#include <dos.h>", 1)
            out_path.write_bytes(text.encode("utf-8"))
            r = compile_c(out_path, work, flags=extra_flags)
            ranges = function_ranges(text)
            bad = sorted({ranges.get(e["line"], "?") for e in r["errors"]})
            bad = [b for b in bad if b not in ("?", "main")]
            history.append({"round": rnd + 1, "errors": len(r["errors"]),
                            "bad_functions": bad[:20], "parts": 1})
            if r["ok"]:
                break
            if not bad:
                break
            stubbed |= set(bad)
            stubbed -= force_unstub           # ARL 旋钮: 禁止桩化的函数始终剔除
        if shadow_mem and r["ok"]:
            lay = dict(shadow_lay)
            init_bytes = lay.pop("init_bytes")
            asm_res = assemble_shadow(
                work, emit_shadow_asm({**lay, "init_bytes": init_bytes}, svc,
                                      call_relocs=bool(code_relocs),
                                      runtime_segs=True))
            link_info = None
            if asm_res["ok"] and r.get("obj"):
                out_exe = work / "new.exe"
                link_info = link_shadow(asm_res["obj"], [r["obj"]], out_exe, work)
            ok = bool(link_info and link_info.get("ok"))
            shadow_build = {
                "asm_ok": asm_res["ok"], "asm_tail": asm_res["tail"][-300:],
                "link": link_info, "ok": ok,
            }
            r = {"ok": ok, "errors": [], "obj": str(work / "new.exe") if ok else None}
            if link_info and link_info.get("map"):
                shadow_build["map"] = parse_shadow_map(link_info["map"])
    # 统计
    stub_lines = sum(len(next(f["body"] for f in functions if f["name"] == s).splitlines())
                     for s in stubbed if any(f["name"] == s for f in functions))
    seg_stats = []
    if groups:
        for gname, names in zip(seg_names or [], groups):
            seg_stats.append({"seg": gname, "functions": len(names),
                              "lines": sum(len(f["body"].splitlines())
                                           for f in functions if f["name"] in set(names))})
    if blocks_out and blocks:
        Path(blocks_out).write_text(json.dumps({
            "ghidra": str(ghidra_json),
            "entry": entry_info,
            "layout": seg_layout,
            "segments": seg_stats,
            "blocks": [{"id": k, "functions": sorted(n for n, v in blocks.items() if v == k)}
                       for k in sorted(set(blocks.values()))],
            "pruned": {"count": len(pruned), "names": pruned[:200]},
            "note": "块号 = 段表索引; 段名 B<id>_TEXT 由 --seg-layout 决定, 纯二进制证据",
        }, ensure_ascii=False, indent=2), encoding="utf-8")
    result = {
        "ghidra": str(ghidra_json), "recon_c": str(out_path),
        # P13/G28: 编译器指纹结论随报告走 (finding 优先于 recon.c)。
        # 由 ghidra_runner 在导出时写入; 老导出无此字段则标记 not_available。
        "compiler_fingerprint": export.get("compiler_fingerprint", {"conclusion": {"compiler": "unknown", "confidence": "low"}, "note": "导出未含指纹 (老版本或手工导出)"}),
        # A 支: 机器码调用约定指纹 (ret imm16 = 栈参数字节数), 纯 finding 旁证.
        "abi_call_fingerprint": abi_fp,
        "synthetic_collapse": collapse,
        # 任务2: ret imm16 交叉参数决策的审计 (loose∩callee-clean / 疑似漏参数),
        # 纯审计字段, 不自动改参数; 校正须 force_unloose + 真机双跑裁决.
        "abi_stack_arg_audit": abi_audit,
        "switch_recovery": switch_recovery,
        "functions_total": len(export.get("functions", [])),
        "functions_translated": len(functions), "skipped": len(skipped),
        "compile_ok": r["ok"], "compile_rounds": len(history),
        "chunked": chunked, "parts": len(parts) if chunked else 1,
        "link": link_info,
        "entry": entry_info,
        "roots": root_info,
        "segments": seg_stats,
        "pruned_count": len(pruned),
        "dropped_data_funcs": len(dropped_data),
        "stubbed": sorted(stubbed), "stub_count": len(stubbed),
        "pointer_globals": sorted(ptr_globals),
        "pointer_arg_casts": arg_casts,
        "shadow_global_aliases": {k: {kk: vv for kk, vv in v.items() if kk != "src"}
                                  for k, v in sorted(shadow_globals.items())},
        "input_flags_bound": flags_bound,
        "call_name_refs": {"functions": len(call_name_map),
                           "renames": [{"func": k, "map": v}
                                       for k, v in sorted(call_name_map.items())][:80]},
        "pushcs_args_stripped": sum(pushcs_stripped.values()),
        "func0x_reg_args": {"enabled": bool(func0x_reg.get("enabled")),
                            "sites": len(func0x_reg.get("sites") or []),
                            "applied": func0x_reg_applied,
                            "detail": (func0x_reg.get("sites") or [])[:80],
                            "gap": func0x_reg.get("gap")},
        "in_stack_guard": {"enabled": in_stack_guard["enabled"],
                           "count": len(in_stack_guard["names"]),
                           "guarded": in_stack_guard["guarded"]},
        "live_flag_captures": live_flag_captures,
        "code_segment_stores": code_seg_rewrites,
        "code_table_relocations": code_relocs,
        "code_ptr_unresolved": code_ptr_unresolved,
        "runtime_segments": runtime_segs_stats,
        "loose_params": sorted(f["name"] for f in functions if f.get("loose")),
        "arity_padded_calls": arity_padded,
        "arity_trimmed_calls": arity_trimmed,
        "arity_recovered_calls": arity_recovered,
        "machine_recovered_calls": machine_recovered,
        "extraout_binding": extraout_binding,
        "int21_args": int21_args,
        "machine_args_filled": machine_args_filled,
        "switch_call_args": switch_args,
        "register_inputs": register_inputs,
        "stack_recovered_calls": stack_recovered,
        "mixed_stack_args": mixed_stack,
        # ARL 试错闭环: 本轮注入并实际生效的旋钮 (可追溯, 不含源码信息)
        "applied_hints": {
            "force_unloose": sorted(applied_unloose),
            "force_loose": sorted(f["name"] for f in functions
                                  if f["name"] in force_loose and f.get("loose")),
            "force_stub": sorted(force_stub & stubbed),
            "force_unstub": sorted(force_unstub - stubbed),
            "abi_override": bool(hints.get("abi_override") is not None),
            "pad_zero_calls": sorted(pad_zero_calls & {f["name"] for f in functions}),
            "zero_init_locals": bool(zero_init_locals),
            "volatile_locals": sorted(volatile_locals & {f["name"] for f in functions}),
            "structure": {"prune": bool(prune), "drop_data_funcs": bool(drop_data_funcs),
                          "entry_from_jmp": bool(entry_from_jmp),
                          "main_entry": main_entry, "prune_root": prune_root,
                          "pruned_count": len(pruned), "dropped_data_funcs": len(dropped_data)},
        },
        # 含取地址局部变量 (&local_*) 的函数: 寄存器帧写入可能被优化掉的候选集
        "frame_functions": sorted(f["name"] for f in functions
                                  if re.search(r"&\s*local_[0-9a-fA-F]+", f.get("body") or "")),
        "frame_int21": frame_rewrite,
        "frame_layout": frame_layout,
        "real_int21": ({"enabled": True, "stats": int21_rewrite,
                        "ah_values": svc.get("ah_values"),
                        "aliases": svc.get("aliases"),
                        "overrides_applied": svc.get("overrides_applied")}
                       if svc else {"enabled": False}),
        "string_xrefs": ({"sites": len(string_xrefs.get("xrefs") or []),
                          "strings_bound": string_xrefs.get("strings_bound"),
                          "by_kind": string_xrefs.get("by_kind"),
                          "functions": string_xrefs.get("functions_with_xrefs")}
                         if string_xrefs else None),
        "compiled_body_ratio": round((len(functions) - len(stubbed)) / max(1, len(functions)), 4),
        "body_lines_total": total_lines,
        "body_lines_live": total_lines - stub_lines,
        "obj": r.get("obj"), "history": history,
        "errors_tail": [e for e in r["errors"][:10]],
        "boundary": "保留控制流的可编译近似 C; 未做类型/寄存器语义还原, parity 不保证.",
    }
    # P13/G20: 机器码级 INT 21 语义恢复结果并进报告 (按 recon 符号归属, 只统计存活函数)
    # P13/G23: 影子 DGROUP 模式报告 (布局参数 + wlink map 落位证据)
    if shadow_lay is not None:
        sl = {k: v for k, v in shadow_lay.items() if k != "init_bytes"}
        sl["init_sha256"] = hashlib.sha256(shadow_lay["init_bytes"]).hexdigest()
        if shadow_build:
            sl.update({"asm_ok": shadow_build.get("asm_ok"),
                       "map": shadow_build.get("map") or {},
                       "link_ok": shadow_build.get("ok")})
            if shadow_build.get("dgroup_align"):
                sl["dgroup_align"] = shadow_build["dgroup_align"]
            if shadow_build.get("far_code"):
                sl["far_code"] = True
            if not shadow_build.get("ok"):
                sl["asm_tail"] = (shadow_build.get("asm_tail") or "")[-300:]
                sl["link_tail"] = ((shadow_build.get("link") or {}).get("tail") or "")[-300:]
        sl["code_model"] = ("medium-chunked" if chunked else "small-single")
        sl["parts"] = len(parts) if chunked else 1
        result["shadow"] = sl
    if int21_json:
        d = json.loads(Path(int21_json).read_text(encoding="utf-8"))
        live = {f["name"] for f in functions}
        fs = {}
        for fn, v in (d.get("function_summary") or {}).items():
            sym = v.get("recon_symbol") or fn
            if sym in live:
                fs[sym] = {k: v.get(k) for k in
                           ("ah_hex", "kinds", "names", "strings", "exit_codes",
                            "sites", "attribution")}
        result["dos_int21"] = {
            "source": str(int21_json),
            "sites_total": d.get("sites_total"),
            "attributed": d.get("attributed"),
            "uncovered_gap_sites": d.get("uncovered_gap"),
            "ah_set": d.get("ah_set"),
            "by_kind": d.get("by_kind"),
            "strings_resolved": d.get("strings_resolved"),
            "functions": fs,
        }
    return result


def main():
    ap = argparse.ArgumentParser(description="P9/G13 Ghidra 伪代码 → 可编译 C")
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--out", required=True, help="输出 recon.c")
    ap.add_argument("--report")
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("--seg-layout", help="seg_layout.py 产出的 segments.json (段表 → 分块)")
    ap.add_argument("--entry-from-jmp", action="store_true",
                    help="入口是 jmp 时跟随到目标 (修 G26: 不从 CS:IP 建根)")
    ap.add_argument("--prune", action="store_true", help="只保留从入口可达的调用子树 (G25)")
    ap.add_argument("--blocks-out", help="写出 blocks.json (块表 + 裁决证据)")
    ap.add_argument("--budget-lines", type=int, default=2000, help="段内单 TU 行数预算")
    ap.add_argument("--drop-data-funcs", action="store_true",
                    help="丢弃落在数据段里的假函数 (Ghidra 把字符串当指令, edit 实测 328 个)")
    ap.add_argument("--collapse-synthetic", action="store_true",
                    help="G45: 折叠数据假函数的巨型伪代码体为空桩 (入口 00 00 + 膨胀比>200, 根治 E2120)")
    ap.add_argument("--main-entry", help="main_entry.json (G29 CRT 签名锁定的 user main 作 prune 根)")
    ap.add_argument("--prune-root", help="显式指定裁剪根 (C 符号 f_xxxx 或 Ghidra 原名 FUN_xxxx)")
    ap.add_argument("--int21-json", help="int21_recover.py 产出的 JSON (G20: 并入报告 dos_int21)")
    ap.add_argument("--string-xrefs", help="string_xref.py 产出的 JSON (G22: 函数↔字符串取证)")
    ap.add_argument("--shadow-mem", action="store_true",
                    help="G23: 影子 DGROUP 内存镜像 + 自建启动桩 (small model, 无 CRT)")
    ap.add_argument("--orig-exe", help="原始 MZ 可执行文件 (shadow-mem 恢复原 DGROUP 镜像用)")
    ap.add_argument("--real-int21", action="store_true",
                    help="G27: 把 swi(0x21) 还原为真实 INT 21h asm thunk (需 --shadow-mem --orig-exe)")
    ap.add_argument("--int21-ah-map",
                    help="G27: JSON {functions:{FUN_xxx:[ah,...]}} 覆盖静态无法判定的 AH")
    args = ap.parse_args()
    rep = build(args.ghidra, args.out, args.rounds, seg_layout=args.seg_layout,
                entry_from_jmp=args.entry_from_jmp, prune=args.prune,
                blocks_out=args.blocks_out, budget_lines=args.budget_lines,
                drop_data_funcs=args.drop_data_funcs,
                collapse_synthetic=args.collapse_synthetic,
                main_entry=args.main_entry, prune_root=args.prune_root,
                int21_json=args.int21_json, string_xrefs_json=args.string_xrefs,
                shadow_mem=args.shadow_mem, orig_exe=args.orig_exe,
                real_int21=args.real_int21, int21_ah_map=args.int21_ah_map)
    print(json.dumps(rep, ensure_ascii=False, indent=2)[:4000])
    if args.report:
        Path(args.report).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
