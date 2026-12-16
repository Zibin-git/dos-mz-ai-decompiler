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
/* Ghidra 的间接调用对象: code 指针指向 "返回 long 的函数" —— 若声明为 void(*)(),
 * 形如 cVar = (*pcVar)() 的取值会报 E1052 (Expression has void type), 令整段函数
 * (含 entry / INT 21 包装函数) 被降级为桩 → recon 启动即空转 (P13/G23b). */
typedef long (*code)();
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
static code __dos_swi_ptr = __dos_swi_stub;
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
                          "isThunk": f.get("isThunk")}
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


DANGLING_LABEL_RE = re.compile(r"^(\s*)(case\s+[^:]+|default)\s*:\s*$")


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


def translate_function(name: str, pc: str, smap: dict[str, str]) -> dict | None:
    m = SIG_RE.search(pc)
    if not m:
        return None
    ret = normalize(m.group("ret")).strip()
    params = normalize(m.group("params")).strip()
    body = pc[m.end() - 1:]                       # 含开头 '{'
    body = apply_symbols(normalize(body), smap)
    body = fix_stack_alias(body)
    body = fix_dangling_labels(body)
    # 局部变量声明里若出现 code *x 已由 typedef 支持
    fname = smap.get(name, name)
    # 统一 long 返回: Ghidra 的 void/指针返回常被其自身用在表达式里 (E1052),
    # 16 位下 long 可容纳近指针; 这是「可编译优先」的显式取舍, 记入 boundary.
    return {"orig": name, "name": fname, "ret": "long", "decl_ret": ret or "void",
            "params": params, "body": body, "loose": False}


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
    """
    allbody = "\n".join(f["body"] for f in functions)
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
    判据基于用法证据, 不针对具体地址, 可推广到其他样本.
    """
    body = "\n".join(f["body"] for f in functions)
    subs = set(re.findall(r"\b(g_[0-9a-fA-F]+)\s*\[", body))
    derefs = set(re.findall(r"\*\s*(g_[0-9a-fA-F]+)\b", body))
    assign_ptr = set(re.findall(r"\b(g_[0-9a-fA-F]+)\s*=\s*\(?[a-zA-Z_]\w*\s*\*\)", body))
    return (subs | derefs | assign_ptr) & set(extra_globals)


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


def pad_missing_args(functions: list[dict]) -> int:
    """Pad call sites with fewer args than the callee's declared parameters.

    Watcom register-call ABI (Ghidra `__regcall`) passes the first arguments in
    AX/BX/CX/DX.  Old-style ``long f();`` declarations used by ``mark_loose``
    drop those register assignments entirely: the caller still sets AX but the
    callee's ``param_1`` local is compiled from an unrelated register (find's
    f_0b01 used BX = format-string pointer and corrupted the code segment).
    Padding missing trailing args with 0 keeps the original prototype, so the
    first N arguments still travel in the expected registers.  We only pad;
    extra-arg mismatches are left for ``mark_loose`` to handle conservatively.
    """
    sigs: dict[str, int] = {}
    for f in functions:
        params = split_params(f.get("params", ""))
        if params:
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
            if 0 < n < need:
                new_inner = ",".join(a.strip() or "0" for a in args)
                new_inner += "," + ",".join(["0"] * (need - n))
                edits.append((m.end(), j - 1, new_inner))
                changed += 1
            i = j
        for start, end, text in reversed(edits):
            body = body[:start] + text + body[end:]
        f["body"] = body
    return changed


def emit_c(functions: list[dict], order: list[str], smap: dict[str, str],
           stubbed: set[str], main_sym: str | None, strings: list[str] | None = None,
           globals_extra: list[str] | None = None,
           ptr_globals: set[str] | None = None,
           zero_init_globals: bool = False,
           string_xrefs: dict | None = None) -> str:
    by_name = {f["name"]: f for f in functions}
    out = [PRELUDE, ""]
    # 预声明: 空参声明, 降低调用处参数个数不匹配的硬错误 (C89 无原型兼容)
    for n in order:
        f = by_name.get(n)
        if not f:
            continue
        out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else f['params']});")
    out.append("")
    # 全局数据符号 (Ghidra DAT_): 一律给 1 字节实体, 用指针强转访问
    gnames = {sym for sym in smap.values() if sym.startswith("g_")}
    gnames |= set(globals_extra or [])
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
            out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else f['params']}) {{ return 0; }}")
        else:
            out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else f['params']})")
            body = f["body"]
            if f.get("loose"):
                decls = params_as_locals(f["params"])
                if decls:
                    body = "{\n  " + "\n  ".join(decls) + "\n" + body.lstrip().lstrip("{")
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


def _proto(f: dict) -> str:
    return f"extern {f['ret']} {f['name']}({'' if f.get('loose') else f['params']});"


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
               ptr_globals: set[str] | None = None) -> list[str]:
    """大程序分片发射: 每个 TU 只定义 chunk 个函数, 其余用 extern 声明.

    groups/seg_names 给出时按二级制的段表分组, 每片打 `#pragma code_seg`
    → 一个功能块 = 一个独立 64KB 段 (P12-b); 否则退回按累计行数分片 (G24 兜底).
    """
    by_name = {f["name"]: f for f in functions}
    gnames = {sym for sym in smap.values() if sym.startswith("g_")}
    gnames |= set(globals_extra or [])
    chunks = groups if groups is not None else plan_chunks(order, functions, target_lines)
    chunks = chunks or [[]]
    parts: list[str] = []
    for idx, names in enumerate(chunks):
        out = [PRELUDE]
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
            out.append(f"{decl}{g};" if idx == 0 else f"extern {decl}{g};")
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
                out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else f['params']}) {{ return 0; }}")
            else:
                out.append(f"{f['ret']} {f['name']}({'' if f.get('loose') else f['params']})")
                body = f["body"]
                if f.get("loose"):
                    decls = params_as_locals(f["params"])
                    if decls:
                        body = "{\n  " + "\n  ".join(decls) + "\n" + body.lstrip().lstrip("{")
                out.append(body)
            out.append("")
        if idx == 0:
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


def compile_cc(c_path: Path, work: Path, timeout: int = 300, model: str = "-ms") -> dict:
    work.mkdir(parents=True, exist_ok=True)
    obj = work / (c_path.stem + ".obj")
    p = subprocess.run([str(penv.watcom_bin(tool="wcc")), "-0", model, "-zq", "-w0", "-e100",
                        "-fo=" + str(obj), str(c_path)],
                       cwd=str(work), env=wcc_env(), capture_output=True, text=True,
                       errors="replace", timeout=timeout)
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
    cmd = [str(penv.watcom_bin(tool="wcc")), "-0", "-ms", "-zq", "-w0", "-e100"]
    cmd += list(flags or [])
    cmd += ["-fo=" + str(obj), str(c_path)]
    p = subprocess.run(cmd,
                       cwd=str(work), env=wcc_env(), capture_output=True, text=True,
                       errors="replace", timeout=timeout)
    lines = (p.stdout or "") + (p.stderr or "")
    errs = []
    for line in lines.splitlines():
        m = ERR_RE.search(line)
        if m:
            errs.append({"line": int(m.group(1)), "code": m.group(2), "msg": m.group(3)[:200]})
    return {"ok": p.returncode == 0 and not errs, "returncode": p.returncode,
            "errors": errs, "obj": str(obj) if obj.exists() else None,
            "raw_tail": lines[-1500:]}


def function_ranges(c_text: str) -> dict[int, str]:
    """生成物行号 → 函数名 (按 emit 的注释标记)."""
    ranges: dict[int, str] = {}
    cur = None
    for i, line in enumerate(c_text.splitlines(), 1):
        m = re.match(r"/\* (f_[0-9a-fA-F]+|entry|main)\s+<-", line)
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
    """
    stats = {"functions": 0, "replaced": 0, "ah_set": 0, "raw": 0,
             "unmapped": []}
    ah_by_fn = svc.get("ah_by_fn") or {}
    for f in functions:
        body = f.get("body") or ""
        sites = body.count("swi(0x21)")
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

        # 形态 A: `pcVar = (code *)swi(0x21); ... (*pcVar)(args);`
        # 必须连同后续间接调用一起改掉: 只替换 swi 会让 AX 返回值被当成函数指针,
        # 编译成 `mov bx,ax; call [bx]`, 跳到 DS:AX 的随机代码 (实测重入启动桩).
        ptrs: dict[str, str] = {}

        def ptr_sub(m: "re.Match") -> str:
            name = pick()
            ptrs[m.group(1)] = name
            return "/* G27: INT21 call site */"

        body = re.sub(r"\b(\w+)\s*=\s*\(code \*\)swi\(0x21\);", ptr_sub, body)
        for var, name in ptrs.items():
            body = re.sub(rf"\(\*({re.escape(var)})\)\(([^;]*?)\);",
                          lambda m, n=name: f"{n}({m.group(2)});", body)
        # 形态 B:  Ghidra 直接产出 `swi(0x21);`
        body = re.sub(r"\bswi\(0x21\)", lambda m: pick() + "()", body)
        f["body"] = body
    return stats


def real_int21_decls(svc: dict) -> str:
    decls = [f"extern long dos_int21_{a:02x}();" for a in svc.get("ah_values") or []]
    decls.append("extern long dos_int21_raw();")
    return "\n".join(decls)


def emit_shadow_asm(lay: dict, svc: dict | None = None) -> str:
    """生成无 CRT 的启动桩汇编 (wasm): 布置 SHADOW 段 + 自建栈 + 调 entry_.

    svc 非 None 时追加 INT 21h thunk: 每个 AH 一个近过程, `mov ah,NN; int 21h; ret`.
    由 C 侧直调, 不经函数指针, 避免破坏 DS/DX/BX 的 DOS 入参寄存器。
    """
    init: bytes = lay["init_bytes"]
    tail = lay["window"] - len(init)
    lines = ["DGROUP group SHADOW", "SHADOW segment word public 'DATA'"]
    for i in range(0, len(init), 16):
        chunk = init[i:i + 16]
        lines.append("    db " + ",".join(f"0{b:02X}h" for b in chunk))
    if tail > 0:
        lines.append(f"    db {tail} dup (0)")
    lines += [
        "SHADOW ends",
        "_TEXT segment word public 'CODE'",
        "    assume cs:_TEXT, ds:DGROUP, ss:DGROUP",
        "    extrn entry_:near",
        "    public _cstart_",
        "    public _small_code_",
        "_cstart_ proc near",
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
        "    call entry_",
        "    mov ax, 4c00h",
        "    int 21h",
        "_cstart_ endp",
        "_small_code_ label byte",
        "_TEXT ends",
        "    end",
    ]
    if svc:
        thunks = []
        for ah in svc.get("ah_values") or []:
            thunks.append(f"    public dos_int21_{ah:02x}_")
            thunks.append(f"dos_int21_{ah:02x}_ proc near")
            thunks.append(f"    mov ah,{ah:02x}h")
            thunks.append("    int 21h")
            thunks.append("    ret")
            thunks.append(f"dos_int21_{ah:02x}_ endp")
        thunks.append("    public dos_int21_raw_")
        thunks.append("dos_int21_raw_ proc near")
        thunks.append("    int 21h")
        thunks.append("    ret")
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
                timeout: int = 300) -> dict:
    """无 CRT 链接: 启动桩对象排第一 → SHADOW 段固定在 DGROUP:0; 默认库只按需
    拉 __U4D 等算术助手, 不会拉 cstart ( _cstart_ 已由 asm 定义 )."""
    w = watcom_root()
    mp = work / "shadow.map"
    cmd = [str(penv.watcom_bin(w, tool="wlink")), "format", "dos",
           "libpath", str(w / "lib286" / "dos"), "libpath", str(w / "lib286"),
           "option", "start=_cstart_", "option", f"map={mp}",
           "name", str(out_exe), "file", ",".join([start_obj] + objs)]
    p = subprocess.run(cmd, cwd=str(work), env=wcc_env(), capture_output=True,
                       text=True, errors="replace", timeout=timeout)
    txt = (p.stdout or "") + (p.stderr or "")
    ok = p.returncode == 0 and out_exe.exists() and out_exe.stat().st_size > 0
    return {"ok": ok, "returncode": p.returncode,
            "map": str(mp) if mp.exists() else None, "tail": txt[-800:]}


def parse_shadow_map(map_path: str | Path) -> dict:
    """从 wlink map 抽取 SHADOW 段地址/大小 (校验它确实落在 DGROUP:0)."""
    try:
        txt = Path(map_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    info: dict = {}
    m = re.search(r"^SHADOW\s+DATA\s+DGROUP\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s+([0-9a-fA-F]{8})",
                  txt, re.M)
    if m:
        info["shadow_para"] = int(m.group(1), 16)
        info["shadow_off"] = int(m.group(2), 16)
        info["shadow_size"] = int(m.group(3), 16)
    return info


def build(ghidra_json: str, out_c: str, max_rounds: int = 10,
          seg_layout: str | None = None, entry_from_jmp: bool = False,
          prune: bool = False, blocks_out: str | None = None,
          budget_lines: int = 2000, drop_data_funcs: bool = False,
          main_entry: str | None = None, prune_root: str | None = None,
          int21_json: str | None = None, shadow_mem: bool = False,
          orig_exe: str | None = None, string_xrefs_json: str | None = None,
          real_int21: bool = False, int21_ah_map: str | None = None) -> dict:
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
    functions, skipped = [], []
    for name, info in raw.items():
        tr = translate_function(name, info["pc"], smap)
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
    arity_padded = pad_missing_args(functions)
    mark_loose(functions)
    # 被引用但 Ghidra 未导出的符号 (thunk/外部): 补桩, 保证链接闭合
    defined = {f["name"] for f in functions}
    refs = set()
    for f in functions:
        refs |= set(re.findall(r"\bf_[0-9a-fA-F]+\b", f["body"]))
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
    # P13: 指针实参→指针形参处的类型不匹配 (E1176) 用显式强转修掉, 不桩化函数.
    arg_casts = cast_pointer_args(functions)

    stubbed: set[str] = set()
    out_path = Path(out_c)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    work = out_path.parent / "build"
    history = []
    total_lines = sum(len(f["body"].splitlines()) for f in functions)
    groups = seg_names = None
    if blocks and not shadow_mem:
        groups, seg_names = plan_block_chunks(order, functions, blocks, budget_lines)
    chunked = total_lines > 40000 or groups is not None
    if shadow_mem and chunked:
        raise ValueError("--shadow-mem 仅支持单段可容纳的样本 (总行数 >40000 需先裁剪)")
    parts: list[str] = []
    part_paths: list[Path] = []
    link_info = None
    part_cache: dict[str, tuple[int, str | None, bool]] = {}
    if chunked:
        n_parts = len(groups) if groups else len(plan_chunks(order, functions))
        part_paths = [out_path.with_name(f"{out_path.stem}_p{i + 1}.c") for i in range(n_parts)]
        for rnd in range(max_rounds):
            parts = emit_parts(functions, order, smap, stubbed, main_sym,
                               string_table(export), globals_extra=extra_globals,
                               groups=groups, seg_names=seg_names,
                               ptr_globals=ptr_globals)

            if len(part_paths) != len(parts):
                part_paths = [out_path.with_name(f"{out_path.stem}_p{i + 1}.c")
                              for i in range(len(parts))]
            all_errs, bad = 0, set()
            objs = []
            for cpath, text in zip(part_paths, parts):
                cpath.write_text(text, encoding="utf-8")
                h = hash(text)
                prev = part_cache.get(str(cpath))
                if prev and prev[0] == h and prev[2] and prev[1]:
                    objs.append(prev[1])
                    continue
                r = compile_cc(cpath, work, model="-ml")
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
                link_info = link_objs(objs, work / "new.exe", work)
                if link_info["ok"]:
                    break
            if not bad:
                break
            stubbed |= bad
        ok = bool(link_info and link_info["ok"])
        obj_path = str(work / "new.exe") if ok else None
        r = {"ok": ok, "errors": [], "obj": obj_path}
    else:
        pass
    shadow_build = None
    if not chunked:
        # G23 影子模式: 不用 CRT(main/cstart), 由 asm 启动桩建好原 DGROUP 镜像后
        # 直接调 entry_; 编译加 -s 去掉 __STK 栈检查 (栈由启动桩自管).
        extra_flags = ["-s"] if shadow_mem else None
        strings = None if shadow_mem else string_table(export)
        for rnd in range(max_rounds):
            text = emit_c(functions, order, smap, stubbed, main_sym, strings,
                          globals_extra=extra_globals, ptr_globals=ptr_globals,
                          zero_init_globals=bool(shadow_mem), string_xrefs=string_xrefs)
            if svc:
                text = text.replace("#include <dos.h>",
                                    real_int21_decls(svc) + "\n#include <dos.h>", 1)
            out_path.write_text(text, encoding="utf-8")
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
        if shadow_mem and r["ok"]:
            lay = dict(shadow_lay)
            init_bytes = lay.pop("init_bytes")
            asm_res = assemble_shadow(work, emit_shadow_asm({**lay, "init_bytes": init_bytes}, svc))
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
        "loose_params": sorted(f["name"] for f in functions if f.get("loose")),
        "arity_padded_calls": arity_padded,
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
            if not shadow_build.get("ok"):
                sl["asm_tail"] = (shadow_build.get("asm_tail") or "")[-300:]
                sl["link_tail"] = ((shadow_build.get("link") or {}).get("tail") or "")[-300:]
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
                main_entry=args.main_entry, prune_root=args.prune_root,
                int21_json=args.int21_json, string_xrefs_json=args.string_xrefs,
                shadow_mem=args.shadow_mem, orig_exe=args.orig_exe,
                real_int21=args.real_int21, int21_ah_map=args.int21_ah_map)
    print(json.dumps(rep, ensure_ascii=False, indent=2)[:4000])
    if args.report:
        Path(args.report).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
