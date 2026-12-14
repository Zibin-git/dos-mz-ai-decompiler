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
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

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
typedef void (*code)();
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
/* Ghidra 软中断内建: 仅保留可编译性, 真实中断号/寄存器语义未还原 (P9-L4 待补) */
static int swi() { return 0; }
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
    return pc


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
    text = re.sub(r"\b(?:thunk_)?(FUN|DAT|LAB|UNK|PTR)_[0-9a-fA-F]+_([0-9a-fA-F]+)_?\b", _sub, text)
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


def translate_function(name: str, pc: str, smap: dict[str, str]) -> dict | None:
    m = SIG_RE.search(pc)
    if not m:
        return None
    ret = normalize(m.group("ret")).strip()
    params = normalize(m.group("params")).strip()
    body = pc[m.end() - 1:]                       # 含开头 '{'
    body = apply_symbols(normalize(body), smap)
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


def emit_c(functions: list[dict], order: list[str], smap: dict[str, str],
           stubbed: set[str], main_sym: str | None, strings: list[str] | None = None,
           globals_extra: list[str] | None = None) -> str:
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
    for sym in sorted(gnames):
        out.append(f"unsigned char {sym};")
    if strings:
        out.append("/* 字符串常量表: 从 exe 字符串区恢复 (xref 未绑定) */")
        out.extend(strings)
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
    if main_sym:
        ret = by_name.get(main_sym, {}).get("ret", "void")
        if ret.strip() == "void":
            out.append(f"int main(void) {{ {by_name[main_sym]['name']}(); return 0; }}")
        else:
            out.append(f"int main(void) {{ return (int){by_name[main_sym]['name']}(); }}")
    else:
        out.append("int main(void) { return 0; }")
    return "\n".join(out) + "\n"


def _proto(f: dict) -> str:
    return f"extern {f['ret']} {f['name']}({'' if f.get('loose') else f['params']});"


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
               target_lines: int = 2000) -> list[str]:
    """大程序分片发射: 每个 TU 只定义 chunk 个函数, 其余用 extern 声明.

    原因: small 模型单代码段上限 64KB, edit 20 万行必然 "segment too large" (G24).
    """
    by_name = {f["name"]: f for f in functions}
    gnames = {sym for sym in smap.values() if sym.startswith("g_")}
    gnames |= set(globals_extra or [])
    chunks = plan_chunks(order, functions, target_lines) or [[]]
    parts = []
    for idx, names in enumerate(chunks):
        out = [PRELUDE, f"/* ---- part {idx + 1}/{len(chunks)} ---- */"]
        for n in order:
            f = by_name.get(n)
            if f:
                out.append(_proto(f))
        if idx == 0:
            for g in sorted(gnames):
                out.append(f"unsigned char {g};")
        else:
            for g in sorted(gnames):
                out.append(f"extern unsigned char {g};")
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
                out.append(f"int main(void) {{ {by_name[main_sym]['name']}(); return 0; }}")
            else:
                out.append("int main(void) { return 0; }")
            out.append("")
        parts.append("\n".join(out) + "\n")
    return parts


def compile_cc(c_path: Path, work: Path, timeout: int = 300, model: str = "-ms") -> dict:
    work.mkdir(parents=True, exist_ok=True)
    obj = work / (c_path.stem + ".obj")
    p = subprocess.run(["D:/WATCOM/binnt/wcc.exe", "-0", model, "-zq", "-w0", "-e100",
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


def link_objs(objs: list[str], out_exe: Path, work: Path, timeout: int = 300,
              retries: int = 6) -> dict:
    """链接; 若存在 undefined reference, 自动补桩后重试 (Ghidra 内建助手等)."""
    extra_c = work / "recon_linkstub.c"
    extra_obj = None
    tail = ""
    for _ in range(retries + 1):
        cmd_objs = objs + ([str(extra_obj)] if extra_obj else [])
        res = _link_once(cmd_objs, out_exe, work, timeout)
        tail = res.pop("tail", "")
        if res["ok"]:
            return {**res, "tail": tail[-800:]}
        undef = sorted(set(UNDEF_RE.findall(tail)))
        undef = [u for u in undef if not u.startswith("__") or u == "__STK"]
        if not undef:
            return {**res, "tail": tail[-1200:]}
        body = [PRELUDE, "/* 链接期自动补桩: Ghidra 内建/未导出助手 */"]
        for u in undef:
            body.append(f"long {u}();")
        body.append("")
        for u in undef:
            body.append(f"long {u}() {{ return 0; }}")
        extra_c.write_text("\n".join(body) + "\n", encoding="utf-8")
        r = compile_cc(extra_c, work)
        if not r["obj"]:
            return {**res, "tail": (tail + "\n[stub compile failed] " + str(r["errors"][:2]))[-1500:]}
        extra_obj = r["obj"]
    return {"ok": False, "returncode": -1, "tail": tail[-1200:]}


def _link_once(objs: list[str], out_exe: Path, work: Path, timeout: int) -> dict:
    # wlink 的 file 列表用逗号分隔; 一次传多个裸参数会 E3033
    cmd = ["D:/WATCOM/binnt/wlink.exe", "format", "dos",
           "libpath", "D:/WATCOM/lib286/dos", "libpath", "D:/WATCOM/lib286",
           "option", "stack=8192", "name", str(out_exe), "file", ",".join(objs)]
    p = subprocess.run(cmd, cwd=str(work), env=wcc_env(), capture_output=True,
                       text=True, errors="replace", timeout=timeout)
    txt = (p.stdout or "") + (p.stderr or "")
    return {"ok": p.returncode == 0 and out_exe.exists() and out_exe.stat().st_size > 0,
            "returncode": p.returncode, "tail": txt[-6000:]}


# ---------------------------------------------------------------- L6 编译闭环
def wcc_env() -> dict:
    env = dict(os.environ)
    env.setdefault("WATCOM", "D:/WATCOM")
    env["INCLUDE"] = env.get("INCLUDE") or "D:/WATCOM/h"
    env["PATH"] = f"D:/WATCOM/binnt;{env.get('PATH', '')}"
    return env


ERR_RE = re.compile(r"\((\d+)\):\s*(?:Error|Fatal)!?\s*(\w+\d+):?\s*(.*)")


def compile_c(c_path: Path, work: Path, timeout: int = 180) -> dict:
    work.mkdir(parents=True, exist_ok=True)
    obj = work / (c_path.stem + ".obj")
    p = subprocess.run(["D:/WATCOM/binnt/wcc.exe", "-0", "-ms", "-zq", "-w0", "-e100", "-fo=" + str(obj), str(c_path)],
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


def build(ghidra_json: str, out_c: str, max_rounds: int = 10) -> dict:
    export = json.loads(Path(ghidra_json).read_text(encoding="utf-8"))
    raw = split_functions(export)
    smap = symbol_map(export.get("functions", []))
    functions, skipped = [], []
    for name, info in raw.items():
        tr = translate_function(name, info["pc"], smap)
        if tr is None:
            skipped.append({"orig": name, "why": "no signature match / thunk"})
        else:
            functions.append(tr)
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

    order = call_graph({f["name"]: f["body"] for f in functions})
    # main 入口: 优先 entry
    main_sym = "entry" if any(f["orig"] == "entry" for f in functions) else None

    stubbed: set[str] = set()
    out_path = Path(out_c)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    work = out_path.parent / "build"
    history = []
    total_lines = sum(len(f["body"].splitlines()) for f in functions)
    chunked = total_lines > 40000
    parts: list[str] = []
    part_paths: list[Path] = []
    link_info = None
    part_cache: dict[str, tuple[int, str | None, bool]] = {}
    if chunked:
        n_parts = len(plan_chunks(order, functions))
        part_paths = [out_path.with_name(f"{out_path.stem}_p{i + 1}.c") for i in range(n_parts)]
        for rnd in range(max_rounds):
            parts = emit_parts(functions, order, smap, stubbed, main_sym,
                               string_table(export), globals_extra=extra_globals)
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
    if not chunked:
        for rnd in range(max_rounds):
            text = emit_c(functions, order, smap, stubbed, main_sym, string_table(export),
                          globals_extra=extra_globals)
            out_path.write_text(text, encoding="utf-8")
            r = compile_c(out_path, work)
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
    # 统计
    stub_lines = sum(len(next(f["body"] for f in functions if f["name"] == s).splitlines())
                     for s in stubbed if any(f["name"] == s for f in functions))
    live = [f for f in functions if f["name"] not in stubbed]
    return {
        "ghidra": str(ghidra_json), "recon_c": str(out_path),
        "functions_total": len(export.get("functions", [])),
        "functions_translated": len(functions), "skipped": len(skipped),
        "compile_ok": r["ok"], "compile_rounds": len(history),
        "chunked": chunked, "parts": len(parts) if chunked else 1,
        "link": link_info,
        "stubbed": sorted(stubbed), "stub_count": len(stubbed),
        "loose_params": sorted(f["name"] for f in functions if f.get("loose")),
        "compiled_body_ratio": round((len(functions) - len(stubbed)) / max(1, len(functions)), 4),
        "body_lines_total": total_lines,
        "body_lines_live": total_lines - stub_lines,
        "obj": r.get("obj"), "history": history,
        "errors_tail": [e for e in r["errors"][:10]],
        "boundary": "保留控制流的可编译近似 C; 未做类型/寄存器语义还原, parity 不保证.",
    }


def main():
    ap = argparse.ArgumentParser(description="P9/G13 Ghidra 伪代码 → 可编译 C")
    ap.add_argument("--ghidra", required=True)
    ap.add_argument("--out", required=True, help="输出 recon.c")
    ap.add_argument("--report")
    ap.add_argument("--rounds", type=int, default=10)
    args = ap.parse_args()
    rep = build(args.ghidra, args.out, args.rounds)
    print(json.dumps(rep, ensure_ascii=False, indent=2)[:4000])
    if args.report:
        Path(args.report).write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
