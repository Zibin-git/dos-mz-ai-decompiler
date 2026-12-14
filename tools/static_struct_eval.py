#!/usr/bin/env python3
"""类 S 结构相似度评估器 —— 协议 v1.1 四指标实现.

sim_S = (stringF1 + funcRatio + dataSim + constF1) / 4   (满分 1.0, 达标 >= 0.9)

口径 (证据链可核对):
  recon 侧 = Ghidra 对 exe 的静态导出 (functions / strings / 伪代码 / memory_blocks)
  orig  侧 = 上游 C 源码 (字符串字面量 / 函数定义 / 数值常量 / 数据段 proxy)

诚实边界:
  - funcRatio 只比数量不比名字 (Ghidra 函数多无语义名 FUN_xxxx, 源码函数名有语义).
  - 提供 raw / semantic 两种 recon 函数口径: semantic 过滤 thunk 与 <16B 编译桩,
    这些编译产物不对应源码函数定义. 默认报告两者, 主判定用 semantic.
  - dataSim 的源码侧无直接等价量 (数据段是编译产物), 用「全局/静态数组字节 + 字符串
    字面量字节」作 proxy, 属近似, 报告中必须标注.

用法:
  python tools/static_struct_eval.py <ghidra_json> <src_dir> [--label NAME] [--json OUT]
"""
from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

KW_CONTROL = {"if", "for", "while", "switch", "return", "sizeof", "case",
              "do", "else", "typedef", "struct", "union", "enum"}
TYPE_WORDS = (r"(?:void|int|char|long|short|unsigned|signed|static|extern|const|"
              r"far|near|BOOL|WORD|BYTE|DWORD|PARAM|MESSAGE|WINDOW|LPSTR|LPARAM|"
              r"[A-Za-z_]\w*_t|[A-Za-z_]\w*)")


# ---------------- 源码侧提取 ----------------
def strip_comments(text: str) -> str:
    """去掉 C 注释, 保留字符串字面量 (用占位避免误删串内 // 与 /*)."""
    out = []
    i, n = 0, len(text)
    while i < n:
        if text[i] == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            out.append(text[i:j]); i = j
        elif text[i] == "'":
            j = i + 1
            while j < n:
                if text[j] == "\\": j += 2
                elif text[j] == "'": j += 1; break
                else: j += 1
            out.append(text[i:j]); i = j
        elif text.startswith("//", i):
            j = text.find("\n", i); i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2); i = n if j < 0 else j + 2
        else:
            out.append(text[i]); i += 1
    return "".join(out)


def strip_preproc(text: str) -> str:
    """把预处理指令行 (#include/#define/...) 替换为空白 (保留行号)."""
    out = []
    for line in text.splitlines(keepends=True):
        out.append("\n" if line.lstrip().startswith("#") else line)
    return "".join(out)


def extract_c_strings(text: str) -> set[str]:
    """扫描 C 字符串字面量, 处理转义; 过滤 #include 与过短串."""
    text = strip_preproc(strip_comments(text))
    out = set(); i, n = 0, len(text)
    esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\",
           '"': '"', "'": "'", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
    while i < n:
        if text[i] == '"':
            j = i + 1; buf = []
            while j < n:
                c = text[j]
                if c == "\\" and j + 1 < n:
                    buf.append(esc.get(text[j + 1], text[j + 1])); j += 2
                elif c == '"':
                    j += 1; break
                else:
                    buf.append(c); j += 1
            s = "".join(buf)
            if len(s) >= 4 and any(ch.isprintable() for ch in s):
                out.add(s)
            i = j
        else:
            i += 1
    return out


def extract_c_functions(text: str) -> set[str]:
    """提取函数定义名 (有函数体 {...}, 排除控制流关键字与函数原型)."""
    text = strip_preproc(strip_comments(text))
    names = set()
    # 行首: [static/extern/...] TYPE [*/&] NAME ( params ) 然后 { 或换行后 {
    pat = re.compile(
        r"^[ \t]*(?:(?:static|extern|far|near|const|unsigned|signed)\s+)*"
        r"[A-Za-z_]\w*\s*[\*\&]?\s*([A-Za-z_]\w*)\s*\([^;{}()]*\)\s*\r?\n?\s*\{",
        re.M)
    for m in pat.finditer(text):
        name = m.group(1)
        if name.lower() not in KW_CONTROL:
            names.add(name)
    return names


CONST_MAX = 0x0FFF  # 对称口径: 排除段/数据地址 (Ghidra 伪代码里 0x10000+ 多为地址引用, 源码无对应)


def extract_numeric_consts(text: str, max_val: int = CONST_MAX) -> set[int]:
    """提取业务立即数 (0x 十六进制 + 十进制, 限 max_val; 默认排除链接器地址)."""
    text = strip_preproc(strip_comments(text))
    out = set()
    for m in re.findall(r"0x[0-9a-fA-F]+", text):
        v = int(m, 16)
        if 0 <= v <= max_val: out.add(v)
    for m in re.findall(r"(?<![A-Za-z0-9_])\d{1,5}(?![A-Za-z0-9_])", text):
        v = int(m)
        if 0 <= v <= max_val: out.add(v)
    return out


def extract_source_identifiers(text: str) -> set[str]:
    """源码标识符证据: enum/宏/ClassDef 里的大写标识符 (DFLAT 框架把它们编进 exe 名字表).

    这些标识符在源码里是 #define/enum token, 在 exe 里以字符串常量存在 (消息分发名字表),
    若不计入 orig 侧会系统性低估 stringF1. 只收长度>=4 的 [A-Z_][A-Z0-9_]* 形式.
    """
    ids = set()
    for m in re.findall(r"\b[A-Z][A-Z0-9_]{3,}\b", text):
        ids.add(m)
    return ids


def estimate_source_data_bytes(text: str, strs: set[str]) -> int:
    """源码侧数据段 proxy: 全局/静态数组声明字节 + 字符串字面量字节."""
    text = strip_preproc(strip_comments(text))
    total = sum(len(s.encode("latin-1", "replace")) for s in strs)
    # static/global arrays: [static] TYPE NAME [N]  (近似: 忽略初值逐个赋值)
    for m in re.finditer(r"^[ \t]*(?:static\s+|const\s+|far\s+|near\s+)*"
                         r"(?:char|int|unsigned\s+char|unsigned\s+int|short|WORD|BYTE)\s+"
                         r"[A-Za-z_]\w*\s*\[\s*(\d+)\s*\]", text, re.M):
        n = int(m.group(1))
        ty = re.search(r"(char|BYTE|WORD|int|short)", m.group(0))
        unit = 1 if ty and ty.group(1) in ("char", "BYTE") else 2
        total += n * unit
    # 结构体实例 / 全局变量粗估: 每个已初始化的全局 = 2 字节下限
    return total


# ---------------- exe 侧提取 (Ghidra JSON) ----------------
def exe_strings(d: dict) -> set[str]:
    out = set()
    for s in d.get("strings", []):
        v = s.get("value") if isinstance(s, dict) else str(s)
        if isinstance(v, str) and len(v) >= 4 and any(c.isprintable() for c in v):
            out.add(v)
    return out


def exe_functions(d: dict, mode: str = "semantic") -> list[dict]:
    fs = d.get("functions", [])
    if mode == "raw":
        return fs
    # semantic: 去 thunk / 去 <16B 编译桩 / 去 caseD_ switch 跳板
    out = []
    for f in fs:
        if f.get("isThunk"): continue
        if f.get("size", 0) < 16: continue
        if f["name"].startswith("caseD_"): continue
        if f["name"].startswith("thunk_"): continue
        out.append(f)
    return out


def exe_consts(d: dict, max_val: int = CONST_MAX) -> set[int]:
    out = set()
    for f in d.get("functions", []):
        pc = f.get("pseudocode", "") or ""
        for m in re.findall(r"0x[0-9a-fA-F]+", pc):
            v = int(m, 16)
            if 0 <= v <= max_val: out.add(v)
        for m in re.findall(r"(?<![A-Za-z0-9_])\d{1,5}(?![A-Za-z0-9_])", pc):
            v = int(m)
            if 0 <= v <= max_val: out.add(v)
    return out


def exe_data_bytes(d: dict) -> int:
    """exe 侧数据段字节: 名为 DATA/CONST 且 initialized=false 的块, 或最大非代码块."""
    blocks = d.get("memory_blocks", [])
    cand = []
    for b in blocks:
        name = (b.get("name") or "").upper()
        if not b.get("initialized") and ("DATA" in name or "CONST" in name or "BSS" in name):
            cand.append(int(b["end"], 16) - int(b["start"], 16) + 1)
    if cand:
        return max(cand)
    # 回退: 取所有非 HEADER 块里 initialized=false 的最大者
    cand = [int(b["end"], 16) - int(b["start"], 16) + 1 for b in blocks
            if not b.get("initialized") and "HEADER" not in (b.get("name") or "").upper()]
    return max(cand) if cand else 0


# ---------------- 指标合成 ----------------
def f1(a: set, b: set) -> float:
    if not a and not b: return 1.0
    denom = len(a) + len(b)
    return 2 * len(a & b) / denom if denom else 0.0


def ratio(a: int, b: int) -> float:
    if a == 0 and b == 0: return 1.0
    m = max(a, b)
    return min(a, b) / m if m else 0.0


def evaluate(ghidra_json: str | Path, src_dir: str | Path,
             label: str = "", func_mode: str = "semantic") -> dict:
    d = json.loads(Path(ghidra_json).read_text(encoding="utf-8"))
    src_dir = Path(src_dir)
    cfiles = sorted(src_dir.rglob("*.c"))
    # DFLAT 等框架的函数定义大量在 .h 里, 纳入源码侧函数/常量抽取 (字符串仍只用 .c 避免头文件宏污染)
    hfiles = sorted(src_dir.rglob("*.h"))
    src_text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in cfiles)
    src_text_all = src_text + "\n" + "\n".join(
        p.read_text(encoding="utf-8", errors="replace") for p in hfiles)

    s_orig = extract_c_strings(src_text)             # 字符串字面量只用 .c (F1 分母口径)
    ids_orig = extract_source_identifiers(src_text_all)  # 标识符证据 (溯源诊断, 不进 F1 分母)
    f_orig = extract_c_functions(src_text_all)       # 函数定义含 .h
    c_orig = extract_numeric_consts(src_text_all)    # 常量含 .h
    dl_orig = estimate_source_data_bytes(src_text, s_orig)

    s_recon = exe_strings(d)
    f_recon = exe_functions(d, func_mode)
    c_recon = exe_consts(d)
    dl_recon = exe_data_bytes(d)

    stringF1 = f1(s_recon, s_orig)
    # 溯源诊断: exe 串里能在源码字面量或标识符找到出处的比例 (不作为 F1 分母)
    traceable = sum(1 for s in s_recon if s in s_orig or s in ids_orig)
    traceability = round(traceable / len(s_recon), 4) if s_recon else 1.0
    funcRatio = ratio(len(f_recon), len(f_orig))
    dataSim = ratio(dl_recon, dl_orig)
    constF1 = f1(c_recon, c_orig)
    sim_s = (stringF1 + funcRatio + dataSim + constF1) / 4

    return {
        "label": label, "func_mode": func_mode, "sim_S": round(sim_s, 4),
        "verdict": "达标" if sim_s >= 0.9 else "未达标",
        "metrics": {
            "stringF1": round(stringF1, 4), "funcRatio": round(funcRatio, 4),
            "dataSim": round(dataSim, 4), "constF1": round(constF1, 4),
        },
        "diagnostics": {
            "string_traceability": traceability,  # exe 串可溯源到源码的比例
        },
        "counts": {
            "strings": {"recon": len(s_recon), "orig": len(s_orig),
                        "intersect": len(s_recon & s_orig), "traceable": traceable},
            "functions": {"recon": len(f_recon), "orig": len(f_orig)},
            "consts": {"recon": len(c_recon), "orig": len(c_orig), "intersect": len(c_recon & c_orig)},
            "data_bytes": {"recon": dl_recon, "orig_proxy": dl_orig},
            "src_c_files": len(cfiles), "src_h_files": len(hfiles),
        },
        "evidence": {
            "strings_intersect_sample": sorted(s_recon & s_orig)[:15],
            "strings_orig_only_sample": sorted(s_orig - s_recon)[:10],
            "strings_recon_only_sample": sorted(s_recon - s_orig)[:10],
            "functions_orig_sample": sorted(f_orig)[:15],
        },
        "boundary": "类 S 结构还原度, 非行为等价; funcRatio 只比数量; dataSim 源码侧为 proxy 近似.",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ghidra_json")
    ap.add_argument("src_dir")
    ap.add_argument("--label", default="")
    ap.add_argument("--json", dest="out_json")
    args = ap.parse_args()

    results = {}
    for mode in ("raw", "semantic"):
        results[mode] = evaluate(args.ghidra_json, args.src_dir, args.label, mode)
    for mode, r in results.items():
        print(f"[{mode:8}] sim_S={r['sim_S']:.4f} {r['verdict']} | "
              f"stringF1={r['metrics']['stringF1']} funcRatio={r['metrics']['funcRatio']} "
              f"dataSim={r['metrics']['dataSim']} constF1={r['metrics']['constF1']}")
        c = r["counts"]
        print(f"         strings {c['strings']} | funcs {c['functions']} | "
              f"consts {c['consts']} | data {c['data_bytes']}")
    if args.out_json:
        Path(args.out_json).write_text(
            json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        print("wrote", args.out_json)


if __name__ == "__main__":
    main()
