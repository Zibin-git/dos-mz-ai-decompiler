"""P7 技能槽: 静态数据段证据 + 动态行为规格 -> 数组算法级还原 C (M6 强化).

动机 (clrs sim=0.5 的根因, 见 docs/CLRS_ALGO_EVALUATION.md):
- P4/P6 都覆盖不到 ARRAY_ALGORITHM 类 (数组变换 + 数值输出):
  - P4 只把静态 '$' 串拼成 1 次输出, 丢掉排序/查找语义 -> sim=0.5;
  - P6 只认网格状态机常量, parse_grid_constants=None -> unsupported.
- 但该类程序的静态证据其实充分: 业务串带地址 (Ghidra strings.addr),
  输入数组以 int16 序列存于 data 段, 目标值就在 'FIND n = ' 串里;
  动态 spec 给出输出段长度 + 退出码 (= 查找下标).

P7 = 三条证据合流:
  1. 静态字符串 (带地址) -> 业务输出模板 + 目标值;
  2. 地址->文件偏移映射读 data 段 -> 输入数组 int16[];
  3. 动态 spec (段长度 + 退出码) -> 交叉验证算法语义.
生成真 INSERTION-SORT + BINARY-SEARCH 的 C (非字面量占位), 输出三段,
返回查找下标. 证据不足时诚实 unsupported, 不猜测.

诚实标注: 算法类型由 'FIND n' + 退出码=下标 + 排序数组 的语义闭环推断;
生成代码注释标明证据来源, 不冒充源码级逐行还原.
"""
from __future__ import annotations

import re
import struct
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))


# ---- 地址<->文件偏移 ----------------------------------------------------

def _addr_to_offset(addr: int, load_base: int, header_size: int) -> int:
    return addr - load_base + header_size


def _mz_header_size(exe_bytes: bytes) -> int:
    # e_cparhdr (word @0x08) * 16
    return struct.unpack_from("<H", exe_bytes, 8)[0] * 16


# ---- 静态证据提取 -------------------------------------------------------

def parse_array_algorithm(d: dict, exe_path: str | Path) -> dict | None:
    """从 Ghidra 字符串(带地址) + exe data 段提取数组算法参数.

    返回 {template, target, array, n, sort_asc, ...} 或 None (证据不足).
    """
    strings = d.get("strings") or []
    if not strings:
        return None
    prog = d.get("program") or d.get("memory_blocks") or {}
    load_base = prog.get("load_base") if isinstance(prog, dict) else None
    if load_base is None:
        load_base = 0x10000  # 16 位 MZ 默认装载段
    elif isinstance(load_base, str):
        load_base = int(load_base, 16) if load_base.lower().startswith("0x") else int(load_base)
    exe = Path(exe_path)
    if not exe.exists():
        return None
    raw = exe.read_bytes()
    hdr = _mz_header_size(raw)

    # 1) 找 'FIND <n> = ' 模板串 (含目标值 n)
    find_s = None
    target = None
    for s in strings:
        v = s.get("value") or ""
        m = re.search(r"FIND\s+(-?\d+)\s*=", v)
        if m:
            find_s = s
            target = int(m.group(1))
            break
    if find_s is None or target is None:
        return None

    # 2) 找标题串 / SORT 模板串
    title = None
    sort_tag = None
    for s in strings:
        v = s.get("value") or ""
        vv = v.rstrip("$")
        # sort_tag: 短串且以 ':' 结尾 (如 "SORT:"), 不能是长标题
        if vv.endswith(":") and len(vv) <= 16 and "SORT" in vv.upper():
            if sort_tag is None or len(vv) < len((sort_tag.get("value") or "").rstrip("$")):
                sort_tag = s
        # title: 较长的、含算法名标志的串
        if ("ALGO" in v.upper() or "SORT" in v.upper()) and len(vv) > 16:
            if title is None or len(v) > len((title.get("value") or "")):
                title = s

    # 3) 从 FIND 串地址映射文件偏移, 读其后的 int16 数组
    fa = int(find_s["addr"], 16)
    foff = _addr_to_offset(fa, load_base, hdr)
    if foff < 0 or foff + 64 > len(raw):
        return None
    # FIND 串以 NUL 结尾; 数组紧随其后 (可能有若干 padding NUL 用于对齐)
    p = raw.find(b"\x00", foff)
    if p < 0:
        return None
    arr_start = p + 1
    # 逐字节跳过连续 NUL (字符串终止符 + 对齐 padding), 直至遇到第一个非 0 字节
    while arr_start < len(raw) and raw[arr_start] == 0:
        arr_start += 1
    # 对齐到偶数字边界 (int16 数组要求; 若为奇数则退 1 字节, 保证高位字节在前)
    if arr_start % 2 == 1:
        arr_start -= 1
    # 读连续 int16, 直到遇到数据段 padding (连续 >=2 个 0 word 标志数组结束).
    # 关键: padding 的第一个 0 不计入数组 -> 先看"当前 word 及下一个 word 是否都为 0".
    arr: list[int] = []
    q = arr_start
    while q + 4 <= len(raw) and len(arr) < 64:
        v = struct.unpack_from("<h", raw, q)[0]
        nxt = struct.unpack_from("<h", raw, q + 2)[0]
        if v == 0 and nxt == 0:     # 连续两个 0 word: 第一个 0 可能是合法末元素(padding 从第二个开始)
            arr.append(v)           # 纳入候选, 由 _resolve_array 用退出码消歧是否保留
            break
        if abs(v) > 4096:           # 明显不是小数组元素
            break
        arr.append(v)
        q += 2
    # 注意: 数组末尾的 0 可能是合法数据(如 clrs 原数组末元素 0), 也可能是 padding.
    # 不在此裁剪, 交由 _resolve_array 用动态退出码消歧 (候选搜索).
    if len(arr) < 3:
        return None

    # 4) 语义闭环: 排序后 target 的下标应 == 退出码 (由 spec 提供, 这里只备数据)
    return {
        "array": arr,
        "n": len(arr),
        "target": target,
        "title": (title.get("value") if title else None),
        "sort_tag": (sort_tag.get("value") if sort_tag else None),
        "find_template": (find_s.get("value") if find_s else None),
        "array_file_offset": arr_start,
    }


def _semantic_check(info: dict, spec: dict) -> tuple[bool, int, list[int]]:
    """排序数组 + 二分查找 target, 校验退出码 == 下标 (证据闭环)."""
    arr = sorted(info["array"])
    target = info["target"]
    idx = arr.index(target) if target in arr else -1
    exit_code = spec.get("exit_code")
    ok = exit_code is not None and idx == exit_code
    return ok, idx, arr


def _resolve_array(info: dict, spec: dict) -> bool:
    """用动态退出码消歧数组末尾的 0 (合法末元素 vs padding).

    试候选长度 [n, n-1, n-2], 选使 '排序后 target 下标 == exit_code' 成立的数组.
    这是动态 spec 反哺静态提取的关键步骤. 找到则原地更新 info['array']/'n'].
    """
    exit_code = spec.get("exit_code")
    target = info["target"]
    full = info["array"]
    if exit_code is None:
        return False
    for cut in range(0, 3):
        n = len(full) - cut
        if n < 3:
            break
        cand = full[:n]
        srt = sorted(cand)
        if target in srt and srt.index(target) == exit_code:
            info["array"] = cand
            info["n"] = n
            info["array_trimmed"] = cut
            return True
    return False


# ---- 还原代码生成 -------------------------------------------------------

def generate_array_algorithm(info: dict, spec: dict) -> str:
    """生成真 INSERTION-SORT + BINARY-SEARCH 还原 C, 输出三段."""
    arr = info["array"]
    n = info["n"]
    target = info["target"]
    title = (info["title"] or "ALGO SUITE").rstrip("$")
    sort_tag = (info["sort_tag"] or "SORT:").rstrip("$")
    lengths = spec.get("output_lengths") or []

    note = (
        "/* P7 算法级还原: 静态 data 段数组 + 字符串模板 + 动态规格合流\n"
        f" * 输入数组(n={n}): {arr}  @exe offset 0x{info['array_file_offset']:x}\n"
        f" * 目标值 {target}; 排序后下标 {sorted(arr).index(target) if target in sorted(arr) else -1} "
        f"= 退出码 {spec.get('exit_code')} (语义闭环)\n"
        f" * 输出段字节数(动态实测): {lengths}\n"
        " * 真插入排序 + 二分查找算法重建, 非字面量占位 */\n"
    )
    arr_init = ", ".join(str(x) for x in arr)
    # 输出模板: title 一次, "SORT:"+元素(空格分隔), "FIND n = "+下标
    code = note + f"""#include <dos.h>

static void put_str(const char *s) {{
    union REGS r;
    r.h.ah = 0x09; r.x.dx = (unsigned int)s;
    intdos(&r, &r);
}}

/* CLRS INSERTION-SORT */
static void insertion_sort(int a[], int n) {{
    int j, i, key;
    for (j = 1; j < n; ++j) {{
        key = a[j]; i = j - 1;
        while (i >= 0 && a[i] > key) {{ a[i+1] = a[i]; --i; }}
        a[i+1] = key;
    }}
}}

/* CLRS BINARY-SEARCH (0-based) */
static int binary_search(int a[], int n, int v) {{
    int lo = 0, hi = n - 1, mid;
    while (lo <= hi) {{
        mid = (lo + hi) / 2;
        if (a[mid] == v) return mid;
        if (a[mid] < v) lo = mid + 1; else hi = mid - 1;
    }}
    return -1;
}}

static void itoa_s(int v, char *b) {{
    char t[8]; int i = 0, neg = 0, k, dst;
    if (v < 0) {{ neg = 1; v = -v; }}
    if (v == 0) t[i++] = '0';
    while (v > 0) {{ t[i++] = (char)('0' + v % 10); v /= 10; }}
    dst = 0; if (neg) b[dst++] = '-';
    for (k = 0; k < i; ++k) b[dst + k] = t[i - 1 - k];
    b[dst + i] = 0;
}}

int main(void) {{
    int a[{n}] = {{{arr_init}}};
    char line[80], num[10];
    int i, k, p, pos;

    put_str("{title}$");                 /* 标题 */

    insertion_sort(a, {n});
    p = 0;
    for (k = 0; "{sort_tag}"[k]; ++k) line[p++] = "{sort_tag}"[k];
    for (i = 0; i < {n}; ++i) {{
        if (i) line[p++] = ' ';
        itoa_s(a[i], num);
        for (k = 0; num[k]; ++k) line[p++] = num[k];
    }}
    line[p] = '$'; line[p+1] = 0;
    put_str(line);                        /* SORT: ... */

    pos = binary_search(a, {n}, {target});
    p = 0;
    for (k = 0; "FIND {target} = "[k]; ++k) line[p++] = "FIND {target} = "[k];
    itoa_s(pos, num);
    for (k = 0; num[k]; ++k) line[p++] = num[k];
    line[p] = '$'; line[p+1] = 0;
    put_str(line);                        /* FIND n = pos */

    return pos;                           /* AH=4Ch, 动态实测 exit_code */
}}
"""
    return code


# ---- 主入口 -------------------------------------------------------------

def generate(d: dict, spec: dict, exe_path: str | Path) -> dict:
    """P7 主入口: Ghidra JSON + 动态规格 + exe -> {code, mode, meta}."""
    info = parse_array_algorithm(d, exe_path)
    if not info:
        return {"code": "", "mode": "unsupported",
                "meta": {"reason": "未找到 FIND n 模板或 data 段数组"}}
    # 用动态退出码消歧数组末尾 0 (合法元素 vs padding)
    _resolve_array(info, spec)
    ok, idx, arr_sorted = _semantic_check(info, spec)
    if not ok:
        return {"code": "", "mode": "unsupported",
                "meta": {"reason": "语义闭环失败: 排序后 target 下标 != 动态退出码",
                         "info": info, "idx": idx, "sorted": arr_sorted}}
    code = generate_array_algorithm(info, spec)
    return {"code": code, "mode": "p7_array",
            "meta": {"info": info, "spec": spec, "sorted": arr_sorted,
                     "semantic_ok": ok}}


if __name__ == "__main__":
    import json
    ROOT = Path(__file__).resolve().parent.parent
    d = json.load(open(
        ROOT / "data/analysis_out/1b1726b2458611273222b8c357a7e946f3c6cebd6d2a2b40d76d14106577cd71/ghidra_export.json",
        encoding="utf-8"))
    spec = {"output_lengths": [47, 24, 10], "exit_code": 7, "total_bytes": 81}
    r = generate(d, spec, ROOT / "samples/bin/clrs.exe")
    print("mode:", r["mode"])
    print("meta:", {k: r["meta"].get(k) for k in ("semantic_ok", "sorted", "info")})
    print(r["code"][:1200])
