"""P4 技能槽: 伪代码 -> 还原 C 代码生成 (DESIGN.md §5.3, M5 闭环).

输入: Ghidra 导出的 JSON (program/functions.pseudocode/int21_static/strings);
输出: 可直接交 OpenWatcom wcc -0 -ms + wlink 编译的 16 位 DOS C 源码.

设计要点:
- 证据优先: 把静态 INT21 语义 (AH/字符串) 与 Ghidra 伪代码一起喂给 LLM,
  要求输出严格保留可观测行为 (AH=09h 显示字符串, AH=4Ch 退出码);
- 试验版约束: 推测内容加「推测_」前缀, confidence <= 0.6 (由 adapter 约束);
- 降级: LLM 不可用时按静态证据生成规则版骨架 C (能编译但可能行为不全),
  保持闭环可用而不捏造成功;
- 代码净化: 去掉 markdown 代码围栏 / 前后废话, 只保留 C 源.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_adapter import LLMAdapter, LLMUnavailable  # noqa: E402


def _evidence(d: dict) -> dict:
    """从 Ghidra JSON 抽取行为等价所需的最小证据集."""
    prog = d.get("program") or {}
    int21 = []
    for c in d.get("int21_static", []):
        int21.append({k: c.get(k) for k in ("addr", "ah", "function", "dx", "string")})
    strings = [s.get("value") for s in d.get("strings", []) if s.get("value")]
    # DOS AH=09h 输出串的特征: '$' 结尾. C runtime 程序 (intdos 经库封装)
    # 静态回溯常拿不到 AH=09h, 但 Ghidra 字符串扫描能看到这些串 -> 作为候选取证.
    output_strings = [s.lstrip("!") for s in strings if s.endswith("$")]
    funcs = []
    for f in d.get("functions", []):
        funcs.append({
            "name": f.get("name"), "entry": f.get("entry"),
            "pseudocode": (f.get("pseudocode") or "")[:1500],
        })
    return {
        "program": {k: prog.get(k) for k in ("name", "load_base", "image_base") if k in prog},
        "functions": funcs, "int21_static": int21, "strings": strings[:32],
        "output_strings_dollar_terminated": output_strings[:16],
    }


def rule_skeleton(d: dict) -> str:
    """规则版还原骨架: 按静态 INT21 的 AH=09h / 4Ch 生成可编译 C.

    只在 LLM 不可用时用; 输出忠实于静态证据, 不猜测控制流.
    """
    ev = _evidence(d)
    msgs = []
    for c in ev["int21_static"]:
        if c.get("ah") == 9 and c.get("string"):
            # 前导 '!' 是 Ghidra 手动扫描把 INT 21h 操作数字节带入的 artifact
            s = str(c["string"]).lstrip("!").replace("\\", "\\\\").replace('"', '\\"')
            msgs.append((s, c.get("addr")))
    if not msgs:
        # C runtime 程序回溯不到 AH=09h -> 用 '$' 结尾串兜底
        for s in ev.get("output_strings_dollar_terminated", []):
            raw = s[:-1]  # 去掉 DOS 终止符 '$', 下面统一再加
            clean = (raw.replace("\\", "\\\\").replace('"', '\\"')
                        .replace("\r", "\\r").replace("\n", "\\n"))
            msgs.append((clean, "静态扫描 $ 串"))
    lines = [
        "/* 推测_规则骨架: 仅按静态 INT21 证据生成, 未经 LLM 推理 */",
        "#include <dos.h>",
        "",
    ]
    for i, (s, _addr) in enumerate(msgs):
        lines.append(f'static char msg{i}[] = "{s}$";')
    lines += [
        "static void print_msg(char *s) {",
        "    union REGS r;",
        "    r.h.ah = 0x09; r.x.dx = (unsigned int)s;",
        "    intdos(&r, &r);",
        "}",
        "int main(void) {",
    ]
    for i, (_s, addr) in enumerate(msgs):
        lines.append(f'    print_msg(msg{i});  /* AH=09h @ {addr} */')
    exit_codes = [c.get("dx") for c in ev["int21_static"] if c.get("ah") == 0x4C]
    lines.append(f"    return {exit_codes[0] if exit_codes and exit_codes[0] is not None else 0};"
                 "  /* AH=4Ch */")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _clean_code(text: str) -> str:
    """剥掉 markdown 围栏和围栏外废话; 保留从首个 #include/注释开始的 C 源."""
    t = (text or "").strip()
    m = re.search(r"```(?:c|cpp|C)?\s*\n(.*?)```", t, re.S)
    if m:
        t = m.group(1).strip()
    else:
        # 无围栏: 截取从第一个预处理指令或注释到末尾
        idxs = [i for i in (t.find("#include"), t.find("#define"), t.find("/*"))
                if i >= 0]
        if idxs:
            t = t[min(idxs):]
    return t.rstrip() + "\n"


def generate(d: dict, adapter: LLMAdapter | None = None,
             strict: bool = False, compile_fn=None, max_retries: int = 2) -> dict:
    """返回 {"code", "mode", "meta"}.

    strict=True 时 LLM 不可用直接抛错.
    compile_fn(code: str) -> (ok: bool, error: str) 可选: 编译校验, 失败把
    编译器错误反馈给 LLM 重试 (实测 GLM-4-Flash 首轮常出 C89 声明位置/重定义
    错误, 反馈后重试可收敛); 全部失败降级规则骨架 (不伪造成功).
    """
    ev = _evidence(d)
    # 证据清洗 (实测 GLM-4-Flash 会把这些 artifact 当真值):
    # 1) Ghidra 手动字符串扫描常把前一条 INT 21h 的 0x21 '!' 字节带进字符串,
    #    前导 '!' 是 artifact, 不是程序内容;
    # 2) int21_static 的 dx 字段是字符串偏移或 null —— 对 AH=4Ch 无意义,
    #    退出码取 al (Ghidra 未导出则 0), 不能把 76 (=0x4C 十进制) 当退出码.
    for c in ev["int21_static"]:
        if c.get("ah") == 9 and isinstance(c.get("string"), str):
            c["string"] = c["string"].lstrip("!")
        if c.get("ah") == 0x4C:
            c["exit_code"] = 0
            c["dx"] = None
    ev["strings"] = [s.lstrip("!") for s in ev["strings"]]
    skeleton = rule_skeleton(d)
    adapter = adapter or LLMAdapter("p4_recon_codegen")
    if not adapter.configured:
        if strict:
            raise LLMUnavailable("P4 槽未配置 (无 API key)")
        return {"code": skeleton, "mode": "rule",
                "meta": {"reason": "LLM 槽未配置, 降级规则骨架"}}

    prompt = (
        "你是 DOS 16 位逆向还原助手。根据 Ghidra 伪代码和静态 INT 21h 证据，"
        "生成一份行为等价的 C 源码，供 OpenWatcom (wcc -0 -ms, 16 位 DOS small model) 编译。\n"
        "硬性要求：\n"
        "1. 只输出 C 源码（可含 #include <dos.h>/<stdio.h>），不要 markdown 围栏或解释；\n"
        "2. 保留可观测行为：AH=09h 要求字符串以 '$' 结尾 —— C 字符串字面量必须"
        "显式写成 \"文本$\" (证据 string 字段不含 '$'，由你补上)，否则 int21 会"
        "越界打印到内存下一个 '$'，输出字节数错误；AH=4Ch 的退出码一致；\n"
        "3. #include <dos.h> 已提供 union REGS/FP_SEG 等定义，禁止自己重定义 union REGS；"
        "字符串输出用 union REGS r; r.h.ah=0x09; r.x.dx=(unsigned)msg; intdos(&r,&r); "
        "不要用 printf/puts —— 差分回路按 int21 AH 序列比对，AH=09h 才与原程序一致；\n"
        "4. AH=4Ch 是退出调用：退出码看 exit_code 字段 (通常为 0)，"
        "不要把 AH 值 76 (十进制) 当退出码；多个 AH=09h 按证据 addr 升序全部输出，"
        "退出调用只能出现在所有输出之后；\n"
        "5. 不确定处用注释标明「推测_」，不要编造不存在的行为；\n"
        "6. 单一 main 函数即可（多段逻辑可合并，只要可观测行为一致）。\n\n"
        "证据 JSON:\n" + json.dumps(ev, ensure_ascii=False, indent=1) + "\n"
    )
    messages = [{"role": "user", "content": prompt}]
    last_compile_err = None
    try:
        for attempt in range(max_retries + 1 if compile_fn else 1):
            out = adapter.chat(messages)
            code = _clean_code(out["content"])
            if not code or len(code) < 20:
                raise LLMUnavailable("LLM 输出为空或非 C 源码")
            if not compile_fn:
                return {"code": code, "mode": "llm", "rule_fallback": skeleton,
                        "meta": {k: out.get(k) for k in
                                 ("provider", "model", "latency_ms", "usage")}}
            ok, err = compile_fn(code)
            if ok:
                meta = {k: out.get(k) for k in
                        ("provider", "model", "latency_ms", "usage")}
                meta["compile_attempts"] = attempt + 1
                return {"code": code, "mode": "llm", "rule_fallback": skeleton,
                        "meta": meta}
            last_compile_err = str(err)[-600:]
            if attempt < max_retries:
                messages.append({"role": "assistant", "content": code})
                messages.append({"role": "user", "content":
                    f"上述代码 OpenWatcom wcc -0 -ms 编译失败，错误如下：\n{last_compile_err}\n"
                    "请输出修正后的完整 C 源码（只输出代码）。特别注意：C89 语法，"
                    "所有变量声明必须在函数/块开头，不能在执行语句之后声明 union。"})
        # 编译重试耗尽 -> 降级规则骨架 (诚实标注)
        return {"code": skeleton, "mode": "rule",
                "meta": {"reason": "LLM 代码编译失败 (重试耗尽), 降级规则骨架",
                         "compile_error": last_compile_err}}
    except LLMUnavailable as e:
        if strict:
            raise
        return {"code": skeleton, "mode": "rule", "meta": {"reason": str(e)}}
