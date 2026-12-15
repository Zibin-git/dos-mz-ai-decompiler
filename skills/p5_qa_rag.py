"""P5 技能槽: RAG 问答 + 反问卡片 (DESIGN.md §P4, M4 收尾).

回答必须附证据定位 (函数地址/字节偏移/trace 事件), 这是逆向分析师的交付规范;
答案里每条实质结论都挂一个 evidence_id, 前端可点击回溯原文.

两层实现:
- 证据库: 把 Ghidra 静态 JSON + trace 事件 + 交叉验证报告切成小 chunk,
  纯 Python 关键词检索 (BM25-lite, 无向量库依赖), 可移植;
- 反问调度: 基于确定性规则检测歧义 (推测_ 命名 / INT21 静态动态不一致 /
  未解析间接调用 / 输出字节长度失配), LLM 只负责把歧义点写成自然语言问题卡.

LLM 不可用 -> 回答降级为证据摘录 + 反问卡降级为模板问题, 不阻塞.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from llm_adapter import LLMAdapter, LLMUnavailable  # noqa: E402


# ---- 证据库 ----

def build_evidence(static: dict, report: dict | None = None,
                   trace: dict | None = None) -> list[dict]:
    """切 chunk 成可检索证据条目. 每条 {id, kind, text, loc}."""
    ev: list[dict] = []

    def add(kind: str, text: str, loc: str):
        if text and str(text).strip():
            ev.append({"id": f"E{len(ev)+1:03d}", "kind": kind,
                       "text": str(text).strip()[:1200], "loc": loc})

    prog = static.get("program") or {}
    add("meta", f"程序 {prog.get('name')} 装载基址 {prog.get('load_base')}, "
        f"内存块 {json.dumps(static.get('memory_blocks') or [], ensure_ascii=False)}",
        "program")
    for f in static.get("functions") or []:
        pseudo = (f.get("pseudocode") or "").strip()
        add("pseudocode", f"函数 {f.get('name')} @{f.get('entry')} "
            f"(size={f.get('size')}, thunk={f.get('isThunk')}):\n{pseudo}",
            f"function {f.get('name')} @{f.get('entry')}")
        probe = f.get("probe") or {}
        if probe:
            add("bytes", f"{f.get('name')} 入口字节 {probe.get('bytes')} "
                f"长度 {probe.get('lens')} 助记符 {probe.get('mnems')}",
                f"function {f.get('name')} @{f.get('entry')}")
    def clean_string(s) -> str:
        # Ghidra 手动扫描会把 INT 21h 操作数字节 0x21 '!' 带进字符串开头
        return str(s or "").lstrip("!")

    for s in static.get("strings") or []:
        add("string", f"字符串 @{s.get('addr')}: {clean_string(s.get('value'))}",
            f"data {s.get('addr')}")
    for c in static.get("int21_static") or []:
        ah = c.get("ah")
        # 合并证据: AH=09h 的字符串与调用它的函数放在同一条, 避免 RAG 召回
        # 字符串时丢掉函数归属 (实测 LLM 因此误答「证据不足」)
        extra = (f" 显示字符串「{clean_string(c.get('string'))}」"
                 if ah == 9 and c.get("string") else "")
        add("int21", f"静态 INT 21h AH={ah} @{c.get('addr')} "
            f"function={c.get('function')} dx={c.get('dx')}{extra}",
            f"code {c.get('addr')}")
    if trace:
        events = trace.get("events") or []
        # 事件编号 = 原索引, 供回答引用
        for i, e in enumerate(events[:400]):
            if e.get("kind") in ("int21", "exec", "con_write", "exit"):
                add("trace", f"trace#{i}: {json.dumps(e, ensure_ascii=False)}",
                    f"trace event #{i}")
    if report:
        s = report.get("summary") or {}
        add("report", "交叉验证结论: " + json.dumps(s, ensure_ascii=False), "report.summary")
        bridges = s.get("semantic_bridges") or report.get("semantic_bridges") or []
        for b in bridges[:20]:
            add("bridge", "语义桥: " + json.dumps(b, ensure_ascii=False), "report.bridges")
        for f in report.get("functions") or []:
            if f.get("confidence") is not None or f.get("status"):
                add("verdict", f"函数 {f.get('name')} 状态={f.get('status')} "
                    f"置信度={f.get('confidence')}", f"report {f.get('name')}")
    return ev


def _tokens(text: str) -> list[str]:
    # 中英混合: 英文/数字词 + 单个汉字
    return re.findall(r"[a-zA-Z_]\w*|\d+|[\u4e00-\u9fff]", text.lower())


def retrieve(question: str, evidence: list[dict], top_k: int = 10) -> list[dict]:
    """BM25-lite 检索: idf + 词频饱和, 返回带 score 的 top-k."""
    q = _tokens(question)
    if not q or not evidence:
        return []
    docs = [_tokens(e["text"] + " " + e.get("loc", "")) for e in evidence]
    n = len(docs)
    df = Counter(t for d in docs for t in set(d))
    idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
    scored = []
    ql = question.lower()
    for e, d in zip(evidence, docs):
        tf = Counter(d)
        score = sum(idf.get(t, 0) * (tf[t] * 2.2) / (tf[t] + 1.2) for t in q if t in tf)
        # 宽松兜底: 用户用简称 (func_b / entry / 0x10040) 提问时,
        # BM25 词形不匹配 (FUN_1004_0000 vs func_b), 用文本包含补分.
        hay = (e["text"] + " " + e.get("loc", "")).lower()
        for hint in re.findall(r"[a-z_]\w*|0x[0-9a-f]+", ql):
            if len(hint) >= 3 and hint in hay:
                score += 1.5
        if score > 0:
            scored.append({**e, "score": round(score, 3)})
    scored.sort(key=lambda x: -x["score"])
    return scored[:top_k]


# ---- 反问卡片 ----

def detect_ambiguities(static: dict, report: dict | None = None) -> list[dict]:
    """确定性歧义检测 (不依赖 LLM). 返回 {kind, evidence_id, hint}."""
    out: list[dict] = []
    report = report or {}
    for f in static.get("functions") or []:
        name = str(f.get("name") or "")
        pseudo = str(f.get("pseudocode") or "")
        if name.startswith("推测_") or "推测_" in pseudo:
            out.append({"kind": "speculative_name", "loc": f"function {name} @{f.get('entry')}",
                        "hint": f"函数名/伪代码含「推测_」标记: {name}"})
        if re.search(r"\bcall\s+(ax|bx|cx|dx|si|di)\b", pseudo, re.I):
            out.append({"kind": "indirect_call", "loc": f"function {name} @{f.get('entry')}",
                        "hint": f"{name} 含未解析的寄存器间接调用"})
    ahs_static = {c.get("ah") for c in static.get("int21_static") or []}
    s = report.get("summary") or {}
    ahs_dyn = set(s.get("program_int21_ahs") or s.get("static_int21_ahs") or [])
    if ahs_static and ahs_dyn and ahs_static != ahs_dyn:
        out.append({"kind": "static_dynamic_mismatch", "loc": "report.summary",
                    "hint": f"静态 AH={sorted(ahs_static)} 与动态 AH={sorted(ahs_dyn)} 不一致"})
    bridges = s.get("semantic_bridges") or []
    for b in bridges:
        if isinstance(b, dict) and b.get("verified") is False:
            out.append({"kind": "bridge_unverified", "loc": "report.bridges",
                        "hint": f"语义桥未验证: {str(b)[:120]}"})
    if out:
        # 挂证据 id (build_evidence 顺序稳定: 先函数/伪代码, 后 report/bridge)
        ids = [e["id"] for e in build_evidence(static, report)]
        for i, a in enumerate(out):
            a["evidence_id"] = ids[min(i, len(ids) - 1)] if ids else None
    return out


def question_cards(ambiguities: list[dict], adapter: LLMAdapter | None = None) -> list[dict]:
    """把歧义点转成用户可回答的问题卡片. LLM 失败 -> 模板问题."""
    adapter = adapter or LLMAdapter("p5_question_cards")
    cards = []
    for a in ambiguities[:6]:
        tpl = {
            "speculative_name": "这个函数的实际用途是什么？如果能提供原始源码或调用方线索，可以帮助确认命名。",
            "indirect_call": "这个间接调用的目标是什么？是否有对应的库函数或导出表？",
            "static_dynamic_mismatch": "静态分析与实际运行的功能号不一致，这段程序是否有条件分支或 self-modifying 代码？",
            "bridge_unverified": "这条字符串/功能号对应关系是否正确？能否确认该字符串的实际用途？",
        }.get(a["kind"], "请补充关于这个歧义点的线索。")
        card = {"kind": a["kind"], "loc": a["loc"],
                "evidence_id": a.get("evidence_id"), "question": tpl, "mode": "template"}
        if adapter.configured:
            prompt = (
                "你是 DOS 逆向分析助手。根据下面的歧义点，写一个简短、具体、"
                "用户能直接回答的澄清问题（不超过 2 句），不要解释、不要加前缀：\n"
                + json.dumps(a, ensure_ascii=False)
            )
            try:
                out = adapter.chat([{"role": "user", "content": prompt}])
                q = out.get("content", "").strip().strip('"')
                if q:
                    card.update(question=q, mode="llm", meta={"model": out.get("model")})
            except LLMUnavailable:
                pass
        cards.append(card)
    return cards


# ---- 问答 ----

def answer(question: str, static: dict, report: dict | None = None,
           trace: dict | None = None, adapter: LLMAdapter | None = None) -> dict:
    """返回 {answer, citations:[{id,kind,loc,text}], mode, ambiguities, cards}."""
    ev = build_evidence(static, report, trace)
    hits = retrieve(question, ev)
    if not hits:
        return {"answer": "证据库中没有与问题相关的内容。", "citations": [],
                "mode": "empty", "ambiguities": [], "cards": []}
    context = "\n\n".join(
        f"[{h['id']}] ({h['kind']}, {h['loc']}) {h['text']}" for h in hits)
    adapter = adapter or LLMAdapter("p5_qa")
    if not adapter.configured:
        return {"answer": "相关证据摘录（LLM 未配置）：\n" + context,
                "citations": [{"id": h["id"], "kind": h["kind"], "loc": h["loc"]}
                              for h in hits],
                "mode": "rule", "ambiguities": [], "cards": []}
    prompt = (
        "你是 DOS 16 位逆向分析师。回答用户问题，严格遵守：\n"
        "1. 只使用下面证据库内容，不引入外部知识；\n"
        "2. 每个实质结论后用 [E编号] 标注出处，多处引用写成 [E001][E002] "
        "(每个编号各自一对独立方括号，不要用逗号连写)；\n"
        "3. 证据不足时明确说「证据不足」，不要猜测；\n"
        "4. 用中文，不超过 8 句。\n\n"
        f"问题: {question}\n\n证据库:\n{context}\n"
    )
    try:
        out = adapter.chat([{"role": "user", "content": prompt}])
        text = out.get("content", "").strip()
        # 只保留实际被引用的证据. 宽松匹配 E008 —— LLM 常写成
        # [E008, E006] (逗号连写) 而非 [E008][E006], 严格方括号正则会漏掉.
        cited = set(re.findall(r"E\d+", text))
        used = [h for h in hits if h["id"] in cited]
        amb = detect_ambiguities(static, report)
        return {
            "answer": text, "citations": [{"id": h["id"], "kind": h["kind"],
                                           "loc": h["loc"], "text": h["text"][:300]}
                                          for h in used],
            "mode": "llm",
            "meta": {k: out.get(k) for k in ("provider", "model", "latency_ms")},
            "ambiguities": amb, "cards": question_cards(amb, adapter),
        }
    except LLMUnavailable:
        return {"answer": "相关证据摘录（LLM 不可用）：\n" + context,
                "citations": [{"id": h["id"], "kind": h["kind"], "loc": h["loc"]}
                              for h in hits],
                "mode": "rule", "ambiguities": [], "cards": []}
