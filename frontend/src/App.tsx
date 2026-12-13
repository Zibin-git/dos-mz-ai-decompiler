import { useCallback, useRef, useState } from "react";
import Editor from "@monaco-editor/react";

interface MzInfo {
  sha256: string;
  entry: { seg: number; ip: number };
  load_module: { size: number; entropy: number };
  relocation_count: number;
  packed_hint: boolean;
}

interface FnInfo {
  name: string;
  entry: string;
  size: number;
  pseudocode: string;
  status: string;
  hit_count: number;
  int21_notes: string[];
}

interface Task {
  id: string;
  status: string;
  progress: string;
  filename: string;
  mz?: MzInfo;
  error?: string | null;
  report?: { summary: Record<string, number | boolean | string | null | any[]>;
             functions: FnInfo[];
             llm?: Record<string, {summary?: string; conclusion?: string;
                                   mode: string; meta?: {reason?: string; model?: string}}>; };
}

interface Citation {
  id: string;
  kind: string;
  loc: string;
  text?: string;
}
interface QuestionCard {
  kind: string;
  loc: string;
  evidence_id?: string;
  question: string;
  mode: string;
}
interface AskResult {
  answer: string;
  citations: Citation[];
  mode: string;
  meta?: { model?: string; reason?: string };
  ambiguities: { kind: string; loc: string; hint?: string }[];
  cards: QuestionCard[];
}

export default function App() {
  const [task, setTask] = useState<Task | null>(null);
  const [selected, setSelected] = useState<FnInfo | null>(null);
  const [dynamic, setDynamic] = useState(true);
  const [busy, setBusy] = useState(false);
  const [question, setQuestion] = useState("");
  const [askResult, setAskResult] = useState<AskResult | null>(null);
  const [asking, setAsking] = useState(false);
  const [openEvidence, setOpenEvidence] = useState<string | null>(null);
  const pollRef = useRef<number | null>(null);

  const ask = async () => {
    if (!task || !question.trim() || asking) return;
    setAsking(true);
    try {
      const r = await fetch("/api/ask", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ task_id: task.id, question: question.trim() }),
      });
      if (!r.ok) throw new Error((await r.json()).detail ?? `HTTP ${r.status}`);
      setAskResult(await r.json());
    } catch (e) {
      setAskResult({ answer: `问答失败: ${e}`, citations: [], mode: "error",
                     ambiguities: [], cards: [] });
    } finally {
      setAsking(false);
    }
  };

  const poll = useCallback((id: string) => {
    if (pollRef.current) window.clearInterval(pollRef.current);
    pollRef.current = window.setInterval(async () => {
      const r = await fetch(`/api/tasks/${id}`);
      const t: Task = await r.json();
      setTask(t);
      if (t.status === "done" || t.status === "error") {
        window.clearInterval(pollRef.current!);
        setBusy(false);
        if (t.status === "done" && t.report?.functions?.length) setSelected(t.report.functions[0]);
      }
    }, 1000);
  }, []);

  const upload = async (file: File) => {
    setBusy(true);
    const form = new FormData();
    form.append("file", file);
    const r = await fetch("/api/upload", { method: "POST", body: form });
    if (!r.ok) {
      setBusy(false);
      alert(`MZ 校验失败: ${(await r.json()).detail}`);
      return;
    }
    const t: Task = await r.json();
    setTask(t);
    await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ task_id: t.id, dynamic }),
    });
    poll(t.id);
  };

  const statusBadge = task ? `${task.status} ${task.progress}`.trim() : "";

  return (
    <div className="app">
      <header>
        <h1>DOS MZ AI Decompiler <span className="sub">M1+M2: 静态反编译 × 克隆环境动态验证</span></h1>
      </header>

      <section className="upload-card">
        <label className="drop">
          <input type="file" accept=".exe,.com" hidden
            onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} disabled={busy} />
          {busy ? "⏳ 处理中…" : "📤 点击上传 DOS MZ exe（16 位实模式）"}
        </label>
        <label className="opt">
          <input type="checkbox" checked={dynamic} onChange={(e) => setDynamic(e.target.checked)} />
          启用克隆环境动态验证（DOSBox-X 插桩）
        </label>
      </section>

      {task?.mz && (
        <section className="mz-info">
          <b>MZ 校验通过：</b> {task.filename} · 入口 CS:IP = {task.mz.entry.seg}:{task.mz.entry.ip} ·
          装载模块 {task.mz.load_module.size}B（熵 {task.mz.load_module.entropy}）·
          重定位 {task.mz.relocation_count} 项 ·
          {task.mz.packed_hint && <span className="warn"> ⚠ 疑似加壳（高熵）</span>}
        </section>
      )}

      {task && <div className={`status ${task.status}`}>{statusBadge}{task.error ? ` — ${task.error}` : ""}</div>}

      {task?.report && (
        <section className="workspace">
          <div className="fn-list">
            <h3>函数（{task.report.summary.static_functions} 静态 / {task.report.summary.confirmed ?? 0} 地址级验证 / {task.report.summary.behavior_confirmed ?? 0} 行为级验证）</h3>
            {task.report.summary.program_load_evidence === false && (
              <div className="note">⚠ 未发现被测程序执行证据（EXEC/文件读取窗口未命中）——动态结果不可归因</div>
            )}
            {((task.report.summary.semantic_bridges ?? []) as {detail: string; confidence: number}[]).map((b, i) => (
              <div key={i} className="note">🔗 {b.detail}（置信 {b.confidence}）</div>
            ))}
            {task.report.summary.runtime_load_segment_hint && (
              <div className="note">地址映射提示: Ghidra 装载块 {task.report.summary.ghidra_image_base} ↔ 运行时段 {task.report.summary.runtime_load_segment_hint}</div>
            )}
            {task.report.functions.map((f) => (
              <div key={f.entry}
                className={`fn-item ${selected?.entry === f.entry ? "sel" : ""} st-${f.status}`}
                onClick={() => setSelected(f)}>
                <code>{f.entry}</code> {f.name}
                <span className="hits">{f.status === "confirmed" ? `✓ 执行 ${f.hit_count}`
                  : f.status === "behavior_confirmed" ? "◐ 行为验证" : "未执行"}</span>
              </div>
            ))}
          </div>
          <div className="code-panel">
            {selected && (
              <>
                <div className="code-head">
                  <b>{selected.name}</b> <code>@ {selected.entry}</code>
                  {selected.int21_notes?.map((n, i) => <span key={i} className="note">{n}</span>)}
                </div>
                <Editor language="c" theme="vs-dark" value={selected.pseudocode}
                  options={{ readOnly: true, fontSize: 13, minimap: { enabled: false } }} />
              </>
            )}
          </div>
        </section>
      )}

      {task?.report?.llm && (
        <section className="llm-panel">
          <h3>LLM 技能层（试验版：confidence ≤ 0.6，推测_ 前缀）</h3>
          {task.report.llm.p2_trace_digest && (
            <div className="llm-block">
              <b>P2 trace 摘要</b>
              <span className={`mode mode-${task.report.llm.p2_trace_digest.mode}`}>
                {task.report.llm.p2_trace_digest.mode === "llm"
                  ? `LLM·${task.report.llm.p2_trace_digest.meta?.model ?? ""}`
                  : `规则降级 (${task.report.llm.p2_trace_digest.meta?.reason ?? ""})`}
              </span>
              <p>{task.report.llm.p2_trace_digest.summary}</p>
            </div>
          )}
          {task.report.llm.p3_evidence_reasoning && (
            <div className="llm-block">
              <b>P3 佐证推理</b>
              <span className={`mode mode-${task.report.llm.p3_evidence_reasoning.mode}`}>
                {task.report.llm.p3_evidence_reasoning.mode === "llm"
                  ? `LLM·${task.report.llm.p3_evidence_reasoning.meta?.model ?? ""}`
                  : `规则降级 (${task.report.llm.p3_evidence_reasoning.meta?.reason ?? ""})`}
              </span>
              <p>{task.report.llm.p3_evidence_reasoning.conclusion}</p>
            </div>
          )}
        </section>
      )}

      {task?.status === "done" && (
        <section className="qa-panel">
          <h3>RAG 问答 · 证据定位式回答 + 歧义反问卡片</h3>
          <div className="qa-input">
            <input value={question} onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") void ask(); }}
              placeholder="例：这个程序显示了哪些字符串？分别在哪个函数？" />
            <button onClick={() => void ask()} disabled={asking || !question.trim()}>
              {asking ? "检索中…" : "提问"}
            </button>
          </div>
          {askResult && (
            <div className="qa-result">
              <div className="qa-answer">
                <span className={`mode mode-${askResult.mode}`}>
                  {askResult.mode === "llm" ? `LLM·${askResult.meta?.model ?? ""}` : askResult.mode}
                </span>
                <p>{askResult.answer}</p>
              </div>
              {askResult.citations.length > 0 && (
                <div className="qa-citations">
                  <b>证据定位</b>
                  {askResult.citations.map((c) => (
                    <div key={c.id} className="citation">
                      <button className="cite-id" onClick={() =>
                        setOpenEvidence(openEvidence === c.id ? null : c.id)}>
                        {c.id} · {c.kind} · {c.loc}
                      </button>
                      {openEvidence === c.id && c.text && (
                        <pre className="cite-text">{c.text}</pre>
                      )}
                    </div>
                  ))}
                </div>
              )}
              {askResult.cards.length > 0 && (
                <div className="qa-cards">
                  <b>反问卡片（分析发现歧义，请补充线索）</b>
                  {askResult.cards.map((c, i) => (
                    <div key={i} className="qcard">
                      <span className="qcard-kind">{c.kind}</span>
                      <span className="qcard-loc">{c.loc}</span>
                      <p>{c.question}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
