"""DOS MZ AI 反编译平台 —— 后端 API (M1+M2).

流水线: 上传 -> MZ 校验 -> [静态] Ghidra headless -> [动态] DOSBox-X 插桩
        -> trace 归一化 -> 交叉验证 -> 报告 JSON
"""
from __future__ import annotations

import json
import sys
import threading
import uuid
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "emulator"))
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "skills"))

import mz_parser                       # noqa: E402
import ghidra_runner                   # noqa: E402
import dosboxx_runner                  # noqa: E402
import trace_normalizer                # noqa: E402
import cross_validator                 # noqa: E402
import probe_patcher                   # noqa: E402

DATA = Path(ROOT / "data")
UPLOADS = DATA / "uploads"
OUT = DATA / "analysis_out"
for d in (UPLOADS, OUT):
    d.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="DOS MZ AI Decompiler", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

TASKS: dict[str, dict] = {}
_LOCK = threading.Lock()


def _set(task_id: str, **kw):
    with _LOCK:
        TASKS[task_id].update(kw)


class AnalyzeReq(BaseModel):
    task_id: str
    dynamic: bool = True


class AskReq(BaseModel):
    task_id: str
    question: str


class ProbeReq(BaseModel):
    task_id: str
    question: str
    cmdline: str = "prog.exe > out.txt"
    input_files: dict[str, str] | None = None
    recon_exe: str | None = None
    timeout: int = 120
    engine: str | None = None   # auto / dosbox-x / dos_vm / emu_probe


class FeedbackReq(BaseModel):
    task_id: str
    probe: dict
    user_answer_correct: bool | None = None
    experience_score: int = 0
    comment: str = ""


def _pipeline(task_id: str, dynamic: bool):
    try:
        t = TASKS[task_id]
        exe = Path(t["exe_path"])
        out_dir = OUT / t["mz"]["sha256"]
        out_dir.mkdir(parents=True, exist_ok=True)

        # ---- 静态 ----
        _set(task_id, status="static_running", progress="Ghidra headless 分析中")
        gh_json = ghidra_runner.run_ghidra(exe, out_dir / "ghidra_export.json")
        t["static"] = json.loads(Path(gh_json).read_text(encoding="utf-8"))

        # ---- stub 探针补丁 (M4.5 地址级命中) ----
        # 失败不致命: 探针未应用时动态阶段退回行为证据链
        # 限制: C runtime 程序 (函数数 > 12) 的函数含大量栈尾声
        # (MOV SP,BP; POP DI; POP SI; POP BP), stub 搬移会破坏栈平衡挂死程序
        # (实测 snake.exe 30+ 函数). 此类程序诚实跳过探针, 只走行为证据链.
        _set(task_id, progress="stub 探针补丁中")
        probe_map = None
        dyn_exe = exe
        nfunc = len(t["static"].get("functions", []))
        if nfunc > 12:
            _set(task_id, probe_warning=
                 f"函数数 {nfunc} > 12 (C runtime 程序), 探针跳过以避免栈尾声破坏")
        else:
            try:
                probe_map = probe_patcher.apply_probe(exe, out_dir / "probe.exe",
                                                      t["static"], t["mz"])
                if probe_map.get("probe_applied"):
                    dyn_exe = out_dir / "probe.exe"
                    _set(task_id, probe_map=probe_map)
                else:
                    probe_map = None
            except Exception as pe:  # noqa: BLE001
                _set(task_id, probe_warning=f"探针补丁失败: {pe}")

        if dynamic:
            # ---- 动态 ----
            # DOSBox-X 无头 INT21 日志偶发行缺失 -> 连跑 2 次合并事件流 (M3 稳定性对策)
            _set(task_id, status="dynamic_running", progress="DOSBox-X 克隆环境插桩运行中 (2 轮)")
            runs = []
            exec_name = None
            for i in range(2):
                run = dosboxx_runner.run_traced(dyn_exe, out_dir / f"dyn_run{i+1}", timeout=180)
                exec_name = run.get("exec_name", exec_name)
                runs.append(trace_normalizer.normalize(run["log_path"]))
            trace = trace_normalizer.merge(runs)
            _set(task_id, progress="trace 归一化中")
            (out_dir / "trace_events.json").write_text(
                json.dumps({k: v for k, v in trace.items() if k != "events"},
                           ensure_ascii=False), encoding="utf-8")
            trace["events"] = trace["events"][:500]  # 入库采样, 全量留盘

            # ---- 交叉验证 ----
            _set(task_id, status="validating", progress="静态×动态交叉验证中")
            # 用 DOS 8.3 短名做窗口归因匹配 (EXEC/文件读取日志里是该短名)
            report = cross_validator.cross_validate(t["static"], trace,
                                                    exe_name=exec_name or exe.name,
                                                    probe_map=probe_map)

            # ---- LLM 技能槽 (P2 摘要 + P3 佐证推理, 试验版 GLM-4-Flash) ----
            # 失败/未配置均降级规则版, 不阻塞流水线
            _set(task_id, progress="LLM 技能槽推理中")
            report["llm"] = {}
            try:
                import p2_trace_digest
                report["llm"]["p2_trace_digest"] = p2_trace_digest.summarize(trace, report["summary"])
            except Exception as e:  # noqa: BLE001
                report["llm"]["p2_trace_digest"] = {"mode": "error", "meta": {"reason": str(e)}}
            try:
                import p3_evidence_reason
                report["llm"]["p3_evidence_reasoning"] = p3_evidence_reason.reason(report)
            except Exception as e:  # noqa: BLE001
                report["llm"]["p3_evidence_reasoning"] = {"mode": "error", "meta": {"reason": str(e)}}
        else:
            report = {"summary": {"static_functions": len(t["static"].get("functions", [])),
                                  "confirmed": None, "dynamic": False},
                      "functions": t["static"].get("functions", [])}

        (out_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2),
                                             encoding="utf-8")
        # P5 问答/RAG 证据源: static/trace/report 留在 task 内供 /api/ask 检索
        _set(task_id, trace=trace if dynamic else None, status="done",
             progress="完成", report=report)
    except Exception as e:  # noqa: BLE001
        _set(task_id, status="error", progress="", error=str(e))


@app.post("/api/upload")
async def upload(file: UploadFile = File(...)):
    data = await file.read()
    try:
        info = mz_parser.parse_mz(data)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    task_id = uuid.uuid4().hex[:12]
    exe_path = UPLOADS / f"{info['sha256'][:16]}_{file.filename}"
    exe_path.write_bytes(data)
    TASKS[task_id] = {"id": task_id, "status": "uploaded", "progress": "",
                      "filename": file.filename, "exe_path": str(exe_path),
                      "mz": info, "error": None}
    return TASKS[task_id]


@app.post("/api/analyze")
def analyze(req: AnalyzeReq):
    if req.task_id not in TASKS:
        raise HTTPException(404, "task 不存在")
    if TASKS[req.task_id].get("status") not in ("uploaded", "error", "done"):
        raise HTTPException(409, "任务正在运行")
    _set(req.task_id, status="queued", error=None)
    threading.Thread(target=_pipeline, args=(req.task_id, req.dynamic), daemon=True).start()
    return {"task_id": req.task_id, "status": "queued"}


@app.get("/api/tasks/{task_id}")
def get_task(task_id: str):
    if task_id not in TASKS:
        raise HTTPException(404, "task 不存在")
    return TASKS[task_id]


@app.post("/api/ask")
def ask(req: AskReq):
    """P5 RAG 问答: 只检索该任务的证据, 回答附证据定位 + 歧义反问卡."""
    t = TASKS.get(req.task_id)
    if not t:
        raise HTTPException(404, "task 不存在")
    if t.get("status") != "done":
        raise HTTPException(409, "任务未完成, 无分析证据可问")
    if not t.get("static"):
        raise HTTPException(400, "任务无静态分析证据")
    import p5_qa_rag
    return p5_qa_rag.answer(req.question, t["static"],
                            t.get("report"), t.get("trace"))


@app.post("/api/probe")
def probe(req: ProbeReq):
    """用户定向探针: 同条件下双跑原 exe 与 recon exe, 以原 exe 为 ground truth."""
    t = TASKS.get(req.task_id)
    if not t:
        raise HTTPException(404, "task 不存在")
    import probe_service
    try:
        return probe_service.run_probe(
            t, req.question, req.cmdline, req.input_files, req.recon_exe,
            req.timeout, req.engine)
    except (ValueError, FileNotFoundError) as e:
        raise HTTPException(400, str(e)) from e
    except Exception as e:  # noqa: BLE001
        raise HTTPException(500, f"probe 运行失败: {type(e).__name__}: {e}") from e


@app.post("/api/probe/feedback")
def probe_feedback(req: FeedbackReq):
    """把用户对一次双跑的答案/体验反馈写回 QAS-H。"""
    import qas_h
    rec = qas_h.record(req.probe, req.model_dump(exclude={"task_id", "probe"}))
    return {"record": rec, "score": qas_h.score()}


@app.get("/api/qas-h")
def qas_h_status():
    import qas_h
    return {"score": qas_h.score(), "records": qas_h.all_records()}


@app.get("/api/env")
def env_check():
    try:
        import dos_vm
        dos_vm_ok = bool(dos_vm._HAS_UC)
    except Exception:  # noqa: BLE001
        dos_vm_ok = False
    return {
        "ghidra": ghidra_runner.ghidra_available(),
        "dosboxx": dosboxx_runner.dosboxx_available(),
        "probe_engines": {"dosbox-x": dosboxx_runner.dosboxx_available(),
                          "dos_vm": dos_vm_ok},
        "ghidra_home": str(ghidra_runner._ghidra_home()),
    }
