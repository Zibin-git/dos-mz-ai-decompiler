"""QAS-H: human-in-the-loop differential questions and experience feedback.

Storage is intentionally outside version control (``data/qas_h.json``): it is
run-time evaluation data, not source.  Each record keeps the exact scenario,
SHA-256 of both binaries and outputs, and trace paths so the user's question is
reproducible.  The score follows the design in docs/STAGE_REVIEW.md / P1.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STORE = ROOT / "data" / "qas_h.json"
_LOCK = threading.Lock()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _load() -> list[dict]:
    if not STORE.exists():
        return []
    try:
        data = json.loads(STORE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _save(records: list[dict]) -> None:
    STORE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STORE.with_suffix(".tmp")
    tmp.write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(STORE)


def record(probe: dict, feedback: dict) -> dict:
    """Append a feedback record; returns the stored record."""
    scenario = probe.get("scenario") or {}
    rec = {
        "id": _sha(f"{probe.get('probe_id') or ''}|{time.time_ns()}")[:16],
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "task_id": probe.get("task_id"),
        "question": probe.get("question", ""),
        "probe_id": probe.get("probe_id"),
        "scenario": scenario,
        "scenario_sha256": _sha(json.dumps(scenario, ensure_ascii=False, sort_keys=True)),
        "orig": probe.get("orig"),
        "recon": probe.get("recon"),
        "comparison": probe.get("comparison"),
        "answer": probe.get("answer"),
        "evidence": probe.get("evidence", []),
        "user_answer_correct": feedback.get("user_answer_correct"),
        "experience_score": int(feedback.get("experience_score", 0) or 0),
        "comment": feedback.get("comment", ""),
    }
    with _LOCK:
        records = _load()
        records.append(rec)
        _save(records)
    return rec


def all_records() -> list[dict]:
    return _load()


def score(records: list[dict] | None = None) -> dict:
    """Score the human-in-the-loop questions collected so far."""
    rows = _load() if records is None else records
    if not rows:
        return {"records": 0, "answer_accuracy": None, "behavior_match_rate": None,
                "experience_identical_rate": None, "scenario_coverage": 0, "QAS_H": None}
    answered = [r for r in rows if r.get("user_answer_correct") is not None]
    accuracy = (sum(1 for r in answered if r["user_answer_correct"]) / len(answered)
                if answered else None)
    compared = [r for r in rows if (r.get("comparison") or {}).get("parity") is not None]
    match = (sum(1 for r in compared if r["comparison"]["parity"]) / len(compared)
             if compared else None)
    identical = sum(1 for r in rows if int(r.get("experience_score") or 0) == 0) / len(rows)
    coverage = len({r.get("scenario_sha256") for r in rows})
    parts = [v for v in (accuracy, match, identical) if v is not None]
    return {
        "records": len(rows),
        "answer_accuracy": round(accuracy, 4) if accuracy is not None else None,
        "behavior_match_rate": round(match, 4) if match is not None else None,
        "experience_identical_rate": round(identical, 4),
        "scenario_coverage": coverage,
        "QAS_H": round(sum(parts) / len(parts), 4) if parts else None,
    }
