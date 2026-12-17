"""P1 regression: user-directed dual-run probe and QAS-H feedback scoring."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "backend"), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import probe_service  # noqa: E402
import qas_h  # noqa: E402


class ProbeServiceTest(unittest.TestCase):
    def test_validate_cmdline_blocks_injection(self):
        self.assertEqual(probe_service.validate_cmdline("prog.exe > out.txt"), "prog.exe > out.txt")
        with self.assertRaises(ValueError):
            probe_service.validate_cmdline("prog.exe\nrestart")

    def test_sanitize_inputs_rejects_path_traversal(self):
        self.assertEqual(probe_service.sanitize_inputs({"IN.TXT": "abc"}), {"IN.TXT": b"abc"})
        with self.assertRaises(ValueError):
            probe_service.sanitize_inputs({"../evil": "x"})

    def test_derived_answer_reports_ground_truth(self):
        orig = {"exit_code": 2, "length": 7, "sha256": "a" * 64, "out_bytes": b"usage\r\n"}
        recon = {**orig}
        ans = probe_service._derived_answer("?", orig, recon, {"parity": True})
        self.assertIn("退出码=2", ans)
        self.assertIn("一致", ans)

    def test_run_probe_without_dosbox_uses_inprocess_dos_vm(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "orig.exe"
            exe.write_bytes(b"MZ")
            task = {"id": "t1", "status": "done", "exe_path": str(exe), "mz": {"sha256": "0" * 64}}
            vm = {"sha256": "a" * 64, "length": 5, "exit_code": 0,
                  "out_bytes": b"hello", "conf_signature": "s" * 64, "done": "exit",
                  "insn_count": 42, "low_writes": 0, "unimplemented": [], "intrs": 1}
            env = {"WORKBUDDY_DISABLE_DOSBOX": "0"}
            env.pop("WORKBUDDY_PROBE_ENGINE", None)
            with patch.dict(os.environ, env, clear=False), \
                 patch.object(probe_service.dosboxx_runner, "dosboxx_available", return_value=False), \
                 patch.object(probe_service, "_vm_run", return_value=vm):
                r = probe_service.run_probe(task, "会输出什么？")
            self.assertEqual(r["engine"], "dos_vm")
            self.assertIsNotNone(r["orig"])
            self.assertIn("内置 DOS 虚拟机", r["warning"])
            self.assertIn("退出码=0", r["answer"])
            self.assertEqual([e["id"] for e in r["evidence"]], ["P001V"])

    def test_run_probe_dosbox_failure_falls_back_to_dos_vm(self):
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "orig.exe"
            exe.write_bytes(b"MZ")
            task = {"id": "t1", "status": "done", "exe_path": str(exe), "mz": {"sha256": "0" * 64}}
            vm = {"sha256": "a" * 64, "length": 5, "exit_code": 0,
                  "out_bytes": b"hello", "conf_signature": "s" * 64, "done": "exit",
                  "insn_count": 42, "low_writes": 0, "unimplemented": [], "intrs": 1}
            env = {"WORKBUDDY_DISABLE_DOSBOX": "0"}
            env.pop("WORKBUDDY_PROBE_ENGINE", None)
            with patch.dict(os.environ, env, clear=False), \
                 patch.object(probe_service.dosboxx_runner, "dosboxx_available", return_value=True), \
                 patch.object(probe_service.rp, "run_capture",
                              side_effect=RuntimeError("blocked by sandbox")), \
                 patch.object(probe_service, "_vm_run", return_value=vm):
                r = probe_service.run_probe(task, "会输出什么？")
            self.assertEqual(r["engine"], "dos_vm")
            self.assertIn("回退", r["warning"])
            self.assertIn("退出码=0", r["answer"])
            self.assertEqual([e["id"] for e in r["evidence"]], ["P001V"])

    def test_emu_comparison_detects_divergence(self):
        a = {"sha256": "a" * 64, "length": 3, "exit_code": 0, "low_writes": 0,
             "done": "exit"}
        b = {**a, "sha256": "b" * 64, "exit_code": 1, "low_writes": 2,
             "done": "cpu_error"}
        c = probe_service._emu_comparison(a, b)
        self.assertFalse(c["parity"])
        self.assertTrue(c["checks"]["stdout_length"])
        self.assertFalse(c["checks"]["stdout_sha256"])
        self.assertFalse(c["checks"]["no_low_writes"])
        self.assertFalse(c["checks"]["no_cpu_error"])

    def test_run_probe_dual_run_with_stubbed_runner(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            exe = td_path / "orig.exe"
            exe.write_bytes(b"MZ")
            recon = td_path / "new.exe"
            recon.write_bytes(b"MZ")
            runs = []
            def fake_run(src, out, cmd, inputs, timeout):
                runs.append(Path(src).name)
                return {"out_bytes": b"hello\r\n", "sha256": "b" * 64, "length": 7,
                        "exit_code": 0, "trace_path": str(out / "trace.log"),
                        "conf_signature": "c" * 64, "stderr_tail": ""}
            task = {"id": "t2", "status": "done", "exe_path": str(exe),
                    "mz": {"sha256": "1" * 64}, "report": {"obj": str(recon)}}
            with patch.dict("os.environ", {"WORKBUDDY_WORK_DIR": td, "WORKBUDDY_DISABLE_DOSBOX": "0"}, clear=False), \
                 patch.object(probe_service.dosboxx_runner, "dosboxx_available", return_value=True), \
                 patch.object(probe_service.rp, "run_capture", side_effect=fake_run), \
                 patch.object(probe_service.rp, "check_parity",
                              return_value={"parity": True, "checks": {
                                  "stdout_bytes_equal": True, "exit_code_equal": True,
                                  "conf_identical": True}}):
                r = probe_service.run_probe(task, "传 /I 会怎样？",
                                            input_files={"IN.TXT": "x"})
            self.assertEqual(runs, ["orig.exe", "new.exe"])
            self.assertTrue(r["comparison"]["parity"])
            self.assertEqual([e["id"] for e in r["evidence"]], ["P001", "P002"])
            self.assertIn("一致", r["answer"])


class QasHTest(unittest.TestCase):
    def test_record_and_score(self):
        with tempfile.TemporaryDirectory() as td:
            store = Path(td) / "qas_h.json"
            with patch.object(qas_h, "STORE", store):
                probe = {"task_id": "t", "question": "q", "probe_id": "p1",
                         "scenario": {"cmdline": "prog.exe"}, "orig": {"sha256": "a"},
                         "recon": {"sha256": "a"}, "comparison": {"parity": True},
                         "answer": "same", "evidence": []}
                qas_h.record(probe, {"user_answer_correct": True, "experience_score": 0,
                                     "comment": "identical"})
                qas_h.record({**probe, "probe_id": "p2", "comparison": {"parity": False}},
                             {"user_answer_correct": False, "experience_score": 2,
                              "comment": "diff"})
                s = qas_h.score()
                self.assertEqual(s["records"], 2)
                self.assertEqual(s["answer_accuracy"], 0.5)
                self.assertEqual(s["behavior_match_rate"], 0.5)
                self.assertEqual(s["experience_identical_rate"], 0.5)
                self.assertEqual(s["scenario_coverage"], 1)


if __name__ == "__main__":
    unittest.main()
