"""P1b regression: in-process DOS VM engine for real same-environment dual-run.

不依赖外部 DOSBox-X 子进程: 用 unicorn x86-16 + INT 21h 服务层执行原生 MZ 程序,
并用 DOSBox-X 采样的 ground truth (`samples/oss/*/qas_evidence.json`) 校准:
  - find.exe  hit / miss / no_args / bad_switch 四场景: out.txt 字节/SHA256/退出码全等;
  - edlin.exe edit_exit 场景 (含 `< CMDS.TXT > out.txt` 输入/输出重定向): 全等.
以及 probe_service / rerun_parity 在 DOSBox-X 不可用或被拦截时走 dos_vm 的双跑对比.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "backend"), str(ROOT / "tools"), str(ROOT / "emulator")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import dos_vm  # noqa: E402
import probe_service  # noqa: E402
import rerun_parity as rp  # noqa: E402

FIND_EXE = ROOT / "samples/oss/find/bin/find.exe"
FIND_EVIDENCE = ROOT / "samples/oss/find/qas_evidence.json"
EDLIN_EXE = ROOT / "samples/oss/edlin/bin/edlin.exe"
EDLIN_EVIDENCE = ROOT / "samples/oss/edlin/qas_evidence.json"

FIND_CASES = {
    "hit": ("prog.exe FINDME DATA.TXT > out.txt",
            {"DATA.TXT": b"FINDME hello\r\nother line\r\nFINDME again\r\n"}),
    "miss": ("prog.exe ABSENT DATA.TXT > out.txt",
             {"DATA.TXT": b"alpha\r\nbeta\r\n"}),
    "no_args": ("prog.exe > out.txt", {}),
    "bad_switch": ("prog.exe /Z x DATA.TXT > out.txt",
                   {"DATA.TXT": b"x\r\n"}),
}


def _tiny_exe(exit_code: int) -> bytes:
    """最小合法 MZ: `mov ax, 4cXX; int 21h` (无栈操作)."""
    code = b"\xb8" + bytes([exit_code & 0xFF, 0x4C]) + b"\xcd\x21"
    hdr = bytearray(0x20)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 2, 0x20 + len(code))  # e_cblp
    struct.pack_into("<H", hdr, 4, 1)                 # e_cp
    struct.pack_into("<H", hdr, 8, 2)                 # e_cparhdr = 2 para = 0x20
    # ss=sp=cs=ip=0, 无重定位
    return bytes(hdr) + code


@unittest.skipUnless(dos_vm._HAS_UC, "unicorn 未安装")
class DosVmGroundTruthTest(unittest.TestCase):
    def test_find_four_scenarios_match_dosbox_evidence(self):
        ev = json.loads(FIND_EVIDENCE.read_text(encoding="utf-8"))["runs"]
        for name, (cmd, files) in FIND_CASES.items():
            with self.subTest(scenario=name):
                r = dos_vm.run_dos(FIND_EXE, cmdline=cmd, input_files=files)
                self.assertEqual(r["done"], "exit")
                self.assertEqual(r["unimplemented"], [])
                self.assertEqual(r["low_writes"], [])
                self.assertEqual(r["exit"], ev[name]["exit_code"])
                self.assertEqual(r["out_len"], ev[name]["out_len"])
                self.assertEqual(
                    hashlib.sha256(r["out_bytes"]).hexdigest(), ev[name]["sha256"])

    def test_edlin_input_output_redirection_matches_evidence(self):
        ev = json.loads(EDLIN_EVIDENCE.read_text(encoding="utf-8"))["runs"]["edit_exit"]
        r = dos_vm.run_dos(
            EDLIN_EXE,
            cmdline="prog.exe T.TXT < CMDS.TXT > out.txt",
            input_files={"T.TXT": b"alpha\r\nbeta\r\n", "CMDS.TXT": b"e\r\n"})
        self.assertEqual(r["done"], "exit")
        self.assertEqual(r["exit"], ev["exit_code"])
        self.assertEqual(r["out_len"], ev["out_len"])
        self.assertEqual(r["out_sha256"], ev["sha256"])

    def test_redirection_modes_and_console_capture(self):
        files = {"DATA.TXT": b"FINDME hello\r\n"}
        r1 = dos_vm.run_dos(FIND_EXE, cmdline="prog.exe FINDME DATA.TXT",
                            input_files=files)
        self.assertEqual(r1["done"], "exit")
        self.assertEqual(r1["stdout_file"], None)
        self.assertEqual(r1["out_len"], 42)  # 头部 27 + 命中行 15; 无重定向时 = 控制台输出
        self.assertEqual(r1["console_out"], r1["out_bytes"])
        self.assertNotIn("OUT.TXT", r1["files"])

        r2 = dos_vm.run_dos(FIND_EXE, cmdline="prog.exe FINDME DATA.TXT > out.txt",
                            input_files=files)
        self.assertEqual(r2["stdout_file"], "OUT.TXT")
        self.assertEqual(r2["files"]["OUT.TXT"], r2["out_bytes"])
        self.assertEqual(r2["out_bytes"], r1["out_bytes"])

        # >> 追加语义: 先有 HEAD 前缀, 再把 find 输出追加到同一文件
        r3 = dos_vm.run_dos(FIND_EXE, cmdline="prog.exe FINDME DATA.TXT >> out.txt",
                            input_files={**files, "OUT.TXT": b"HEAD\r\n"})
        self.assertEqual(r3["files"]["OUT.TXT"], b"HEAD\r\n" + r1["out_bytes"])
        self.assertEqual(r3["out_bytes"], b"HEAD\r\n" + r1["out_bytes"])

    def test_dos_wild_match_semantics(self):
        cases = [
            ("DATA.TXT", "*.TXT", True),
            ("DATA.TXT", "*.*", True),
            ("OUT", "*.*", True),
            ("DATA.TXT", "DATA.???", True),
            ("DATA.TXT", "????.TXT", True),
            ("DATA.TXT", "*.DOC", False),
            ("OUT", "*.", True),
        ]
        for name, pat, want in cases:
            with self.subTest(name=name, pat=pat):
                self.assertEqual(dos_vm.dos_wild_match(name, pat), want)

    def test_parse_cmdline_redirections(self):
        p = dos_vm.parse_cmdline("prog.exe /I \"two words\" DATA.TXT < IN.TXT > out.txt")
        self.assertEqual(p["program"], "prog.exe")
        self.assertEqual(p["args_tail"], ' /I "two words" DATA.TXT')
        self.assertEqual(p["stdin_file"], "IN.TXT")
        self.assertEqual(p["stdout_file"], "OUT.TXT")
        self.assertFalse(p["append"])
        with self.assertRaises(ValueError):
            dos_vm.parse_cmdline("prog.exe a | prog.exe b")


@unittest.skipUnless(dos_vm._HAS_UC, "unicorn 未安装")
class ProbeDosVmDualRunTest(unittest.TestCase):
    def _env(self):
        return {"WORKBUDDY_DISABLE_DOSBOX": "1", "WORKBUDDY_PROBE_ENGINE": "auto"}

    def test_dual_run_real_find_parity(self):
        task = {"id": "tf", "status": "done", "exe_path": str(FIND_EXE),
                "mz": {"sha256": "0" * 64}}
        cmd, files = FIND_CASES["hit"]
        with patch.dict(os.environ, self._env(), clear=False):
            r = probe_service.run_probe(
                task, "搜 FINDME 输出什么？", cmdline=cmd,
                input_files={"DATA.TXT": files["DATA.TXT"].decode("latin-1")},
                recon_exe=str(FIND_EXE))
        self.assertEqual(r["engine"], "dos_vm")
        self.assertIsNotNone(r["comparison"])
        self.assertTrue(r["comparison"]["parity"])
        self.assertTrue(all(r["comparison"]["checks"].values()))
        self.assertIn("dos_vm", r["comparison"]["method"])
        self.assertEqual(r["orig"]["exit_code"], 0)
        self.assertEqual(r["orig"]["length"], 57)
        self.assertEqual(r["orig"]["sha256"],
                         "f0e90f3a771ae087bdf766c801c4104f7b171c1b13d5eb2291b74aa93c0ad5c6")
        self.assertIn("一致", r["answer"])
        self.assertEqual([e["id"] for e in r["evidence"]], ["P001V", "P002V"])
        self.assertIn("内置 DOS 虚拟机", r["warning"])

    def test_dual_run_detects_divergent_recon(self):
        with tempfile.TemporaryDirectory() as td:
            recon = Path(td) / "tiny.exe"
            recon.write_bytes(_tiny_exe(1))
            task = {"id": "tf2", "status": "done", "exe_path": str(FIND_EXE),
                    "mz": {"sha256": "0" * 64}}
            cmd, files = FIND_CASES["hit"]
            with patch.dict(os.environ, self._env(), clear=False):
                r = probe_service.run_probe(
                    task, "搜 FINDME 输出什么？", cmdline=cmd,
                    input_files={"DATA.TXT": files["DATA.TXT"].decode("latin-1")},
                    recon_exe=str(recon))
        self.assertEqual(r["engine"], "dos_vm")
        self.assertFalse(r["comparison"]["parity"])
        checks = r["comparison"]["checks"]
        self.assertFalse(checks["stdout_sha256"])
        self.assertFalse(checks["stdout_length"])
        self.assertFalse(checks["exit_code"])
        self.assertTrue(checks["both_completed"])
        self.assertEqual(r["recon"]["exit_code"], 1)
        self.assertIn("不一致", r["answer"])

    def test_rerun_parity_run_capture_dos_vm_and_fallback(self):
        cmd, files = FIND_CASES["miss"]
        with tempfile.TemporaryDirectory() as td:
            a = rp.run_capture(FIND_EXE, Path(td) / "a", cmd, files, timeout=10,
                               engine="dos_vm")
            b = rp.run_capture(FIND_EXE, Path(td) / "b", cmd, files, timeout=10,
                               engine="dos_vm")
            comp = rp.check_parity(a, b)
        self.assertEqual(a["engine"], "dos_vm")
        self.assertEqual(a["exit_code"], 1)
        self.assertEqual(a["sha256"],
                         "703479c6369d37e05753e8c7710da876ce2b6a35db066fdee990a846c703968f")
        self.assertTrue(comp["parity"])
        self.assertTrue(comp["checks"]["same_engine"])

        env = {"WORKBUDDY_DISABLE_DOSBOX": "0", "WORKBUDDY_PROBE_ENGINE": "auto"}
        with tempfile.TemporaryDirectory() as td, \
             patch.dict(os.environ, env, clear=False), \
             patch.object(rp.dosboxx_runner, "dosboxx_available", return_value=True), \
             patch.object(rp, "_run_capture_dosboxx",
                          side_effect=RuntimeError("blocked by sandbox")):
            r = rp.run_capture(FIND_EXE, Path(td) / "fb", cmd, files, timeout=10)
        self.assertEqual(r["engine"], "dos_vm")
        self.assertIn("blocked by sandbox", r.get("fallback_from", ""))
        self.assertEqual(r["sha256"], a["sha256"])


if __name__ == "__main__":
    unittest.main()
