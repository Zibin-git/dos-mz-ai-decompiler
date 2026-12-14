"""P10 工具单元测试 (无外部依赖, 标准库 unittest).

覆盖: rerun_parity / hw_trace_forensics / ctrg_extract / qa_eval 的纯函数逻辑.
运行: python -m unittest tests/test_p10_tools.py -v
"""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"), str(ROOT / "analysis")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import rerun_parity as rp          # noqa: E402
import hw_trace_forensics as hw    # noqa: E402
import ctrg_extract as ctrg        # noqa: E402
import qa_eval                     # noqa: E402


class TestRerunParity(unittest.TestCase):
    def test_first_diff(self):
        d = rp.first_diff(b"abcXYZ", b"abcQRS")
        self.assertEqual(d["offset"], 3)
        self.assertEqual(d["a_byte"], "0x58")
        self.assertEqual(d["b_byte"], "0x51")
        self.assertIsNone(rp.first_diff(b"same", b"same"))
        d2 = rp.first_diff(b"ab", b"abc")
        self.assertEqual(d2["reason"], "length differs")

    def test_exit_code_from_trace(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.log"
            p.write_text("DEBUG DOSMISC:Executing interrupt 21, ah=4c, al=0\n"
                         "DEBUG DOSMISC:Executing interrupt 21, ah=4c, al=7\n",
                         encoding="utf-8")
            self.assertEqual(rp.exit_code_from_trace(p), 7)  # 取最后一次
            p.write_text("DEBUG DOSMISC:Executing interrupt 21, ah=4c, al=0\n",
                         encoding="utf-8")
            self.assertEqual(rp.exit_code_from_trace(p), 0)

    def test_check_parity(self):
        base = {"out_bytes": b"HELLO", "sha256": rp.sha256_bytes(b"HELLO"),
                "length": 5, "exit_code": 0, "conf_signature": "sig1"}
        self.assertTrue(rp.check_parity(base, dict(base))["parity"])
        diff = dict(base, out_bytes=b"HELLX", sha256=rp.sha256_bytes(b"HELLX"))
        r = rp.check_parity(base, diff)
        self.assertFalse(r["parity"])
        self.assertEqual(r["first_diff"]["offset"], 4)


class TestHWForensics(unittest.TestCase):
    def test_scan_pseudocode(self):
        fake = {"functions": [
            {"name": "FUN_t", "pseudocode":
             "\noutp(0x3d4, 0xe);\ninp(0x60);\nif (x == 0xB800) { }"},
            {"name": "FUN_u", "pseudocode": "\noutp(port_var, val);"},
        ]}
        r = hw.scan_pseudocode(fake)
        ports = {p["port"]: p["label"] for p in r["PORT_REF"] if p["port"]}
        self.assertEqual(ports.get(0x3d4), "CRTC index")
        self.assertEqual(ports.get(0x21, None), None)
        self.assertEqual(ports.get(0x60), "8042 keyboard data")
        self.assertTrue(any(v["segment"] == "0xB800" for v in r["VRAM_REF"]))
        self.assertTrue(any(p["port"] is None and p["dir"] == "OUT"
                            for p in r["PORT_REF"]))

    def test_scan_exe_io_confidence(self):
        header = bytearray(64)
        header[0:2] = b"MZ"
        struct.pack_into("<H", header, 4, 1)       # e_cp=1
        struct.pack_into("<H", header, 10, 4)      # e_cparhdr=4 -> 64B header
        body = bytes([0xE6, 0x3D, 0xEE, 0xE4, 0x60, 0x90])
        with tempfile.TemporaryDirectory() as td:
            exe = Path(td) / "t.exe"
            exe.write_bytes(bytes(header) + body)
            e = hw.scan_exe_io(exe)
        hits = e["candidates"]
        self.assertTrue(any(h["opcode"] == "0xE6" and h["port"] == 0x3D
                            and h["confidence"] == "low" for h in hits))
        self.assertTrue(any(h["opcode"] == "0xEE" and h["confidence"] == "medium"
                            for h in hits))
        self.assertTrue(any(h["opcode"] == "0xE4" and h["port"] == 0x60
                            and h["confidence"] == "high" for h in hits))
        self.assertEqual(e["std_port_count"], 1)

    def test_port_log_and_vram_diff(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "p.log"
            log.write_text("port 3d4 OUT byte val=0xe\nport 60 IN byte val=0x5a\nnoise\n",
                           encoding="utf-8")
            pl = hw.parse_port_log(log)
            self.assertEqual(pl["verdict"], "available")
            self.assertEqual(pl["count"], 2)

            a, b = Path(td) / "a.bin", Path(td) / "b.bin"
            a.write_bytes(b"ABC" + b"\x00" * 10)
            b.write_bytes(b"AXC" + b"\x00" * 10)
            vd = hw.vram_diff(a, b)
            self.assertEqual(vd["change_count"], 1)
            self.assertEqual(vd["changes"][0]["offset"], 1)


class TestCTRG(unittest.TestCase):
    def test_extract(self):
        fake = {"functions": [
            {"name": "FUN_t", "pseudocode": """
            int f(void) {
              if (i > 10) { outp(0x3d4, 0xe); while (i < 20) { i++; } }
              if (x == 0xa000) { inp(0x60); }
              return 7;
            }"""},
        ]}
        r = ctrg.build_ctrg(ghidra_json=fake)
        self.assertGreaterEqual(r["counts"]["C"], 3)
        self.assertGreaterEqual(r["counts"]["T"], 4)
        kinds = [t["kind"] for t in r["T"]]
        for k in ("port_write", "port_read", "vram_ref", "return"):
            self.assertIn(k, kinds)
        self.assertIn("cause", [x["rel"] for x in r["R"]])

    def test_trace_results(self):
        r = ctrg.build_ctrg(trace_events=[
            {"kind": "int21", "ah": 0x09, "bytes": 47, "evidence": "E001"},
            {"kind": "int21", "ah": 0x4C, "al": 7, "evidence": "E002"},
        ])
        self.assertEqual(r["counts"]["E"], 2)
        self.assertTrue(any(e["kind"] == "exit_code" and e["code"] == 7
                            for e in r["E"]))


class TestQAS(unittest.TestCase):
    def _write_recon(self, text: str) -> Path:
        td = tempfile.mkdtemp()
        p = Path(td) / "recon.c"
        p.write_text(text, encoding="utf-8")
        return p

    def test_true_recon_scores_high(self):
        src = self._write_recon("""
        #include <dos.h>
        static void insertion_sort(int a[], int n) {
            int j, i, key;
            for (j = 1; j < n; ++j) { key=a[j]; i=j-1;
                while (i>=0 && a[i]>key) { a[i+1]=a[i]; --i; } a[i+1]=key; }
        }
        static int binary_search(int a[], int n, int v) {
            int lo=0, hi=n-1, mid;
            while (lo<=hi) { mid=(lo+hi)/2; if (a[mid]==v) return mid;
                if (a[mid]<v) lo=mid+1; else hi=mid-1; }
            return -1;
        }
        int main(void) {
            int a[10]={5,2,8,1,9,3,7,4,6,0}; int pos;
            insertion_sort(a,10);
            pos = binary_search(a,10,7);
            return pos;
        }""")
        case = qa_eval.load_clrs_case(src)
        r = case.evaluate()
        self.assertGreaterEqual(r["QAS"], 0.9)
        self.assertTrue(r["pass"])
        self.assertEqual(case.facts.get("main_return"), 7)
        self.assertEqual(case.facts["targets"], [7])
        self.assertEqual(case.counterfactual()["verdict"], "consistent")

    def test_stub_scores_low(self):
        src = self._write_recon("""
        #include <dos.h>
        static char msg[] = "CLRS ALGO SUITE$";
        int main(void) { puts(msg); return 0; }""")
        case = qa_eval.load_clrs_case(src)
        r = case.evaluate()
        self.assertLess(r["QAS"], 0.9)
        self.assertFalse(r["pass"])
        self.assertEqual(case.counterfactual()["verdict"], "inconsistent")


if __name__ == "__main__":
    unittest.main(verbosity=2)
