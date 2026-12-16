"""P13 G23 影子 DGROUP 内存镜像 (shadow-mem) 测试.

背景 (docs/WORK_PLAN.md §9.4):
  旧 large-model recon 把 Ghidra 伪代码里的绝对偏移常量当 far 指针, 编译成
  `mov ds,0; mov [bx],...` → 启动 BSS 清零 (0x27a7 B @0x364) 直接写段 0 的
  DOS 低区, DOSBox-X 报 Illegal Unhandled Interrupt 21 并卡死 INT 6.
  影子模式用 small model + 无 CRT 启动桩 + DGROUP:0 的 SHADOW 段复刻原程序
  数据段镜像, 栈顶取原 MZ 头 SS:SP 换算到 DGROUP 的偏移.
"""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for _p in (str(ROOT / "tools"),):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import p9_generate as pg  # noqa: E402
import emu_probe  # noqa: E402


def make_mz(init_bytes: bytes, *, dseg_para: int = 0x2BA, ss: int = 0x56B,
            sp: int = 0x800, code_len: int = 0x100) -> bytes:
    """构造最小 MZ: [header 0x30][code+padding 到 dseg][init_bytes]."""
    hdr = 0x30
    image = bytearray(code_len)
    # 填充到 dseg 段边界
    target = dseg_para * 16
    if len(image) > target:
        raise ValueError("code_len 过大")
    image += bytes(target - len(image))
    image += init_bytes
    total = hdr + len(image)
    cp = (total + 511) // 512
    cblp = total - (cp - 1) * 512
    fields = [0x5A4D, cblp, cp, 0, hdr // 16, 0x100, 0xFFFF, ss, sp,
              0, 0, 0, 0x20, 0]
    return struct.pack("<14H", *fields) + bytes(hdr - 28) + bytes(image)


def fake_export(dseg: int, init_len: int, total: int) -> dict:
    """按 Ghidra export 的 memory_blocks 形状构造块表 (base 0x10000)."""
    blocks = [
        {"name": "CODE_0", "start": hex(0x10000), "end": hex(0x10000 + dseg - 1),
         "initialized": True},
        {"name": "CODE_1", "start": hex(0x10000 + dseg),
         "end": hex(0x10000 + dseg + init_len - 1), "initialized": True},
        {"name": "DATA", "start": hex(0x10000 + dseg + init_len),
         "end": hex(0x10000 + total - 1), "initialized": False},
        {"name": "HEADER", "start": "0x0", "end": "0x2f", "initialized": True},
    ]
    return {"memory_blocks": blocks}


class ShadowLayoutTest(unittest.TestCase):
    def test_synthetic_layout(self):
        init = bytes(range(0x40))
        dseg_para = 0x2BA
        mz = make_mz(init, dseg_para=dseg_para, ss=0x56B, sp=0x800, code_len=0x200)
        tmp = Path(self._tmpdir()) / "t.exe"
        tmp.write_bytes(mz)
        init_len = len(init)
        total = dseg_para * 16 + init_len + 0x1000  # DATA block 再延伸 0x1000
        lay = pg.shadow_layout(fake_export(dseg_para * 16, init_len, total), tmp)
        self.assertEqual(lay["dseg_off"], dseg_para * 16)
        self.assertEqual(lay["init_len"], init_len)
        self.assertEqual(lay["init_bytes"], init)
        # 栈顶 = SS:SP 线性 - DGROUP 基址 = 0x56B0+0x800-0x2BA0
        self.assertEqual(lay["stack_top"], 0x56B0 + 0x800 - 0x2BA0)
        self.assertGreaterEqual(lay["window"], lay["stack_top"] + 0x100)
        self.assertLessEqual(lay["window"], 0xF000)

    def test_real_find_sample(self):
        exe = ROOT / "samples/oss/find/bin/find.exe"
        if not exe.exists():
            self.skipTest("find 样本不存在")
        data = exe.read_bytes()
        hdr = struct.unpack_from("<H", data, 8)[0] * 16  # cparhdr*16
        img_len = len(data) - hdr
        dseg = 0x2BA0
        init_len = img_len - dseg
        lay = pg.shadow_layout(fake_export(dseg, init_len, img_len + 0x2FB0), exe)
        self.assertEqual(lay["dseg_off"], dseg)
        self.assertEqual(lay["init_len"], init_len)
        self.assertEqual(lay["init_bytes"], data[hdr + dseg:hdr + dseg + init_len])
        self.assertEqual(lay["init_bytes"][:4], b"\x01\x01\x01\x01")
        self.assertIn(b"FreeDOS Find", bytes(lay["init_bytes"]))
        self.assertEqual(lay["stack_top"], 0x3310)

    def test_missing_data_block_raises(self):
        tmp = Path(self._tmpdir()) / "t.exe"
        tmp.write_bytes(make_mz(b"\x00" * 16, code_len=0x200))
        exp = {"memory_blocks": [
            {"name": "DATA", "start": "0x10010", "end": "0x12fff", "initialized": False}]}
        with self.assertRaises(ValueError):
            pg.shadow_layout(exp, tmp)

    def _tmpdir(self) -> str:
        import tempfile
        d = tempfile.mkdtemp(prefix="p13_shadow_test_")
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        return d


class ShadowAsmTest(unittest.TestCase):
    def test_asm_shape_and_constants(self):
        init = b"\x01\x02\x03\x04\xAA\xBB"
        lay = {"init_bytes": init, "init_len": len(init),
               "stack_top": 0x3310, "window": 0x3410}
        asm = pg.emit_shadow_asm(lay)
        self.assertIn("DGROUP group SHADOW", asm)
        self.assertIn("SHADOW segment word public 'DATA'", asm)
        self.assertIn("db 001h,002h,003h,004h,0AAh,0BBh", asm)
        self.assertIn(f"db {0x3410 - len(init)} dup (0)", asm)
        self.assertIn("mov sp, 13072", asm)      # stack_top 0x3310 = 13072
        self.assertIn("call entry_", asm)
        self.assertIn("public _cstart_", asm)
        self.assertIn("public _small_code_", asm)
        self.assertNotIn("STACK segment", asm)   # 栈自管, 不让 wlink 把 STACK 塞进 DGROUP 尾部

    def test_emit_c_zero_init_globals(self):
        funcs = [{"name": "f_0001", "orig": "FUN_1", "ret": "long", "decl_ret": "unknown",
                  "params": "", "body": "{\n  return 0;\n}\n", "loose": True}]
        a = pg.emit_c(funcs, ["f_0001"], {"FUN_1": "f_0001"}, set(), "f_0001",
                      globals_extra=["g_0123"], zero_init_globals=True)
        self.assertIn("unsigned char g_0123 = 0;", a)
        b = pg.emit_c(funcs, ["f_0001"], {"FUN_1": "f_0001"}, set(), "f_0001",
                      globals_extra=["g_0123"])
        self.assertIn("unsigned char g_0123;", b)
        self.assertNotIn("g_0123 = 0", b)


class ShadowMapParseTest(unittest.TestCase):
    def test_parse_shadow_row(self):
        import tempfile
        txt = ("Segment                Class          Group          Address         Size\n"
               "=======                =====          =====          =======         ====\n"
               "SHADOW                 DATA           DGROUP         0000:0000       00003410\n"
               "_TEXT                  CODE           AUTO           0342:0000       00001234\n")
        with tempfile.NamedTemporaryFile("w", suffix=".map", delete=False) as f:
            f.write(txt)
            p = f.name
        try:
            info = pg.parse_shadow_map(p)
        finally:
            Path(p).unlink(missing_ok=True)
        self.assertEqual(info, {"shadow_para": 0, "shadow_off": 0, "shadow_size": 0x3410})


class EmuProbeTest(unittest.TestCase):
    """emu_probe 自身冒烟: 手写 4 字节 .COM 式 MZ? 直接用 EXE: mov ax,4c07; int 21h."""

    @unittest.skipUnless(emu_probe._HAS_UC, "unicorn 未安装")
    def test_tiny_exit_exe(self):
        # 图像: B8 07 4C CD 21 (mov ax,4c07h; int 21h)
        code = bytes.fromhex("b8074ccd21")
        # 手工构造: header 0x20, image=code, cs=0 ip=0
        hdr = 0x20
        image = code
        total = hdr + len(image)
        cp = (total + 511) // 512
        cblp = total - (cp - 1) * 512
        fields = [0x5A4D, cblp, cp, 0, hdr // 16, 0, 0xFFFF, 0, 0, 0, 0, 0, 0x1C, 0]
        data = struct.pack("<14H", *fields) + bytes(hdr - 28) + image
        import tempfile
        with tempfile.NamedTemporaryFile("wb", suffix=".exe", delete=False) as f:
            f.write(data)
            p = f.name
        try:
            r = emu_probe.run_exe(p, max_insn=1000)
        finally:
            Path(p).unlink(missing_ok=True)
        self.assertEqual(r["done"], "exit")
        self.assertEqual(r["exit"], 7)
        self.assertEqual(r["low_writes"], [])


if __name__ == "__main__":
    unittest.main()
