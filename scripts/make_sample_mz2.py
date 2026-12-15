"""生成多段 MZ 样例 (探针 v2 far jmp + 重定位扩展的验证样例).

布局 (装载模块内, 段边界段对齐):
- para 0 (seg0, e_cs=0): func_a — 显示 msg1 (int 21h AH=09h), far call seg1 的
  func_b (9A far call, seg 操作数走重定位修正), 不可达兜底退出
- para 4 (相对段值 4): func_b — 显示 msg2 (AH=09h), AH=4Ch 退出
- 尾部填充使装载模块 > 64KB -> 所有探针跳转 near 不可达, 必须走
  far jmp + 动态追加重定位条目路径

预期 trace: LOAD -> CALL:09h (msg1) -> CALL:09h (msg2) -> EXIT:0
"""
from __future__ import annotations

import struct
from pathlib import Path

MSG1 = "Hello, DOS multi-seg probe!$"      # 28 字符
MSG2 = "Segment two reached!$"             # 21 字符

SEG1_PARA = 4                              # func_b 所在相对段 (装载模块内段索引)
LOAD_SIZE = 0x8000                         # 32KB: near jmp 对所有段可达

# ---- seg0: func_a ----
func_a = bytearray()
func_a += b"\xB4\x09"                      # mov ah, 09h          (2B)  <- 探针组
func_a += b"\xBA\x00\x00"                  # mov dx, msg1_off     (3B)  (回填)
func_a += b"\x0E"                          # push cs              (1B)
func_a += b"\x1F"                          # pop ds               (1B)
func_a += b"\xCD\x21"                      # int 21h              (2B)
FARCALL_AT = len(func_a)                   # 0x09
func_a += b"\x9A\x00\x00" + struct.pack("<H", SEG1_PARA)   # far call seg1:0 (seg 字重定位)
func_a += b"\xB4\x4C\xB0\x00\xCD\x21"      # 兜底退出 (正常不执行)
MSG1_OFF = len(func_a)
func_a[3] = MSG1_OFF & 0xFF
func_a[4] = (MSG1_OFF >> 8) & 0xFF
func_a += MSG1.encode("ascii")
RELOC_SEG_WORD_AT = FARCALL_AT + 3         # far call 的 seg 操作数字 (0x0C)

# ---- seg1 (para 4): func_b ----
func_b = bytearray()
func_b += b"\xB4\x09"                      # mov ah, 09h          (2B)  <- 探针组
func_b += b"\xBA\x00\x00"                  # mov dx, msg2_off     (3B)  (回填)
func_b += b"\x0E\x1F"                      # push cs; pop ds
func_b += b"\xCD\x21"                      # int 21h
func_b += b"\xB4\x4C\xB0\x00\xCD\x21"      # mov ah,4Ch; mov al,0; int 21h -> EXIT:0
MSG2_OFF = len(func_b)
func_b[3] = MSG2_OFF & 0xFF
func_b[4] = (MSG2_OFF >> 8) & 0xFF
func_b += MSG2.encode("ascii")

seg1_off = SEG1_PARA * 16
load = bytearray(LOAD_SIZE)
load[0:len(func_a)] = func_a
load[seg1_off:seg1_off + len(func_b)] = func_b

# ---- 头 (3 段 48B, 重定位表 1 条: far call seg 操作数) ----
HEADER_PARA = 3
header_size = HEADER_PARA * 16
total = header_size + len(load)
e_cblp = total % 512 or 512
e_cp = (total + 511) // 512
header = struct.pack(
    "<2s13H", b"MZ",
    e_cblp, e_cp,
    1,                 # e_crlc: far call seg 操作数
    HEADER_PARA,
    0x0020,            # e_minalloc: 栈保留
    0xFFFF,            # e_maxalloc
    0x0000,            # e_ss
    0x1000,            # e_sp
    0x0000,            # e_csum
    0x0000,            # e_ip (CS:0 = func_a)
    0x0000,            # e_cs
    0x1E,              # e_lfarlc
    0x0000,            # e_ovno
)
header += b"\x00\x00"                                # 0x1C-0x1D: 补齐到 e_lfarlc=0x1E
# 重定位条目标准字节序: offset(2B) 在前, segment(2B) 在后
header += struct.pack("<2H", RELOC_SEG_WORD_AT, 0)   # 修正 段0:偏移0xC 的字 (far call seg)
blob = header + b"\x00" * (header_size - len(header)) + bytes(load)

RECON_SRC = """; ground truth 源码 (多段版, 与 make_sample_mz2.py 等价)
SEG0 SEGMENT
    ASSUME CS:SEG0, DS:SEG0
START:
    MOV  AH, 09H
    MOV  DX, OFFSET MSG1
    PUSH CS
    POP  DS
    INT  21H              ; 显示 msg1
    CALL FAR PTR FUNC_B   ; 跨段调用 (seg 操作数重定位)
    MOV  AH, 4CH          ; 兜底 (正常不执行)
    MOV  AL, 00H
    INT  21H
MSG1 DB '{msg1}'
SEG0 ENDS

SEG1 SEGMENT
    ASSUME CS:SEG1, DS:SEG1
FUNC_B:
    MOV  AH, 09H
    MOV  DX, OFFSET MSG2
    PUSH CS
    POP  DS
    INT  21H              ; 显示 msg2
    MOV  AH, 4CH
    MOV  AL, 00H
    INT  21H              ; EXIT:0
MSG2 DB '{msg2}'
SEG1 ENDS
    END START
"""


def main(out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    exe = out_dir / "multiseg.exe"
    exe.write_bytes(blob)
    src = out_dir / "multiseg.asm"
    src.write_text(RECON_SRC.format(msg1=MSG1, msg2=MSG2), encoding="utf-8")
    print(f"样例已生成: {exe} ({len(blob)} 字节)")
    print(f"装载模块 {len(load)}B; 重定位 1 条 (far call seg 字 @段0:0xC)")
    print(f"func_a@para0 ({len(func_a)}B), func_b@para{SEG1_PARA} ({len(func_b)}B)")


if __name__ == "__main__":
    import sys
    root = Path(__file__).resolve().parent.parent
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else root / "samples" / "bin")
