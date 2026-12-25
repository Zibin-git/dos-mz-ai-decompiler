import sys, json, re
from pathlib import Path
root = Path('D:/Users/Hezb/WorkBuddy/spaces/2026_12_12_09-17-08/dos-decompiler-platform')
sys.path.insert(0, str(root / 'tools'))
sys.path.insert(0, str(root / 'emulator'))
import dos_vm as dv
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn.x86_const import *


def syms_from(mapfile):
    syms = []
    if mapfile and Path(mapfile).exists():
        for line in Path(mapfile).read_text(errors='ignore').splitlines():
            m = re.match(r'^([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\*?\s+(\S+)', line)
            if m:
                syms.append((int(m.group(1), 16) * 16 + int(m.group(2), 16), m.group(3)))
    return sorted(syms)


def sym_at(syms, link):
    import bisect
    S = [a for a, _ in syms]
    i = bisect.bisect_right(S, link) - 1
    if i >= 0 and link - syms[i][0] < 0x400:
        return '%s+%x' % (syms[i][1], link - syms[i][0])
    return '?'


def run(exe, N=200000, mapfile=None):
    syms = syms_from(mapfile)
    parsed = dv.parse_cmdline("prog.exe > out.txt")
    data = Path(exe).read_bytes()
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0, 0x100000)
    vm = dv.DosVM()
    vm.mu = mu
    info = vm._load_mz(data, parsed['args_tail'] + '\r')
    load = info['load_seg'] * 16
    st = {'n': 0}
    ev = []
    insns = []

    def hc(uc, addr, size, ud):
        st['n'] += 1
        cs = uc.reg_read(UC_X86_REG_CS) & 0xFFFF
        ip = uc.reg_read(UC_X86_REG_IP) & 0xFFFF
        link = cs * 16 + ip - load
        insns.append(link)

    def hi(uc, no, ud):
        cs = uc.reg_read(UC_X86_REG_CS) & 0xFFFF
        ip = uc.reg_read(UC_X86_REG_IP) & 0xFFFF
        link = cs * 16 + ip - load - 2
        ax = uc.reg_read(UC_X86_REG_AX) & 0xFFFF
        bx = uc.reg_read(UC_X86_REG_BX) & 0xFFFF
        cx = uc.reg_read(UC_X86_REG_CX) & 0xFFFF
        dx = uc.reg_read(UC_X86_REG_DX) & 0xFFFF
        if no == 0x21:
            ev.append({'n': st['n'], 'ax': '%02X%02X' % ((ax >> 8) & 0xFF, ax & 0xFF),
                       'bx': bx, 'cx': cx, 'dx': dx, 'site': hex(link),
                       'sym': sym_at(syms, link)})
            vm._handle_21(uc)
            return
        ev.append({'n': st['n'], 'int': no, 'site': hex(link), 'sym': sym_at(syms, link)})
        uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hc)
    mu.hook_add(UC_HOOK_INTR, hi)
    for r, v in ((UC_X86_REG_CS, info['cs']), (UC_X86_REG_IP, info['ip']),
                 (UC_X86_REG_SS, info['ss']), (UC_X86_REG_SP, info['sp']),
                 (UC_X86_REG_DS, dv.PSP_SEG), (UC_X86_REG_ES, dv.PSP_SEG)):
        mu.reg_write(r, v)
    err = None
    try:
        mu.emu_start(info['cs'] * 16 + info['ip'], 0, count=N)
    except Exception as e:
        err = str(e)
    return {'done': st['n'] >= N, 'insns': st['n'], 'int21': [e['ax'] for e in ev if 'ax' in e],
            'events': ev, 'err': err, 'trace': insns}


if __name__ == '__main__':
    orig = sys.argv[1]
    recon = sys.argv[2]
    N = int(sys.argv[3]) if len(sys.argv) > 3 else 200000
    mapfile = sys.argv[4] if len(sys.argv) > 4 else None
    o = run(orig, N)
    r = run(recon, N, mapfile)
    seq_o, seq_r = o['int21'], r['int21']
    k = 0
    while k < min(len(seq_o), len(seq_r)) and seq_o[k] == seq_r[k]:
        k += 1
    out = {'verdict': 'int21_match' if k == min(len(seq_o), len(seq_r)) and len(seq_o) == len(seq_r) else 'behavior_diverged',
           'matched_int21': k, 'orig': {x: o[x] for x in ('done', 'insns', 'int21', 'err')},
           'recon': {x: r[x] for x in ('done', 'insns', 'int21', 'err')},
           'orig_events': o['events'][:12], 'recon_events': r['events'][:12]}
    # P0-2: 状态级检查点 diff (全寄存器 + 段相对值 + 关键内存写 + 退出码)
    sys.path.insert(0, str(root / 'tools'))
    try:
        import state_checkpoint_compare as scc
        co = scc.capture_run(orig, max_insns=N, mem_reads=[0x76ec, 0x76ee])
        cr = scc.capture_run(recon, max_insns=N, mem_reads=[0x76ec, 0x76ee])
        out['checkpoint_report'] = scc.compare_traces(co, cr)
    except Exception as e:
        out['checkpoint_report_error'] = str(e)
    print(json.dumps(out, ensure_ascii=False, indent=1))
