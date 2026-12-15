// G29 诊断: 打印指定地址窗口的 Ghidra listing 指令边界 / 函数归属 / 重叠
// 用法: analyzeHeadless <projDir> <projName> -noanalysis -scriptPath <dir>
//       -postScript DiagOverlap.java <startHex> <endHex>
// 目的: 定位 "Instruction at X overlaps instruction at Y" 是哪两条 listing 指令,
//       以及 startup 链 (entry -> jmp -> FUN_29c4_0135 ...) 的函数体边界.
// @category DOS.Decompiler
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.util.task.ConsoleTaskMonitor;

public class DiagOverlap extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long lo = a.length > 0 ? Long.parseLong(a[0], 16) : 0x29f00L;
        long hi = a.length > 1 ? Long.parseLong(a[1], 16) : 0x2a050L;
        FunctionManager fm = currentProgram.getFunctionManager();
        Address s = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(lo);
        Address e = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(hi);

        println("=== G29 DIAG start=0x" + Long.toHexString(lo) + " end=0x" + Long.toHexString(hi));
        println("imageBase=" + currentProgram.getImageBase() + " fnCount=" + fm.getFunctionCount());

        // 1) listing 指令 (逐条 next, 用 getInstructionAfter 走真实边界)
        int n = 0;
        Instruction ins = currentProgram.getListing().getInstructionAt(s);
        if (ins == null) ins = currentProgram.getListing().getInstructionAfter(s);
        while (ins != null && ins.getAddress().compareTo(e) <= 0) {
            Address at = ins.getAddress();
            byte[] bs = new byte[ins.getLength()];
            try { currentProgram.getMemory().getBytes(at, bs); } catch (Exception ignored) { }
            StringBuilder hx = new StringBuilder();
            for (byte b : bs) hx.append(String.format("%02x", b));
            Function f = fm.getFunctionContaining(at);
            Function fe = fm.getFunctionAt(at);
            println(String.format("INS 0x%06x len=%d %-14s bytes=%-16s fn=%s entry=%s",
                    at.getOffset(), ins.getLength(), ins.getMnemonicString(), hx.toString(),
                    f != null ? f.getName() : "-", fe != null ? fe.getName() : "-"));
            if (++n > 400) break;
            ins = currentProgram.getListing().getInstructionAfter(at);
        }

        // 2) 重叠检测: 相邻 listing 指令地址 < 前一条末地址
        println("=== OVERLAP SCAN ===");
        Instruction prev = null;
        int ov = 0;
        ins = currentProgram.getListing().getInstructionAt(s);
        if (ins == null) ins = currentProgram.getListing().getInstructionAfter(s);
        while (ins != null && ins.getAddress().compareTo(e) <= 0) {
            if (prev != null && ins.getAddress().getOffset() <
                    prev.getAddress().getOffset() + prev.getLength()) {
                println(String.format("OVERLAP prev=0x%x len=%d next=0x%x",
                        prev.getAddress().getOffset(), prev.getLength(), ins.getAddress().getOffset()));
                ov++;
            }
            prev = ins;
            ins = currentProgram.getListing().getInstructionAfter(ins.getAddress());
        }
        println("overlap listing pairs=" + ov);

        // 3) 目标窗口内函数体 + 反编译状态
        println("=== FUNCTIONS in window ===");
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        DecompInterface dc = new DecompInterface();
        dc.openProgram(currentProgram);
        for (Function f : fm.getFunctions(true)) {
            Address fe = f.getEntryPoint();
            if (fe.getOffset() < lo || fe.getOffset() > hi) continue;
            long size = f.getBody() != null ? f.getBody().getNumAddresses() : 0;
            Address emax = f.getBody() != null ? f.getBody().getMaxAddress() : fe;
            DecompileResults r = dc.decompileFunction(f, 20, mon);
            String status = r != null && r.decompileCompleted() ? "OK" :
                    (r != null ? r.getErrorMessage() : "null");
            if (status != null && status.length() > 160) status = status.substring(0, 160).replace('\n', ' ');
            println(String.format("FN 0x%06x size=%d end=0x%x %-28s decomp=%s",
                    fe.getOffset(), size, emax.getOffset(), f.getName(), status));
        }
        // 4) 重叠地址处的引用 (谁跳进 0x29ffa/0x2a0ba) 与它在哪条指令内部
        println("=== OVERLAP ADDRESS REFS ===");
        long[] probes = {0x29ff9L, 0x29ffaL, 0x2a0b8L, 0x2a0baL};
        for (long p : probes) {
            Address pa = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(p);
            Instruction inside = currentProgram.getListing().getInstructionContaining(pa);
            Instruction exact = currentProgram.getListing().getInstructionAt(pa);
            ghidra.program.model.symbol.ReferenceIterator ri =
                    currentProgram.getReferenceManager().getReferencesTo(pa);
            StringBuilder rs = new StringBuilder();
            int nref = 0;
            while (ri.hasNext() && nref < 8) {
                ghidra.program.model.symbol.Reference r = ri.next();
                if (nref > 0) rs.append(",");
                rs.append(r.getFromAddress()).append("/").append(r.getReferenceType());
                nref++;
            }
            while (ri.hasNext()) { ri.next(); nref++; }
            println(String.format("REF 0x%x inside=%s(len=%d) exact=%s(len=%d) refs=[%s] n=%d",
                    p, inside != null ? inside.getAddress().toString() : "-",
                    inside != null ? inside.getLength() : 0,
                    exact != null ? exact.getAddress().toString() : "-",
                    exact != null ? exact.getLength() : 0,
                    rs.toString(), nref));
        }

        // 5) 对比: 在 startup 函数入口单独反编译, 打印完整错误
        println("=== STARTUP DECOMP DETAIL ===");
        for (Function f : fm.getFunctions(true)) {
            long fe = f.getEntryPoint().getOffset();
            if (fe != 0x29d3eL && fe != 0x29d75L && fe != 0x29f0cL && fe != 0x2a01dL) continue;
            DecompileResults r = dc.decompileFunction(f, 20, mon);
            String msg = r != null ? r.getErrorMessage() : "null";
            println("DEC 0x" + Long.toHexString(fe) + " " + f.getName()
                    + " completed=" + (r != null && r.decompileCompleted())
                    + " msg=" + (msg != null ? msg.replace('\n', ' ') : "null"));
        }
        println("=== DIAG DONE ===");
    }
}
