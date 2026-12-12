// Ghidra headless 伪代码导出 + DOS 仿真覆盖脚本 (postScript, M3)
// 用法: analyzeHeadless <proj> <name> -import <exe> -scriptPath <本目录>
//        -postScript ExportFunctions.java <输出json路径> -deleteProject
// M3 新增:
//   1) 字符串识别: analyzer 未定义 Data 时, 手动扫描 ASCII 连续段 (DOS 惯例
//      '$'/NUL 结尾, 最短 4 字符);
//   2) 仿真执行覆盖: headless 内构造 DOS 最小环境 (IVT/PSP/栈), 全部 int 向量
//      指到 AH=4C 停机/其余成功返回的 stub, 在每个函数入口下断点, 运行并记录
//      被执行函数 -> 静态×动态函数命中匹配在 Ghidra 地址空间内直接生效
//      (DOSBox-X 无头日志无地址级证据, 行为证据仍由其提供).
// 仿真失败不致命: 降级为仅伪代码+字符串导出, JSON 标注 emulation.status.
// @category DOS.Decompiler
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.emulator.EmulatorHelper;
import ghidra.pcode.emulate.BreakCallBack;
import ghidra.pcode.memstate.MemoryState;
import ghidra.pcode.pcoderaw.PcodeOpRaw;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.task.ConsoleTaskMonitor;

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class ExportFunctions extends GhidraScript {

    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n");  break;
                case '\r': b.append("\\r");  break;
                case '\t': b.append("\\t");  break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.toString();
    }

    // ---------------- 字符串识别 ----------------

    private static final int MIN_STR = 4;

    /** 扫描所有已初始化块中的 ASCII 连续段: 可打印 0x20-0x7E, 以 '$' 或 NUL 结尾. */
    private List<String[]> scanStrings(Memory mem, AddressSpace space) {
        List<String[]> out = new ArrayList<>();
        for (MemoryBlock blk : mem.getBlocks()) {
            if (!blk.isInitialized()) continue;
            long size = blk.getSize();
            if (size > (1 << 20)) size = 1 << 20;           // 上限 1MB/块
            byte[] buf = new byte[(int) size];
            try {
                mem.getBytes(blk.getStart(), buf);
            } catch (Exception e) {
                continue;
            }
            int i = 0;
            while (i < buf.length) {
                if (isPrintable(buf[i]) && buf[i] != '$') {
                    int j = i;
                    // '$' 是 DOS 字符串终止符, 不并入运行
                    while (j < buf.length && isPrintable(buf[j]) && buf[j] != '$') j++;
                    boolean dollar = j < buf.length && buf[j] == '$';
                    if (dollar && (j - i) >= MIN_STR) {
                        out.add(new String[]{fmtAddr(space, blk.getStart().getOffset() + i),
                                new String(buf, i, j - i, StandardCharsets.US_ASCII)});
                        i = j + 1;
                        continue;
                    }
                    if (!dollar && (j - i) >= MIN_STR && j < buf.length && buf[j] == 0) {
                        out.add(new String[]{fmtAddr(space, blk.getStart().getOffset() + i),
                                new String(buf, i, j - i, StandardCharsets.US_ASCII)});
                        i = j + 1;
                        continue;
                    }
                    i = j + 1;
                } else {
                    i++;
                }
            }
        }
        return out;
    }

    private static boolean isPrintable(byte b) {
        return b >= 0x20 && b <= 0x7E;
    }

    private static String fmtAddr(AddressSpace space, long off) {
        return "0x" + Long.toHexString(off);
    }

    // ---------------- DOS 仿真覆盖 ----------------

    private static final int PSP_SEG   = 0x0700;
    private static final int STUB_SEG  = 0x0000;
    private static final int STUB_OFF  = 0x0400;
    private static final int STOP_OFF  = 0x0407;
    private static final int STACK_SEG = 0x9000;
    private static final int EMU_MAX_STOPS = 2000;

    // stub: cmp ah,4Ch / je stop / clc / iret / stop: iret
    private static final byte[] STUB_CODE = {
        (byte)0x80, (byte)0xFC, (byte)0x4C,   // cmp ah, 4Ch
        (byte)0x74, (byte)0x02,               // je stop
        (byte)0xF8,                           // clc  (返回成功)
        (byte)0xCF,                           // iret
        (byte)0xCF,                           // stop: iret
    };

    /**
     * 构造 DOS 最小环境并从入口仿真执行, 记录每个被执行函数入口.
     * 返回 {status: done|stopped|timeout|error|skipped, executed: [入口地址hex], detail}
     */
    private java.util.LinkedHashMap<String, Object> emulateCoverage(Memory mem,
            AddressSpace space, List<Address> fnEntries, Address entryAddr) {
        java.util.LinkedHashMap<String, Object> res = new java.util.LinkedHashMap<>();
        Set<String> executed = new LinkedHashSet<>();
        try {
            // 1) 低内存块 (IVT + PSP) 与栈块
            ensureBlock(mem, space, "DOS_LOW", 0x00000L, 0x10000L);
            ensureBlock(mem, space, "EMU_STACK", STACK_SEG * 16L, 0x10000L);

            // 3) 断点: 全部函数入口 + 停机地址
            Address stopAddr = space.getAddress(STOP_OFF);
            EmulatorHelper emu = new EmulatorHelper(currentProgram);
            final long imgBase = currentProgram.getImageBase().getOffset();

            // 2) stub + IVT + PSP 写入仿真器内存态 (程序 Memory 的写入对
            //    FilteredMemoryState 不可见, 必须经 writeMemory 通道)
            emu.writeMemory(space.getAddress(STUB_OFF), STUB_CODE);
            for (int v = 0; v < 256; v++) {
                emu.writeMemoryValue(space.getAddress(v * 4), 2, STUB_OFF);
                emu.writeMemoryValue(space.getAddress(v * 4 + 2), 2, STUB_SEG);
            }
            emu.writeMemory(space.getAddress(PSP_SEG * 16),
                    new byte[]{(byte) 0xCD, (byte) 0x20, (byte) 0xA0, (byte) 0x00});

            // x86 实模式 sleigh 的 segment(seg,off) userop 未被旧版 EmulatorHelper
            // 实现 -> 用回调补齐: 线性地址 = seg*16 + off (替换原 op)
            // 注: 实测本语言 CS/SS/DS/ES 为 context 寄存器, pcode 内折叠为 const 0,
            // 所有 segment() 线性地址退化为 offset —— 已知局限, 见 DESIGN.md M3 备注.
            emu.registerCallOtherCallback("segment", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    MemoryState st = emulate.getMemoryState();
                    java.math.BigInteger seg = st.getBigInteger(op.getInput(0), false);
                    java.math.BigInteger off = st.getBigInteger(op.getInput(1), false);
                    if (seg == null || off == null) return false;
                    java.math.BigInteger linear =
                            seg.multiply(java.math.BigInteger.valueOf(16)).add(off);
                    if (op.getOutput() != null) {
                        st.setValue(op.getOutput(), linear);
                    }
                    return true;
                }
            });

            // INT n (swi userop) 手工实现: 压 FLAGS/CS/返回地址, 输出 IVT 目标线性地址.
            // 注意 sleigh 的 call [intloc] 是纯跳转(CALLIND 不压栈), 压栈工作全部在此完成.
            final ghidra.program.model.address.AddressSpace dspace = space;
            final long imgSegF = imgBase >> 4;   // 程序代码段 (CS 为 context 寄存器, 状态读不可靠)

            emu.registerCallOtherCallback("swi", new BreakCallBack() {
                @Override
                public boolean pcodeCallback(PcodeOpRaw op) {
                    MemoryState st = emulate.getMemoryState();
                    Address cur = emulate.getExecuteAddress();
                    // INT imm8: 操作数字节在指令第 2 字节 (CD xx) —— 直接从内存态读,
                    // 不依赖 varnode 输入 (实测 unique varnode 读回值不可靠)
                    long vec = st.getValue(dspace, cur.getOffset() + 1, 1);
                    long sp = st.getValue("SP");
                    long cs = imgSegF;
                    Instruction ins = currentProgram.getListing().getInstructionAt(cur);
                    long retIp = cur.getOffset() + (ins != null ? ins.getLength() : 2);
                    // 关键: 本语言中 CS/SS/DS/ES 为 context 寄存器, pcode 内折叠为
                    // const 0 -> 所有 segment() 回调实际线性地址 = offset (段基址被忽略).
                    // 栈读写因此都落在段 0 线性 sp 处, 压栈必须与之自洽 (不用 SS*16+sp).
                    sp -= 2; st.setValue(dspace, sp, 2, 0x0202);   // FLAGS
                    sp -= 2; st.setValue(dspace, sp, 2, cs);
                    sp -= 2; st.setValue(dspace, sp, 2, retIp);
                    st.setValue("SP", sp);
                    long ipv = st.getValue(dspace, vec * 4, 2);
                    long csv = st.getValue(dspace, vec * 4 + 2, 2);
                    if (op.getOutput() != null) {
                        st.setValue(op.getOutput(), csv * 16 + ipv);
                    }
                    return true;
                }
            });

            emu.setBreakpoint(stopAddr);
            for (Address a : fnEntries) emu.setBreakpoint(a);

            // 4) 寄存器初值: CS=映像段, DS=ES=PSP, SS:SP=自备栈, IP=入口
            emu.writeRegister("CS", imgBase >> 4);
            emu.writeRegister("DS", PSP_SEG);
            emu.writeRegister("ES", PSP_SEG);
            emu.writeRegister("SS", STACK_SEG);
            emu.writeRegister("SP", 0xFFFE);
            emu.writeRegister("AX", 0x0000);
            emu.writeRegister("BX", 0x0000);
            emu.writeRegister("CX", 0x0000);
            emu.writeRegister("DX", 0x0000);

            // 5) 限时运行 (30s 超时保护)
            ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
            // 看门狗线程: 30s 后取消 monitor (emitPcode 反汇编不检查 monitor,
            // 需靠压栈前指令边界返回; 正常流在毫秒级完成)
            Thread watchdog = new Thread(() -> {
                try {
                    Thread.sleep(30000);
                    mon.cancel();
                } catch (InterruptedException ignored) { }
            }, "emu-watchdog");
            watchdog.setDaemon(true);
            watchdog.start();

            boolean done = false;
            int stops = 0;
            Address cur = entryAddr;
            println("ExportFunctions: emu setup done, entry=" + entryAddr
                    + " stop=" + stopAddr + " fns=" + fnEntries.size());
            while (stops < EMU_MAX_STOPS) {
                if (mon.isCancelled()) { res.put("status", "timeout"); break; }
                boolean atBp;
                if (stops == 0 && executed.isEmpty()) atBp = emu.run(cur, null, mon);
                else                                  atBp = emu.run(mon);
                println("ExportFunctions: emu run returned atBp=" + atBp
                        + " err=" + emu.getLastError()
                        + " pc=" + emu.getExecutionAddress());
                if (emu.getLastError() != null) {
                    res.put("status", "error");
                    res.put("detail", emu.getLastError() + " @ "
                            + emu.getExecutionAddress());
                    break;
                }
                Address here = emu.getExecutionAddress();
                if (here.equals(stopAddr)) { done = true; res.put("status", "done"); break; }
                if (atBp) {
                    executed.add("0x" + Long.toHexString(here.getOffset()));
                    emu.clearBreakpoint(here);   // 记录后放行, 只统计函数首次命中
                    stops++;
                    continue;
                }
                res.put("status", "stopped");
                break;
            }
            if (done) { res.put("status", "done"); }
            if (!res.containsKey("status")) res.put("status", "stopped");
            res.put("executed", new ArrayList<>(executed));
            res.put("function_breakpoints", fnEntries.size());
            watchdog.interrupt();
        } catch (Throwable t) {
            res.put("status", res.containsKey("status") ? res.get("status") : "error");
            res.put("detail", String.valueOf(t));
            if (!res.containsKey("executed")) res.put("executed", new ArrayList<>());
        }
        return res;
    }

    private void ensureBlock(Memory mem, AddressSpace space, String name,
                             long start, long size) throws Exception {
        try {
            mem.createInitializedBlock(name, space.getAddress(start),
                    size, (byte) 0, monitor, false);
        } catch (Exception e) {
            // 已映射(如与映像重叠)则忽略
        }
    }

    private void writeBytes(Memory mem, AddressSpace space, long off, byte[] data)
            throws Exception {
        mem.setBytes(space.getAddress(off), data);
    }

    // ---------------- 主流程 ----------------

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "analysis_out/ghidra_export.json";
        // args[1]: "noemu" 跳过仿真 (默认关闭 —— x86 实模式仿真存在 context 寄存器
        // 折叠/unique varnode 不可靠等上游限制, 详见 emulateCoverage 注释), "emu" 开启
        boolean doEmu = args.length > 1 && "emu".equalsIgnoreCase(args[1]);
        println("ExportFunctions: output -> " + outPath);

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        Memory mem = currentProgram.getMemory();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        StringBuilder json = new StringBuilder(1 << 20);
        json.append("{\n  \"program\": {\"name\": \"")
            .append(esc(currentProgram.getName()))
            .append("\", \"language\": \"")
            .append(esc(currentProgram.getLanguageID().toString()))
            .append("\"},\n");

        // 函数 + 伪代码 (先收集, 供仿真断点复用)
        List<String[]> fnJson = new ArrayList<>();
        List<Address> fnEntries = new ArrayList<>();
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            DecompileResults res = decomp.decompileFunction(f, 30, monitor);
            String code = res != null && res.decompileCompleted()
                    ? res.getDecompiledFunction().getC()
                    : "// 反编译失败: " + (res != null ? res.getErrorMessage() : "timeout");
            long bodyLen = f.getBody() != null ? f.getBody().getNumAddresses() : 0;
            fnJson.add(new String[]{
                esc(f.getName()),
                "0x" + Long.toHexString(f.getEntryPoint().getOffset()),
                String.valueOf(bodyLen),
                String.valueOf(f.isThunk()),
                esc(code)});
            fnEntries.add(f.getEntryPoint());
        }

        // 字符串: analyzer 已定义的 String Data 优先, 不足则手动扫描
        List<String[]> strings = new ArrayList<>();
        DataIterator dIt = currentProgram.getListing().getDefinedData(true);
        while (dIt.hasNext()) {
            Data d = dIt.next();
            Object v = d.getValue();
            if (v instanceof String && ((String) v).length() > 0) {
                strings.add(new String[]{
                    "0x" + Long.toHexString(d.getAddress().getOffset()),
                    esc((String) v)});
            }
        }
        if (strings.isEmpty()) {
            List<String[]> manual = scanStrings(mem, space);
            for (String[] s : manual) strings.add(new String[]{s[0], esc(s[1])});
            println("ExportFunctions: analyzer 未定义字符串, 手动扫描到 " + manual.size() + " 条");
        }

        // 仿真覆盖 (可选, 默认关)
        java.util.LinkedHashMap<String, Object> emu;
        if (doEmu) {
            Address entryAddr = fnEntries.isEmpty() ? currentProgram.getImageBase() : fnEntries.get(0);
            emu = emulateCoverage(mem, space, fnEntries, entryAddr);
            println("ExportFunctions: emulation status=" + emu.get("status")
                    + " executed=" + ((List<?>) emu.getOrDefault("executed", List.of())).size());
        } else {
            emu = new java.util.LinkedHashMap<>();
            emu.put("status", "skipped");
            emu.put("detail", "emulation disabled by default (x86 real-mode EmulatorHelper limitations)");
            emu.put("executed", List.of());
        }

        // ---- JSON 输出 ----
        json.append("  \"strings\": [\n");
        for (int i = 0; i < strings.size(); i++) {
            if (i > 0) json.append(",\n");
            json.append("    {\"addr\": \"").append(strings.get(i)[0])
                .append("\", \"value\": \"").append(strings.get(i)[1]).append("\"}");
        }
        json.append("\n  ],\n");

        json.append("  \"emulation\": {\"status\": \"")
            .append(esc(String.valueOf(emu.get("status"))))
            .append("\", \"detail\": \"")
            .append(esc(String.valueOf(emu.getOrDefault("detail", ""))))
            .append("\", \"executed\": [");
        List<?> ex = (List<?>) emu.getOrDefault("executed", List.of());
        for (int i = 0; i < ex.size(); i++) {
            if (i > 0) json.append(", ");
            json.append("\"").append(ex.get(i)).append("\"");
        }
        json.append("]},\n");

        json.append("  \"functions\": [\n");
        for (int i = 0; i < fnJson.size(); i++) {
            String[] f = fnJson.get(i);
            if (i > 0) json.append(",\n");
            json.append("    {")
                .append("\"name\": \"").append(f[0]).append("\", ")
                .append("\"entry\": \"").append(f[1]).append("\", ")
                .append("\"size\": ").append(f[2]).append(", ")
                .append("\"isThunk\": ").append(f[3]).append(", ")
                .append("\"pseudocode\": \"").append(f[4]).append("\"}");
        }
        json.append("\n  ]\n}\n");

        Files.createDirectories(Paths.get(outPath).getParent());
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(
                Paths.get(outPath), StandardCharsets.UTF_8))) {
            w.print(json);
        }
        println("ExportFunctions: done, functions=" + fm.getFunctionCount());
    }
}
