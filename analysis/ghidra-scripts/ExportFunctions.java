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
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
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

    // ---------------- 静态 INT21 语义提取 (M4) ----------------

    /**
     * 按 DX 偏移读取 '$' 结尾字符串 (tiny 模型 DS=CS).
     * MZ 导入的 getImageBase() 可能为 0 而装载块在 0x10000 —— 遍历已初始化
     * 内存块, 取 "块基址+dx 处为可打印运行且在 256 字节内终止" 的首个结果.
     */
    private String readDxString(Memory mem, int dx) {
        if (dx < 0) return null;
        for (MemoryBlock blk : mem.getBlocks()) {
            if (!blk.isInitialized()) continue;
            long blen = blk.getSize();
            if (blen > (1 << 20)) blen = 1 << 20;
            if (dx >= blen) continue;
            StringBuilder sb = new StringBuilder();
            try {
                Address sa = blk.getStart().add(dx);
                for (int k = 0; k < 256 && k < blen - dx; k++) {
                    byte bt = mem.getByte(sa.add(k));
                    if (bt == '$' || bt == 0) break;
                    if (bt >= 0x20 && bt < 0x7F) sb.append((char) bt);
                    else { sb.setLength(0); break; }
                }
            } catch (Exception e) {
                continue;
            }
            if (sb.length() >= 4) return sb.toString();
        }
        return null;
    }

    /**
     * 扫描所有 INT 21h 指令, 向前回溯最近 8 条找 "MOV AH, imm8" 恢复功能号.
     * 动机: 反编译伪代码把 int 21h 折叠成 swi(0x21), AH 功能号语义全丢 ——
     * 指令级回溯是恢复静态侧 DOS 服务语义的可靠来源 (mov ah,09h 等).
     * AH=09h 额外回溯 "MOV DX, imm16", 按块基址+dx 直接读内存中的 '$' 结尾
     * 字符串 (绕过通用字符串扫描的前导 artifact, 并还原 09h 参数).
     * 返回 {addrHex, ah, funcName, dx(Integer|null), string(String|null)}
     */
    /**
     * 多段修复: MZ 程序的 far call/jmp 目标若未被 auto-analysis 建成函数
     * (重定位语义歧义 / fall-through 吞并, 实测 multiseg 样例 func_b 未被识别),
     * 补 disassemble + createFunction, 使多段程序的两个段都能进伪代码/探针导出.
     */
    private void createMissingFarTargets(FunctionManager fm, Memory mem,
                                         long imgBase, long imgSize) {
        ghidra.program.model.listing.InstructionIterator iIt =
                currentProgram.getListing().getInstructions(true);
        Set<Address> done = new LinkedHashSet<>();
        while (iIt.hasNext()) {
            Instruction ins = iIt.next();
            String m = ins.getMnemonicString().toUpperCase();
            // 只处理真正跨段的 far 调用/跳转 (CALLF/JMPF/LCALL/LJMP), 以及确实
            // 不在任何函数体内的近目标 (auto-analysis 漏建).
            // 近 CALL/JMP 目标多数落在既有函数体内 (内部跳转/尾块); 原逻辑对它们
            // 也补建函数并把容纳函数收缩到 tgt-1, 会把一个真实函数按跳转目标反复
            // 切碎 (G30: find 实测 202 个函数, 伪代码块重复, swi(0x21) 归属与机器码
            // 对不上). 近目标若在函数体内则跳过, 保留原函数完整.
            boolean isFar = m.equals("CALLF") || m.equals("JMPF")
                    || m.equals("LCALL") || m.equals("LJMP");
            if (!isFar && !m.startsWith("CALL") && !m.startsWith("JMP")) continue;
            List<Address> targets = new ArrayList<>();
            // 实模式段化空间: far call 目标是 SegmentedAddress, offset = 装载模块
            // 相对 flat (0000:0040 -> 0x40); 真实目标 = image_base + flat.
            // 若 Ghidra 已应用重定位则 flat 本身落在镜像内, 两种候选都收.
            for (ghidra.program.model.symbol.Reference ref : ins.getReferencesFrom()) {
                long tv = ref.getToAddress().getOffset();
                if (tv >= imgBase && tv < imgBase + imgSize) {
                    targets.add(ref.getToAddress());
                }
                long tc = imgBase + tv;
                if (tv < imgSize && tc >= imgBase && tc < imgBase + imgSize) {
                    targets.add(currentProgram.getAddressFactory()
                            .getDefaultAddressSpace().getAddress(tc));
                }
            }
            for (Address tgt : targets) {
                if (done.contains(tgt)) continue;
                done.add(tgt);
                // 地址空间归一化: far call 引用目标可能落在非默认空间 (实测
                // SegmentedAddress 引用导致 getFunctionContaining 查不到 entry),
                // 统一折算到默认空间的相同 offset 再操作.
                AddressSpace defSpace = currentProgram.getAddressFactory()
                        .getDefaultAddressSpace();
                if (tgt.getAddressSpace() != defSpace) {
                    println("ExportFunctions: tgt 空间 " + tgt.getAddressSpace().getName()
                            + "@" + Long.toHexString(tgt.getOffset())
                            + " != 默认 " + defSpace.getName() + ", 归一化");
                    tgt = defSpace.getAddress(tgt.getOffset());
                }
                if (fm.getFunctionAt(tgt) != null) {
                    continue;
                }
                if (!isFar) {
                    // 近目标: 只要落在任何既有函数体内就不是漏建函数, 不补建
                    boolean insideFn = false;
                    for (Function g : fm.getFunctions(true)) {
                        if (g.getBody().contains(tgt)) { insideFn = true; break; }
                    }
                    if (insideFn) continue;
                }
                // 注意: 不能用 getFunctionContaining 排除 —— 入口函数的 fall-through
                // 函数体会吞掉零填充延伸到 far 目标 (实测 entry size=202 覆盖 0x10040),
                // 交给 CreateFunctionCmd 裁决是否可创建
                try {
                    // fall-through 吞并修复: 入口函数的 junk 流 (INT 21h 后
                    // fall-through 误汇编字符串/零填充) 会吞掉 far 目标区域,
                    // 导致 far 目标无法建函数.
                    // 修复: 手动找容纳函数 (getFunctionContaining 在实模式分段
                    // 空间下实测不可靠) -> 清理 -> 收缩 -> 重建.
                    boolean cleared = false;
                    Function cf = null;
                    for (Function g : fm.getFunctions(true)) {
                        // 吞并型容纳检测: junk 指令边界可能恰好在 tgt 后 1 字节
                        // (实测 entry range2 从 tgt+1 开始, contains(tgt)=false),
                        // 检查 [tgt, tgt+15] 窗口命中且函数体延伸越过 tgt.
                        ghidra.program.model.address.AddressSetView b = g.getBody();
                        boolean hit = b.contains(tgt);
                        for (long d = 1; d <= 15 && !hit; d++) {
                            hit = b.contains(tgt.add(d));
                        }
                        if (hit && b.getMaxAddress().getOffset() > tgt.getOffset()
                                && g.getEntryPoint().getOffset() < tgt.getOffset()) {
                            if (cf == null || b.getNumAddresses()
                                    > cf.getBody().getNumAddresses()) {
                                cf = g;
                            }
                        }
                    }
                    if (cf != null && tgt.getOffset() > cf.getEntryPoint().getOffset()) {
                        Address bodyEnd = cf.getBody().getMaxAddress();
                        // 1) 清 [tgt, cf 体尾] (far 目标之后的 junk/零填充)
                        ghidra.program.model.address.AddressSetView setTail =
                                new ghidra.program.model.address.AddressSet(tgt, bodyEnd);
                        boolean hasOtherFn = false;
                        for (Function g : fm.getFunctions(true)) {
                            if (g != cf && g.getBody().intersects(setTail)) {
                                hasOtherFn = true; break;
                            }
                        }
                        if (!hasOtherFn) {
                            clearListing(setTail);
                            cleared = true;
                        }
                        // 2) 清 tgt 之前的尾部 junk: 真实代码以 INT/RET 结束,
                        //    其后的字符串/零填充被误汇编为代码并被 fall-through 吞并.
                        //    找 tgt 前最后一条 INT/RET, 清其结束处到 tgt-1.
                        Instruction lastTerm = null;
                        InstructionIterator back =
                                currentProgram.getListing().getInstructions(cf.getEntryPoint(), true);
                        while (back.hasNext()) {
                            Instruction it = back.next();
                            if (it.getAddress().compareTo(tgt) >= 0) break;
                            String mn = it.getMnemonicString().toUpperCase();
                            if (mn.equals("INT") || mn.startsWith("RET")) lastTerm = it;
                        }
                        if (lastTerm != null) {
                            Address gapStart = lastTerm.getAddress().add(lastTerm.getLength());
                            if (gapStart.compareTo(tgt) < 0) {
                                clearListing(new ghidra.program.model.address.AddressSet(
                                        gapStart, tgt.subtract(1)));
                            }
                        }
                        // 3) 收缩 cf 体到 [入口, tgt-1] (垃圾已清, 体自然变小)
                        cf.setBody(new ghidra.program.model.address.AddressSet(
                                cf.getEntryPoint(), tgt.subtract(1)));
                        println("ExportFunctions: cf=" + cf.getName() + " 收缩至 ["
                                + Long.toHexString(cf.getBody().getMinAddress().getOffset())
                                + ", " + Long.toHexString(cf.getBody().getMaxAddress().getOffset())
                                + "] junk清理=" + cleared);
                    }
                    if (currentProgram.getListing().getInstructionAt(tgt) == null) {
                        new ghidra.app.cmd.disassemble.DisassembleCommand(tgt, null, true)
                                .applyTo(currentProgram, monitor);
                    }
                    ghidra.app.cmd.function.CreateFunctionCmd createCmd =
                            new ghidra.app.cmd.function.CreateFunctionCmd(tgt);
                    boolean ok = createCmd.applyTo(currentProgram, monitor);
                    println("ExportFunctions: 补建 far 目标函数 @0x"
                            + Long.toHexString(tgt.getOffset())
                            + (ok ? (cleared ? " (含 fall-through 清理)" : "")
                            : " 失败: " + createCmd.getStatusMsg()));
                } catch (Exception e) {
                    println("ExportFunctions: far 目标补建失败 @0x"
                            + Long.toHexString(tgt.getOffset()) + ": " + e.getMessage());
                }
            }
        }
    }

    /**
     * P13/G31 代码指针表函数恢复.
     *
     * 背景: Watcom 16 位启动代码把初始化/清理例程登记在数据段的 6 字节表里
     * (flag 0..2, priority != 0, near 代码偏移, pad=0), 运行时经函数指针间接调用.
     * 这些例程没有直接 CALL 引用, Ghidra auto-analysis 不会为它们建函数, 于是
     * 导出 JSON 缺失它们 (find 实测: argv 解析 0x11ff5/0x11f6a/0x11e8f 缺失,
     * recon 读到的 argc/argv 为 0).
     *
     * 通用判据 (只看结构, 不看地址):
     *   - 在已初始化块中寻找 >=2 条连续、步长 6 的记录:
     *       byte0 in {0,1,2}, byte1 != 0, word[k+2] 指向代码块内, word[k+4] == 0;
     *   - 目标地址尚未被任何函数体覆盖 -> disassemble + CreateFunctionCmd;
     *   - 对新函数体内的直接 CALL 目标递归补建 (处理 0x11ff5 -> 0x11f6a ->
     *     0x11e8f 这类内部调用链), 直到没有新目标.
     * 返回新建函数入口十六进制列表 (写入 JSON pointer_table_functions 供审计).
     */
    /**
     * G48: 解析原 exe 的 MZ 重定位表, 找出所有 "段字裸值 == e_cs" 的 far 指针
     * (即 far 代码指针), 计算其在 Ghidra 地址空间的目标 = loadBase + rawCs*16 +
     * off_word 并加入种子. 覆盖 DGROUP 里的裸 4 字节 far 指针表 (无 6 字节记录头).
     */
    private void addMzRelocCodeTargets(Set<Long> seeds, long loadBase, long imgSize,
                                       java.util.function.LongPredicate inCode) {
        try {
            String exe = currentProgram.getExecutablePath();
            if (exe == null || exe.isEmpty()) return;
            if (exe.startsWith("/") && exe.length() > 2 && exe.charAt(2) == ':') {
                exe = exe.substring(1);
            }
            byte[] data = Files.readAllBytes(Paths.get(exe));
            if (data.length < 0x1c || data[0] != 'M' || data[1] != 'Z') return;
            int crlc = (data[6] & 0xff) | ((data[7] & 0xff) << 8);
            int hdrParas = (data[8] & 0xff) | ((data[9] & 0xff) << 8);
            int rawCs = (data[0x16] & 0xff) | ((data[0x17] & 0xff) << 8);
            int roff = (data[0x18] & 0xff) | ((data[0x19] & 0xff) << 8);
            int hdrBytes = hdrParas * 16;
            if (roff + crlc * 4 > data.length) return;
            int added = 0;
            for (int i = 0; i < crlc; i++) {
                int off = (data[roff + i * 4] & 0xff)
                        | ((data[roff + i * 4 + 1] & 0xff) << 8);
                int seg = (data[roff + i * 4 + 2] & 0xff)
                        | ((data[roff + i * 4 + 3] & 0xff) << 8);
                long mod = (long) seg * 16 + off;
                long foff = hdrBytes + mod;
                if (mod < 2 || foff + 2 > data.length) continue;
                int raw = (data[(int) foff] & 0xff) | ((data[(int) foff + 1] & 0xff) << 8);
                if (raw != rawCs) continue;
                int offw = (data[(int) foff - 2] & 0xff)
                        | ((data[(int) foff - 1] & 0xff) << 8);
                long tgt = loadBase + ((long) rawCs << 4) + offw;
                if (tgt < loadBase + imgSize && inCode.test(tgt)) {
                    if (seeds.add(tgt)) added++;
                }
            }
            println("ExportFunctions: MZ reloc far-code targets added=" + added);
        } catch (Exception e) {
            println("ExportFunctions: MZ reloc scan skipped: " + e.getMessage());
        }
    }

    /**
     * G48: 若 tgt 已被某函数体吞并 (Ghidra 把没有直接 CALL 引用的数据段回调函数
     * 合并进前一个函数体), 先清掉 [tgt, 体尾] 并把容纳函数收缩到 tgt-1, 再在
     * tgt 建新函数. 仅当该尾部未被其它已建函数占用时才切开.
     */
    private boolean splitOrCreateFunction(FunctionManager fm, AddressSpace space, long tgt) {
        Address taddr = space.getAddress(tgt);
        try {
            if (fm.getFunctionAt(taddr) != null) return true;
            Function cf = null;
            for (Function g : fm.getFunctions(true)) {
                ghidra.program.model.address.AddressSetView b = g.getBody();
                if (b.contains(taddr) && g.getEntryPoint().getOffset() < tgt) {
                    if (cf == null || b.getNumAddresses() > cf.getBody().getNumAddresses()) cf = g;
                }
            }
            if (cf != null) {
                Address bodyEnd = cf.getBody().getMaxAddress();
                ghidra.program.model.address.AddressSetView setTail =
                        new ghidra.program.model.address.AddressSet(taddr, bodyEnd);
                boolean hasOtherFn = false;
                for (Function g : fm.getFunctions(true)) {
                    if (g != cf && g.getBody().intersects(setTail)) { hasOtherFn = true; break; }
                }
                if (hasOtherFn) {
                    println("ExportFunctions: 无法切开 @0x" + Long.toHexString(tgt)
                            + " (尾部被其它函数占用)");
                    return false;
                }
                clearListing(setTail);
                cf.setBody(new ghidra.program.model.address.AddressSet(
                        cf.getEntryPoint(), taddr.subtract(1)));
                println("ExportFunctions: 切开 " + cf.getName() + " @0x"
                        + Long.toHexString(tgt) + " (原体尾 0x"
                        + Long.toHexString(bodyEnd.getOffset()) + ")");
            }
            if (currentProgram.getListing().getInstructionAt(taddr) == null) {
                new DisassembleCommand(taddr, null, true).applyTo(currentProgram, monitor);
            }
            CreateFunctionCmd cc = new CreateFunctionCmd(taddr);
            boolean ok = cc.applyTo(currentProgram, monitor);
            if (!ok) {
                println("ExportFunctions: 切开后建函数失败 @0x" + Long.toHexString(tgt)
                        + ": " + cc.getStatusMsg());
                return false;
            }
            return true;
        } catch (Exception e) {
            println("ExportFunctions: 切开后建函数异常 @0x" + Long.toHexString(tgt)
                    + ": " + e.getMessage());
            return false;
        }
    }

    private List<String> recoverPointerTableFunctions(FunctionManager fm, Memory mem,
                                                      long loadBase, long imgSize) {
        List<String> found = new ArrayList<>();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        // 代码块 = 已初始化且含有至少一个现有函数入口的块
        List<MemoryBlock> codeBlocks = new ArrayList<>();
        for (MemoryBlock blk : mem.getBlocks()) {
            if (!blk.isInitialized()) continue;
            boolean hasFn = false;
            for (Function g : fm.getFunctions(true)) {
                long e = g.getEntryPoint().getOffset();
                if (e >= blk.getStart().getOffset() && e <= blk.getEnd().getOffset()) {
                    hasFn = true; break;
                }
            }
            if (hasFn) codeBlocks.add(blk);
        }
        if (codeBlocks.isEmpty()) return found;
        java.util.function.LongPredicate inCode = (long a) -> {
            for (MemoryBlock b : codeBlocks) {
                if (a >= b.getStart().getOffset() && a <= b.getEnd().getOffset()) return true;
            }
            return false;
        };
        java.util.function.LongPredicate covered = (long a) -> {
            Address ad = space.getAddress(a);
            if (fm.getFunctionAt(ad) != null) return true;
            for (Function g : fm.getFunctions(true)) {
                if (g.getBody().contains(ad)) return true;
            }
            return false;
        };

        // 1) 已初始化块里找 Watcom 6 字节记录表.
        //    G48: 大样本的 DGROUP 与代码段共享同一 Ghidra 块 (CODE_3 从 0x32590
        //    起既含代码又含数据), 不能因为块含函数就跳过; 近记录仍只在纯数据块扫,
        //    far 记录 (pad == 运行时代码段值, 目标必须落在代码块) 在任何已初始化
        //    块都扫. 运行时代码段值由 MZ e_cs + loadBase/16 推出 (Ghidra 内存里
        //    的段字已带装载段偏移).
        int csReloc = -1;
        try {
            String exe0 = currentProgram.getExecutablePath();
            if (exe0 != null && !exe0.isEmpty()) {
                if (exe0.startsWith("/") && exe0.length() > 2 && exe0.charAt(2) == ':') {
                    exe0 = exe0.substring(1);
                }
                byte[] data0 = Files.readAllBytes(Paths.get(exe0));
                if (data0.length >= 0x1c && data0[0] == 'M' && data0[1] == 'Z') {
                    int rawCs = (data0[0x16] & 0xff) | ((data0[0x17] & 0xff) << 8);
                    csReloc = rawCs + (int) (loadBase >> 4);
                }
            }
        } catch (Exception e) {
            println("ExportFunctions: csReloc probe skipped: " + e.getMessage());
        }
        println("ExportFunctions: csReloc=0x" + Integer.toHexString(csReloc));
        Set<Long> seeds = new LinkedHashSet<>();
        for (MemoryBlock blk : mem.getBlocks()) {
            if (!blk.isInitialized()) continue;
            if (blk.getStart().getOffset() < loadBase) continue;
            boolean nearBlockOk = !codeBlocks.contains(blk);
            long sizeL = blk.getSize();
            if (sizeL > (1 << 20)) sizeL = 1 << 20;
            int size = (int) sizeL;
            byte[] buf = new byte[size];
            try {
                mem.getBytes(blk.getStart(), buf);
            } catch (Exception e) {
                continue;
            }
            int i = 0;
            while (i + 12 <= size) {
                int cnt = 0, j = i;
                List<Long> local = new ArrayList<>();
                while (j + 6 <= size) {
                    int b0 = buf[j] & 0xff;
                    int b1 = buf[j + 1] & 0xff;
                    int w = (buf[j + 2] & 0xff) | ((buf[j + 3] & 0xff) << 8);
                    int pad = (buf[j + 4] & 0xff) | ((buf[j + 5] & 0xff) << 8);
                    boolean nearRec = pad == 0 && nearBlockOk;
                    boolean farRec = csReloc > 0 && pad == csReloc;
                    if (!nearRec && !farRec) break;
                    long tgt = farRec ? ((long) pad << 4) + w : loadBase + (long) w;
                    if (b0 <= 2 && b1 != 0 && w >= 0x20
                            && tgt < loadBase + imgSize && inCode.test(tgt)) {
                        local.add(tgt); cnt++; j += 6;
                    } else break;
                }
                if (cnt >= 2) {
                    // 含已被其它函数体吞并的目标: 稍后切开 (splitOrCreateFunction)
                    for (Long t : local) seeds.add(t);
                    i = j;
                } else {
                    i += 2;
                }
            }
        }
        // G48: 兜底补充: 按原 exe 的 MZ 重定位表找 "段字被重定位到代码段" 的
        // 4 字节 far 指针 (含无 6 字节记录头的裸指针表), 目标同样补建函数.
        addMzRelocCodeTargets(seeds, loadBase, imgSize, inCode);
        if (seeds.isEmpty()) {
            println("ExportFunctions: pointer-table functions 0 (未发现 6 字节代码指针表)");
            return found;
        }
        // 2) 建函数 + 递归跟进新函数里的直接 CALL 目标
        //    按地址升序处理种子: 同一被吞并区间内有多个目标时必须由低到高依次切开
        List<Long> seedList = new ArrayList<>(seeds);
        java.util.Collections.sort(seedList);
        java.util.ArrayDeque<Long> queue = new java.util.ArrayDeque<>(seedList);
        int guard = 0;
        while (!queue.isEmpty() && guard++ < 96) {
            long t = queue.poll();
            if (!inCode.test(t) || fm.getFunctionAt(space.getAddress(t)) != null) continue;
            Address tgt = space.getAddress(t);
            if (!splitOrCreateFunction(fm, space, t)) continue;
            found.add("0x" + Long.toHexString(t));
            Function nf = fm.getFunctionAt(tgt);
            println("ExportFunctions: 补建 pointer-table 函数 @0x" + Long.toHexString(t)
                    + " " + (nf != null ? nf.getName() : "?"));
            if (nf == null) continue;
            ghidra.program.model.listing.InstructionIterator it2 =
                    currentProgram.getListing().getInstructions(nf.getBody(), true);
            while (it2.hasNext()) {
                Instruction ins = it2.next();
                String mn = ins.getMnemonicString().toUpperCase();
                if (!mn.startsWith("CALL")) continue;
                for (ghidra.program.model.symbol.Reference ref : ins.getReferencesFrom()) {
                    long rt = ref.getToAddress().getOffset();
                    if (inCode.test(rt) && !covered.test(rt)) queue.add(rt);
                }
            }
        }
        println("ExportFunctions: pointer-table functions " + found.size()
                + " -> " + found);
        return found;
    }

    /**
     * G48b: 扫全部已反汇编指令, 对直接近 CALL (E8 rel16) 的目标做兜底建函数.
     *
     * 动机: Ghidra 对部分直接近调用只给出 func_0x... 未解析引用 (甚至没有
     * reference, 例如段内偏移跨 64K 边界或位于上一函数体尾部空隙后的入口),
     * 反编译伪代码里出现 `func_0x0002cca9(...)` 却没有对应 FUN_ 函数, 生成器
     * 只能补返回 0 的空桩 -> 运行时参数解析/分配器等关键子程序被跳过.
     * 判据只用机器码字节: CALL 指令最后 3 字节为 E8 rel16 -> 目标 = 指令尾 + rel.
     * 目标在镜像内且无函数入口时: 未被函数体覆盖 -> disassemble+CreateFunction;
     * 已被函数体吞并 -> splitOrCreateFunction 切开重建.
     */
    private void createUncoveredCallTargets(FunctionManager fm, AddressSpace space,
                                            long loadBase, long imgSize) {
        Set<Long> seen = new LinkedHashSet<>();
        int made = 0, failed = 0;
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            if (!ins.getMnemonicString().toUpperCase().equals("CALL")) continue;
            byte[] bs;
            try {
                bs = ins.getBytes();
            } catch (Exception e) {
                continue;
            }
            int L = bs.length;
            if (L < 3 || (bs[L - 3] & 0xff) != 0xe8) continue;
            int rel = (short) ((bs[L - 2] & 0xff) | ((bs[L - 1] & 0xff) << 8));
            long tgt = ins.getAddress().getOffset() + L + rel;
            if (tgt < loadBase || tgt >= loadBase + imgSize) continue;
            if (!seen.add(tgt)) continue;
            Address taddr = space.getAddress(tgt);
            if (fm.getFunctionAt(taddr) != null) continue;
            boolean covered = false;
            for (Function g : fm.getFunctions(true)) {
                if (g.getBody().contains(taddr)) { covered = true; break; }
            }
            try {
                if (covered) {
                    if (!splitOrCreateFunction(fm, space, tgt)) { failed++; continue; }
                } else {
                    if (currentProgram.getListing().getInstructionAt(taddr) == null) {
                        new DisassembleCommand(taddr, null, true).applyTo(currentProgram, monitor);
                    }
                    CreateFunctionCmd cc = new CreateFunctionCmd(taddr);
                    if (!cc.applyTo(currentProgram, monitor)) {
                        println("ExportFunctions: CALL 目标补建失败 @0x" + Long.toHexString(tgt)
                                + ": " + cc.getStatusMsg());
                        failed++;
                        continue;
                    }
                }
                made++;
                println("ExportFunctions: 补建 CALL 目标函数 @0x" + Long.toHexString(tgt)
                        + (covered ? " (切开)" : ""));
            } catch (Exception e) {
                failed++;
                println("ExportFunctions: CALL 目标补建异常 @0x" + Long.toHexString(tgt)
                        + ": " + e.getMessage());
            }
        }
        println("ExportFunctions: uncovered CALL targets created=" + made + " failed=" + failed);
    }

    /**
     * 把终止程序的 INT 21 (AH=4Ch 或 00h) 标为 RETURN 终结流 (G30).
     * Ghidra 把 INT 21 建模成带 fall-through 的 COMPUTED_CALL; 终止调用之后的
     * 字符串/填充 (5 样本共有的 Open Watcom 运行时副本: 版权串紧跟在 INT 21/4C
     * 之后) 会被 auto-analysis 线性反汇编并吞进函数体, 在字符串区产生重叠指令,
     * 使反编译直接失败 (find 12b8/1e68 等). 标终结后, 后续字节不再进入 CFG.
     * AH 识别: 向前最多 8 条找 MOV AH,imm8 / MOV AX,imm16 的高字节, 不跨基本块.
     */
    private void markTerminatingInt21() {
        ghidra.program.model.listing.InstructionIterator iIt =
                currentProgram.getListing().getInstructions(true);
        int marked = 0;
        while (iIt.hasNext()) {
            Instruction ins = iIt.next();
            if (!ins.getMnemonicString().equalsIgnoreCase("INT")) continue;
            ghidra.program.model.scalar.Scalar sc = ins.getScalar(0);
            if (sc == null || sc.getUnsignedValue() != 0x21) continue;
            Integer ah = null;
            Instruction b = ins;
            for (int k = 0; k < 8 && b != null; k++) {
                b = currentProgram.getListing().getInstructionBefore(b.getAddress());
                if (b == null) break;
                String bm = b.getMnemonicString().toUpperCase();
                if (bm.startsWith("INT") || bm.startsWith("CALL") || bm.startsWith("J")
                        || bm.startsWith("RET")) break;
                if (!bm.equals("MOV")) continue;
                ghidra.program.model.lang.Register r0 = b.getRegister(0);
                ghidra.program.model.scalar.Scalar v = b.getScalar(1);
                if (r0 == null || v == null) continue;
                String rn = r0.getName().toUpperCase();
                if (rn.equals("AH")) { ah = (int) v.getUnsignedValue(); break; }
                if (rn.equals("AX")) { ah = (int) ((v.getUnsignedValue() >> 8) & 0xff); break; }
            }
            if (ah != null && (ah == 0x4c || ah == 0x00)) {
                ins.setFlowOverride(FlowOverride.RETURN);
                marked++;
            }
        }
        println("ExportFunctions: 终止 INT21 (AH=4C/00) 标记数=" + marked);
    }

    private List<Object[]> scanInt21Calls(FunctionManager fm) {
        List<Object[]> out = new ArrayList<>();
        Memory mem = currentProgram.getMemory();
        ghidra.program.model.listing.InstructionIterator iIt =
                currentProgram.getListing().getInstructions(true);
        while (iIt.hasNext()) {
            Instruction ins = iIt.next();
            if (!ins.getMnemonicString().equalsIgnoreCase("INT")) continue;
            ghidra.program.model.scalar.Scalar sc = ins.getScalar(0);
            if (sc == null || sc.getUnsignedValue() != 0x21) continue;

            Integer ah = null;
            Integer dx = null;
            String preview = null;
            Instruction b = ins;
            for (int k = 0; k < 8 && b != null; k++) {
                b = currentProgram.getListing().getInstructionBefore(b.getAddress());
                if (b == null) break;
                String bm = b.getMnemonicString().toUpperCase();
                if (bm.startsWith("INT") || bm.startsWith("CALL") || bm.startsWith("J")) break;
                ghidra.program.model.lang.Register r0 = b.getRegister(0);
                if (bm.startsWith("MOV") && r0 != null) {
                    String rn = r0.getName().toUpperCase();
                    ghidra.program.model.scalar.Scalar v = b.getScalar(1);
                    if (v == null) continue;
                    if (rn.equals("AH") && ah == null) {
                        ah = (int) v.getUnsignedValue();
                    } else if (rn.equals("DX") && dx == null) {
                        dx = (int) v.getUnsignedValue();
                    }
                }
            }
            // AH=09h: DS:DX 指向 '$' 结尾字符串
            if (ah != null && ah == 0x09 && dx != null) {
                preview = readDxString(mem, dx);
            }
            Function fn = fm.getFunctionContaining(ins.getAddress());
            out.add(new Object[]{
                "0x" + Long.toHexString(ins.getAddress().getOffset()),
                ah,
                fn != null ? (Object) fn.getName() : null,
                dx,
                preview});
        }
        return out;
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

    // ---------------- G21: Watcom 跳表 (repne scas + cs:[di+disp] + jmp reg) 恢复 ----------------

    /**
     * 一次成功恢复的跳表元数据 (export JSON 的 switch_recovery 条目, p9 据此补 case 标签).
     */
    private static class SwitchMeta {
        Address jump;            // 间接跳转指令地址 (Ghidra flat)
        Function func;
        long tableBase;          // 模块内偏移
        List<Integer> words = new ArrayList<>();   // 表中 16 位目标偏移 (表序 = 索引序)
    }

    private final List<SwitchMeta> switchMetas = new ArrayList<>();

    private static boolean isBranchLike(String m) {
        String u = m.toUpperCase();
        return u.startsWith("J") || u.startsWith("CALL") || u.startsWith("RET")
                || u.startsWith("INT") || u.startsWith("LOOP") || u.equals("IRET");
    }

    /**
     * 识别 Watcom 16 位 switch 跳表分发: `mov reg, cs/es:[di+disp]; jmp reg`,
     * 表下标来自前面的 repne scasb/scasw 扫描 (CL=表长, DI=键表或 CX 下标).
     * Ghidra 反编译器对这类模式报 "Could not recover jumptable ... Too many branches",
     * 伪代码退化成 `(*(code *)*(undefined2 *)(idx*2+disp))()` (DS 相对读表 -> 段 0/数据区).
     * 这里从机器码恢复表项并按目标集写入 JumpTable override, 让反编译器重建真实 switch.
     * 返回 null 表示不是该模式 (模式不全时宁可不改, 交给常规流程).
     */
    private SwitchMeta analyzeWatcomSwitch(Instruction jmp, AddressSpace sp,
                                           long loadBase, long imgSize, Memory mem) {
        Object[] o0 = jmp.getOpObjects(0);
        if (o0.length != 1 || !(o0[0] instanceof Register)) return null;
        Register reg = (Register) o0[0];
        Instruction cur = jmp;
        Instruction load = null;
        for (int k = 0; k < 14; k++) {
            cur = currentProgram.getListing().getInstructionBefore(cur.getAddress());
            if (cur == null) break;
            String mn = cur.getMnemonicString().toUpperCase();
            if (isBranchLike(mn)) break;
            if (!mn.equals("MOV")) continue;
            Object[] dst = cur.getOpObjects(0);
            if (!(dst.length == 1 && dst[0] instanceof Register && dst[0].equals(reg))) continue;
            Object[] src = cur.getOpObjects(1);
            if (src.length < 2) break;
            boolean hasSeg = false, hasIdx = false, haveDisp = false;
            for (Object o : src) {
                if (o instanceof Register) {
                    String rn = ((Register) o).getName();
                    if (rn.equals("CS") || rn.equals("ES") || rn.equals("DS") || rn.equals("SS"))
                        hasSeg = true;
                    else
                        hasIdx = true;
                } else if (o instanceof Scalar) {
                    haveDisp = true;
                }
            }
            if (hasSeg && hasIdx && haveDisp) load = cur;
            break;
        }
        if (load == null) return null;
        long disp = 0;
        for (Object o : load.getOpObjects(1)) {
            if (o instanceof Scalar) disp = ((Scalar) o).getSignedValue();
        }
        Function jf = currentProgram.getFunctionManager().getFunctionContaining(load.getAddress());
        if (jf == null) return null;
        long fnEntry = jf.getEntryPoint().getOffset();
        Integer scanCount = null, diImm = null;
        int scasElem = 0;
        boolean diFromCx = false;
        Instruction p = load;
        for (int k = 0; k < 40; k++) {
            p = currentProgram.getListing().getInstructionBefore(p.getAddress());
            if (p == null || p.getAddress().getOffset() < fnEntry) break;
            String mn = p.getMnemonicString().toUpperCase();
            if (mn.startsWith("SCAS")) {
                scasElem = mn.startsWith("SCASW") ? 2 : 1;
                continue;
            }
            // 循环条件跳转 (repne/scas 循环回边) 允许跨过; 调用/返回/无条件跳转终止回溯
            if (mn.startsWith("CALL") || mn.startsWith("RET") || mn.startsWith("INT")
                    || mn.equals("JMP") || mn.equals("IRET") || mn.startsWith("LOOP")) break;
            if (!mn.equals("MOV")) continue;
            Object[] dst = p.getOpObjects(0);
            Object[] src = p.getOpObjects(1);
            if (dst.length != 1 || !(dst[0] instanceof Register)) continue;
            String rn = ((Register) dst[0]).getName();
            if (rn.equals("DI") && src.length == 1 && src[0] instanceof Register) {
                if (((Register) src[0]).getName().equals("CX")) diFromCx = true;
            } else if (rn.equals("DI") && src.length == 1 && src[0] instanceof Scalar) {
                if (diImm == null) diImm = (int) ((Scalar) src[0]).getUnsignedValue();
            } else if (rn.equals("CX") && src.length == 1 && src[0] instanceof Scalar) {
                if (scanCount == null) scanCount = (int) ((Scalar) src[0]).getUnsignedValue();
            }
        }
        if (scanCount == null || scanCount <= 0 || scanCount > 128) return null;
        long tableBase;
        if (diFromCx) tableBase = disp;
        else if (diImm != null && scasElem > 0) tableBase = diImm + scasElem + disp;
        else tableBase = disp;
        if (tableBase < 0 || tableBase + scanCount * 2L > imgSize) return null;
        SwitchMeta meta = new SwitchMeta();
        meta.jump = jmp.getAddress();
        meta.func = jf;
        meta.tableBase = tableBase;
        for (int i = 0; i < scanCount; i++) {
            long off;
            try {
                byte lo = mem.getByte(sp.getAddress(loadBase + tableBase + i * 2L));
                byte hi = mem.getByte(sp.getAddress(loadBase + tableBase + i * 2L + 1));
                off = (lo & 0xff) | ((hi & 0xff) << 8);
            } catch (Exception e) {
                return null;
            }
            if (off < 0 || off >= imgSize) return null;
            meta.words.add((int) off);
        }
        return meta;
    }

    /** 扫描全部 computed jmp reg, 对命中 Watcom 跳表的函数写 JumpTable override 并修复函数体. */
    private void recoverJumpTables(Memory mem, AddressSpace sp, long loadBase, long imgSize) {
        List<SwitchMeta> found = new ArrayList<>();
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            if (!ins.getMnemonicString().equalsIgnoreCase("JMP")) continue;
            if (!ins.getFlowType().isComputed()) continue;
            SwitchMeta meta = analyzeWatcomSwitch(ins, sp, loadBase, imgSize, mem);
            if (meta == null || meta.func == null) continue;
            found.add(meta);
        }
        FunctionManager fm = currentProgram.getFunctionManager();
        for (SwitchMeta meta : found) {
            List<Address> dests = new ArrayList<>();
            for (int w : meta.words) dests.add(sp.getAddress(loadBase + w));
            try {
                for (Address d : dests) {
                    Function fd = fm.getFunctionAt(d);
                    if (fd != null && fd.getEntryPoint().equals(d) && !fd.equals(meta.func)) {
                        println("ExportFunctions: 跳表目标 " + d + " 原为独立函数 "
                                + fd.getName() + ", 合并入 " + meta.func.getName());
                        fm.removeFunction(d);
                    }
                    if (currentProgram.getListing().getInstructionAt(d) == null) {
                        new DisassembleCommand(d, null, true).applyTo(currentProgram, monitor);
                    }
                }
                JumpTable jt = new JumpTable(meta.jump, new ArrayList<>(dests), true, 0);
                jt.writeOverride(meta.func);
                Instruction fi = currentProgram.getListing()
                        .getInstructionAt(meta.func.getEntryPoint());
                if (fi != null) {
                    CreateFunctionCmd.fixupFunctionBody(currentProgram, fi, monitor);
                }
                println("ExportFunctions: G21 switch override jump=0x"
                        + Long.toHexString(meta.jump.getOffset() - loadBase)
                        + " func=" + meta.func.getName()
                        + " table=0x" + Long.toHexString(meta.tableBase)
                        + " entries=" + meta.words.size());
                switchMetas.add(meta);
            } catch (Exception e) {
                println("ExportFunctions: G21 switch override 失败 jump=" + meta.jump
                        + ": " + e.getMessage());
            }
        }
        println("ExportFunctions: G21 switch 恢复 " + switchMetas.size() + " 处");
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

        // 装载块基址 (MZ 导入时 image_base 可能为 0, 装载镜像在独立块):
        // Ghidra MZ loader 会按段边界切分镜像 (实测 multiseg: CODE_0@0x10000
        // + CODE_1@0x10040), 不能取最大块 —— 取 >=0x10000 的已初始化块最小起点,
        // 保证函数地址 - load_base = 装载模块内偏移
        Memory mem0 = currentProgram.getMemory();
        long loadBase = currentProgram.getImageBase().getOffset();
        long minCode = Long.MAX_VALUE;
        for (MemoryBlock blk : mem0.getBlocks()) {
            if (blk.isInitialized() && blk.getStart().getOffset() >= 0x10000L
                    && blk.getStart().getOffset() < minCode) {
                minCode = blk.getStart().getOffset();
            }
        }
        if (minCode != Long.MAX_VALUE) {
            loadBase = minCode;
        }

        FunctionManager fm = currentProgram.getFunctionManager();
        Memory mem = currentProgram.getMemory();
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        // 多段修复: far call/jmp 目标未建函数时补建 (须在函数收集前)
        long imgSize = 0;
        for (MemoryBlock blk : mem0.getBlocks()) {
            if (blk.isInitialized()) {
                imgSize = Math.max(imgSize, blk.getEnd().getOffset() - loadBase + 1);
            }
        }
        markTerminatingInt21();
        // G21: 先恢复 Watcom 跳表 switch (override + 合并 case 块), 再做 far 目标补建,
        // 避免跳表目标被误当独立函数切开
        recoverJumpTables(mem, space, loadBase, imgSize);
        createMissingFarTargets(fm, mem, loadBase, imgSize);
        // P13/G31: 数据段里的代码指针表 (Watcom init/exit 记录等) 指向的函数
        // 没有直接 CALL 引用, auto-analysis 不会建函数 -> 导出缺失 -> recon 启动
        // 链 (如 argv 初始化) 整体丢失. 这里按表结构自动发现并补建函数 (含递归
        // 跟进其直接 CALL 目标), 属于通用能力, 不针对具体样本/地址.
        List<String> ptrTableFns = recoverPointerTableFunctions(fm, mem, loadBase, imgSize);
        // G48b: 兜底补建所有未被识别的直接近 CALL 目标 (func_0x... 伪符号)
        createUncoveredCallTargets(fm, space, loadBase, imgSize);
        // G30: Ghidra 默认把 MZ 函数建模为 __cdecl16near (参数全在栈上), 而样本是
        // Watcom 16 位代码, 参数经由 AX/BX/CX/DX 寄存器传递. 默认约定下 CALL 的输入
        // 不含这些寄存器: (1) 形如 LEA BX,[BP-x]; CALL helper 的传址调用里, 指针
        // 被当成死值, 反编译器误以为栈槽在调用后不变 -> 常量传播把分支折叠成常量
        // -> "Removing unreachable block" 丢块 (find f_0f2e: 删 28 块, swi(0x21)
        // 6->2). (2) 调用者看不到寄存器参数/返回值. 统一为 __regcall (输入 AX,BX,
        // CX,DX) 后伪代码基本块完整, 指针参数能被正确识别.
        for (Function f : fm.getFunctions(true)) {
            if (f.isThunk()) continue;
            try {
                f.setCallingConvention("__regcall");
            } catch (Exception e) {
                println("ExportFunctions: setCallingConvention 失败 " + f.getName()
                        + ": " + e.getMessage());
            }
        }
        StringBuilder json = new StringBuilder(1 << 20);
        json.append("{\n  \"program\": {\"name\": \"")
            .append(esc(currentProgram.getName()))
            .append("\", \"language\": \"")
            .append(esc(currentProgram.getLanguageID().toString()))
            .append("\", \"image_base\": \"0x")
            .append(Long.toHexString(currentProgram.getImageBase().getOffset()))
            .append("\", \"load_base\": \"0x")
            .append(Long.toHexString(loadBase))
            .append("\"},\n");

        // 内存块 dump (诊断 Ghidra MZ loader 的分段布局)
        json.append("  \"memory_blocks\": [\n");
        boolean firstBlk = true;
        for (MemoryBlock blk : mem0.getBlocks()) {
            if (!firstBlk) json.append(",\n");
            firstBlk = false;
            json.append("    {\"name\": \"").append(esc(blk.getName()))
                .append("\", \"start\": \"0x").append(Long.toHexString(blk.getStart().getOffset()))
                .append("\", \"end\": \"0x").append(Long.toHexString(blk.getEnd().getOffset()))
                .append("\", \"initialized\": ").append(blk.isInitialized()).append("}");
        }
        json.append("\n  ],\n");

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

            // 探针信息 (M4.5): 入口前 4 条指令的长度/助记符/字节 —— stub 探针
            // 补丁器用它判定入口字节组是否可安全搬移 (无相对分支/边界对齐)
            StringBuilder probe = new StringBuilder();
            {
                List<String> lens = new ArrayList<>();
                List<String> mnems = new ArrayList<>();
                StringBuilder hex = new StringBuilder();
                Address a = f.getEntryPoint();
                for (int k = 0; k < 4; k++) {
                    Instruction i2 = currentProgram.getListing().getInstructionAt(a);
                    if (i2 == null) break;
                    lens.add(String.valueOf(i2.getLength()));
                    mnems.add("\"" + esc(i2.getMnemonicString()) + "\"");
                    try {
                        byte[] bs = new byte[i2.getLength()];
                        currentProgram.getMemory().getBytes(a, bs);
                        for (byte bb : bs) hex.append(String.format("%02X", bb));
                    } catch (Exception e) { break; }
                    a = a.add(i2.getLength());
                }
                probe.append("\"probe\": {\"lens\": [").append(String.join(",", lens))
                    .append("], \"mnems\": [").append(String.join(",", mnems))
                    .append("], \"bytes\": \"").append(hex).append("\"}");
            }

            // P13/G28: 调用点寄存器赋值证据。Ghidra 的 __regcall 数据流常丢失
            // 实参 (find: CALL FUN_1000_0aea 前 MOV AX,DX 却在伪代码里写成
            // FUN_1000_0aea())。导出每条 CALL 前的寄存器写入, 供生成器按
            // ABI 恢复参数 —— 通用机制, 不针对具体函数/地址。
            StringBuilder calls = new StringBuilder();
            {
                List<String> callObjs = new ArrayList<>();
                if (f.getBody() != null) {
                    InstructionIterator insIt = currentProgram.getListing().getInstructions(f.getBody(), true);
                    List<Instruction> insns = new ArrayList<>();
                    while (insIt.hasNext()) insns.add(insIt.next());
                    for (int ix = 0; ix < insns.size(); ix++) {
                        Instruction ins = insns.get(ix);
                        if (!ins.getMnemonicString().toUpperCase().startsWith("CALL")) continue;
                        StringBuilder regs = new StringBuilder();
                        java.util.Set<String> seen = new java.util.LinkedHashSet<>();
                        for (int b = ix - 1; b >= 0 && b >= ix - 10; b--) {
                            Instruction prev = insns.get(b);
                            String mn = prev.getMnemonicString().toUpperCase();
                            if (!mn.equals("MOV") && !mn.equals("LEA") && !mn.equals("XOR")) continue;
                            if (prev.getNumOperands() < 2) continue;
                            Object[] dstObjs = prev.getOpObjects(0);
                            if (dstObjs.length == 0 || !(dstObjs[0] instanceof Register)) continue;
                            String reg = ((Register) dstObjs[0]).getName();
                            if (!java.util.Arrays.asList("AX","BX","CX","DX","SI","DI","ES","DS","AL","DL","AH","DH","BL","CL").contains(reg)) continue;
                            if (!seen.add(reg)) continue; // 每个寄存器只留最近一次写入
                            String src;
                            try { src = prev.getOpObjects(1)[0].toString(); }
                            catch (Exception e) { src = prev.toString(); }
                            if (regs.length() > 0) regs.append(";");
                            regs.append(esc(reg)).append("=").append(esc(src));
                        }
                        // 栈上传参 (cdecl/varargs): call 前紧邻的连续 PUSH 序列,
                        // 按机器码顺序记录源操作数 (从右到左的参数顺序)。
                        StringBuilder stack = new StringBuilder();
                        for (int b = ix - 1; b >= 0 && b >= ix - 12; b--) {
                            Instruction prev = insns.get(b);
                            String mn = prev.getMnemonicString().toUpperCase();
                            if (!mn.startsWith("PUSH")) break;
                            String src;
                            try { src = prev.getOpObjects(0)[0].toString(); }
                            catch (Exception e) { src = prev.toString(); }
                            if (stack.length() > 0) stack.append(";");
                            stack.append(esc(src));
                        }
                        String target = "";
                        Object[] callOps = ins.getOpObjects(0);
                        if (callOps.length > 0) target = callOps[0].toString();
                        callObjs.add("{\"at\":\"0x" + Long.toHexString(ins.getAddress().getOffset())
                            + "\",\"target\":\"" + esc(target)
                            + "\",\"regs\":\"" + regs
                            + "\",\"stack\":\"" + stack + "\"}");
                    }
                }
                calls.append("[").append(String.join(",", callObjs)).append("]");
            }

            // G55: 每个 CALL 指令处「机器寄存器 -> Ghidra HighVariable 名」快照.
            // 背景: Ghidra 对 `push cs; call near` 的未知远调用 (func_0x...) 常丢掉
            // 寄存器实参 (如 lea ax,[di+2] 被当死代码删掉), 但 pcode 中仍保留 DI/BX
            // 等寄存器当时对应的 C 局部变量名 (HighVariable). 生成器用机器码恢复
            // 出寄存器表达式后, 借助此快照把寄存器叶节点替换成生成 C 里的变量名.
            StringBuilder regHigh = new StringBuilder();
            {
                java.util.Map<String, java.util.Map<String, String>> snaps = new java.util.TreeMap<>();
                try {
                    HighFunction hf = res != null ? res.getHighFunction() : null;
                    if (hf != null) {
                        java.util.Map<String, String> cur = new java.util.LinkedHashMap<>();
                        java.util.Iterator<PcodeOpAST> oi = hf.getPcodeOps();
                        while (oi.hasNext()) {
                            PcodeOpAST o = oi.next();
                            int opc = o.getOpcode();
                            if (opc == PcodeOp.CALL || opc == PcodeOp.CALLIND) {
                                long a = o.getSeqnum().getTarget().getOffset();
                                snaps.put("0x" + Long.toHexString(a),
                                          new java.util.LinkedHashMap<>(cur));
                            }
                            Varnode ov = o.getOutput();
                            if (ov != null && ov.isRegister()) {
                                Register rg = currentProgram.getRegister(ov.getAddress());
                                if (rg != null) {
                                    HighVariable hv = ov.getHigh();
                                    String nm = hv == null ? null : hv.getName();
                                    if (nm != null && !nm.isEmpty() && !nm.equals("UNNAMED")
                                            && nm.matches("[A-Za-z_][A-Za-z0-9_]*")) {
                                        cur.put(rg.getName(), nm);
                                    } else {
                                        cur.remove(rg.getName());
                                    }
                                }
                            }
                        }
                    }
                } catch (Exception e) {
                    println("ExportFunctions: reg_high dump failed " + f.getName() + ": " + e.getMessage());
                }
                regHigh.append("{");
                boolean firstS = true;
                for (java.util.Map.Entry<String, java.util.Map<String, String>> en : snaps.entrySet()) {
                    if (!firstS) regHigh.append(",");
                    firstS = false;
                    regHigh.append("\"").append(en.getKey()).append("\":{");
                    boolean firstR = true;
                    for (java.util.Map.Entry<String, String> r : en.getValue().entrySet()) {
                        if (!firstR) regHigh.append(",");
                        firstR = false;
                        regHigh.append("\"").append(r.getKey()).append("\":\"")
                               .append(esc(r.getValue())).append("\"");
                    }
                    regHigh.append("}");
                }
                regHigh.append("}");
            }

            fnJson.add(new String[]{
                esc(f.getName()),
                "0x" + Long.toHexString(f.getEntryPoint().getOffset()),
                String.valueOf(bodyLen),
                String.valueOf(f.isThunk()),
                esc(code),
                probe.toString(),
                calls.toString(),
                regHigh.toString()});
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

        // 静态 INT21 语义 (M4: MOV AH,imm 回溯)
        List<Object[]> int21calls = scanInt21Calls(fm);
        println("ExportFunctions: static int21 calls=" + int21calls.size());
        json.append("  \"int21_static\": [\n");
        for (int i = 0; i < int21calls.size(); i++) {
            Object[] c = int21calls.get(i);
            if (i > 0) json.append(",\n");
            json.append("    {\"addr\": \"").append(c[0]).append("\", \"ah\": ")
                .append(c[1] != null ? String.valueOf(c[1]) : "null")
                .append(", \"function\": ")
                .append(c[2] != null ? "\"" + esc(String.valueOf(c[2])) + "\"" : "null")
                .append(", \"dx\": ")
                .append(c[3] != null ? String.valueOf(c[3]) : "null")
                .append(", \"string\": ")
                .append(c[4] != null ? "\"" + esc(String.valueOf(c[4])) + "\"" : "null")
                .append("}");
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

        json.append("  \"pointer_table_functions\": [");
        for (int i = 0; i < ptrTableFns.size(); i++) {
            if (i > 0) json.append(", ");
            json.append("\"").append(esc(ptrTableFns.get(i))).append("\"");
        }
        json.append("],\n");

        json.append("  \"switch_recovery\": [\n");
        for (int i = 0; i < switchMetas.size(); i++) {
            SwitchMeta m = switchMetas.get(i);
            if (i > 0) json.append(",\n");
            json.append("    {\"jump\": \"0x")
                .append(Long.toHexString(m.jump.getOffset()))
                .append("\", \"function\": \"").append(esc(m.func.getName()))
                .append("\", \"table\": \"0x")
                .append(Long.toHexString(loadBase + m.tableBase))
                .append("\", \"entries\": ").append(m.words.size())
                .append(", \"words\": [");
            for (int k = 0; k < m.words.size(); k++) {
                if (k > 0) json.append(", ");
                json.append(m.words.get(k));
            }
            json.append("]}");
        }
        json.append("\n  ],\n");

        json.append("  \"functions\": [\n");
        for (int i = 0; i < fnJson.size(); i++) {
            String[] f = fnJson.get(i);
            if (i > 0) json.append(",\n");
            json.append("    {")
                .append("\"name\": \"").append(f[0]).append("\", ")
                .append("\"entry\": \"").append(f[1]).append("\", ")
                .append("\"size\": ").append(f[2]).append(", ")
                .append("\"isThunk\": ").append(f[3]).append(", ")
                .append(f[5]).append(", ")
                .append("\"calls\": ").append(f[6]).append(", ")
                .append("\"reg_high_at_calls\": ").append(f[7]).append(", ")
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
