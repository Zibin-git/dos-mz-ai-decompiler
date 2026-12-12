// Ghidra headless 伪代码导出脚本 (postScript)
// 用法: analyzeHeadless <proj> <name> -import <exe> -scriptPath <本目录> -postScript ExportFunctions.java <输出json路径> -deleteProject
// @category DOS.Decompiler
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.address.Address;

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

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

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "analysis_out/ghidra_export.json";
        println("ExportFunctions: output -> " + outPath);

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        FunctionManager fm = currentProgram.getFunctionManager();
        StringBuilder json = new StringBuilder(1 << 20);
        json.append("{\n  \"program\": {\"name\": \"")
            .append(esc(currentProgram.getName()))
            .append("\", \"language\": \"")
            .append(esc(currentProgram.getLanguageID().toString()))
            .append("\"},\n");

        // 字符串常量
        json.append("  \"strings\": [\n");
        boolean firstS = true;
        DataIterator dIt = currentProgram.getListing().getDefinedData(true);
        while (dIt.hasNext()) {
            Data d = dIt.next();
            Object v = d.getValue();
            if (v instanceof String && ((String) v).length() > 0) {
                if (!firstS) json.append(",\n");
                firstS = false;
                json.append("    {\"addr\": \"0x").append(String.format("%x", d.getAddress().getOffset()))
                    .append("\", \"value\": \"").append(esc((String) v)).append("\"}");
            }
        }
        json.append("\n  ],\n");

        // 函数 + 伪代码
        json.append("  \"functions\": [\n");
        FunctionIterator it = fm.getFunctions(true);
        boolean first = true;
        while (it.hasNext()) {
            Function f = it.next();
            DecompileResults res = decomp.decompileFunction(f, 30, monitor);
            String code = res != null && res.decompileCompleted()
                    ? res.getDecompiledFunction().getC() : "// 反编译失败: " + (res != null ? res.getErrorMessage() : "timeout");
            long bodyLen = f.getBody() != null ? f.getBody().getNumAddresses() : 0;
            if (!first) json.append(",\n");
            first = false;
            json.append("    {")
                .append("\"name\": \"").append(esc(f.getName())).append("\", ")
                .append("\"entry\": \"0x").append(String.format("%x", f.getEntryPoint().getOffset())).append("\", ")
                .append("\"size\": ").append(bodyLen).append(", ")
                .append("\"isThunk\": ").append(f.isThunk()).append(", ")
                .append("\"pseudocode\": \"").append(esc(code)).append("\"}");
        }
        json.append("\n  ]\n}\n");

        Files.createDirectories(Paths.get(outPath).getParent());
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(Paths.get(outPath), StandardCharsets.UTF_8))) {
            w.print(json);
        }
        println("ExportFunctions: done, functions=" + fm.getFunctionCount());
    }
}
