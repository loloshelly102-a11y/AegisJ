package com.aegisj.adversary;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Machine-readable JSON report for one protected artifact. */
public final class AdversaryReport {
    private final String artifact;
    private final String created = Instant.now().toString();
    private final boolean ciMode;
    private final boolean runExternalTools;
    private final boolean failOnReadableDecompilation;
    private final String workDir;
    private final List<ToolResult> tools = new ArrayList<>();
    private final List<String> expectedConstants = new ArrayList<>();
    private Path reportPath;

    public AdversaryReport(String artifact, boolean ciMode, boolean runExternalTools,
                           boolean failOnReadableDecompilation, String workDir) {
        this.artifact = artifact;
        this.ciMode = ciMode;
        this.runExternalTools = runExternalTools;
        this.failOnReadableDecompilation = failOnReadableDecompilation;
        this.workDir = workDir;
    }

    public void add(ToolResult result) { tools.add(result); }
    public void addAll(List<ToolResult> results) { tools.addAll(results); }
    public void expectedConstants(List<String> values) { expectedConstants.addAll(values); }
    public Path reportPath() { return reportPath; }
    public String workDir() { return workDir; }
    public List<ToolResult> tools() { return tools; }

    public List<Finding> findings() {
        List<Finding> all = new ArrayList<>();
        for (ToolResult tool : tools) all.addAll(tool.findings());
        return all;
    }

    public int count(Finding.Category category) {
        int n = 0;
        for (Finding f : findings()) if (f.category() == category) n++;
        return n;
    }

    public boolean readableDecompilation() {
        for (Finding f : findings()) if (f.category() == Finding.Category.READABLE) return true;
        return false;
    }

    /** Verdict is FAIL when the fail-closed decompiler gate trips. */
    public String verdict() {
        return failOnReadableDecompilation && readableDecompilation() ? "FAIL" : "PASS";
    }

    public void write(Path path) {
        try {
            Files.createDirectories(path.toAbsolutePath().getParent());
            Files.writeString(path, toJson(), StandardCharsets.UTF_8);
            this.reportPath = path.toAbsolutePath().normalize();
        } catch (Exception e) {
            System.err.println("[aegisj-adversary] cannot write report " + path + ": " + e.getMessage());
            this.reportPath = path;
        }
    }

    public String toJson() {
        StringBuilder sb = new StringBuilder("{\n");
        sb.append("  \"schema\": \"aegisj.adversary.v1\",\n");
        sb.append("  \"artifact\": ").append(Json.quote(artifact)).append(",\n");
        sb.append("  \"created\": ").append(Json.quote(created)).append(",\n");
        sb.append("  \"ciMode\": ").append(ciMode).append(",\n");
        sb.append("  \"runExternalTools\": ").append(runExternalTools).append(",\n");
        sb.append("  \"failOnReadableDecompilation\": ").append(failOnReadableDecompilation).append(",\n");
        sb.append("  \"workDir\": ").append(Json.quote(workDir)).append(",\n");
        sb.append("  \"expectedConstants\": [");
        for (int i = 0; i < expectedConstants.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(Json.quote(expectedConstants.get(i)));
        }
        sb.append("],\n");
        sb.append("  \"tools\": [\n");
        for (int i = 0; i < tools.size(); i++) {
            sb.append("    ").append(tools.get(i).toJson());
            if (i + 1 < tools.size()) sb.append(',');
            sb.append('\n');
        }
        sb.append("  ],\n");
        sb.append("  \"summary\": {\n");
        sb.append("    \"detected\": ").append(count(Finding.Category.DETECTED)).append(",\n");
        sb.append("    \"aborted\": ").append(count(Finding.Category.ABORTED)).append(",\n");
        sb.append("    \"wrongConstants\": ").append(count(Finding.Category.WRONG_CONSTANT)).append(",\n");
        sb.append("    \"readable\": ").append(count(Finding.Category.READABLE)).append(",\n");
        sb.append("    \"unreadable\": ").append(count(Finding.Category.UNREADABLE)).append(",\n");
        sb.append("    \"blocked\": ").append(count(Finding.Category.BLOCKED)).append(",\n");
        sb.append("    \"readableDecompilation\": ").append(readableDecompilation()).append(",\n");
        sb.append("    \"verdict\": ").append(Json.quote(verdict())).append('\n');
        sb.append("  },\n");
        sb.append("  \"reportPath\": ").append(Json.quote(String.valueOf(reportPath))).append('\n');
        return sb.append("}\n").toString();
    }
}
