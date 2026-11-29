package com.aegisj.adversary;

import java.util.ArrayList;
import java.util.List;

/** Outcome of a single external tool invocation, including the exact command line. */
public final class ToolResult {
    public enum Status { OK, ABORTED, BLOCKED, TIMEOUT, ERROR, SKIPPED }

    private final String id;
    private final String kind;
    private Status status;
    private String command = "";
    private Integer exitCode;
    private long durationMs;
    private String output = "";
    private final List<Finding> findings = new ArrayList<>();

    public ToolResult(String id, String kind) {
        this.id = id;
        this.kind = kind;
    }

    public String id() { return id; }
    public String kind() { return kind; }
    public Status status() { return status; }
    public String command() { return command; }
    public Integer exitCode() { return exitCode; }
    public long durationMs() { return durationMs; }
    public String output() { return output; }
    public List<Finding> findings() { return findings; }

    public ToolResult status(Status status) { this.status = status; return this; }
    public ToolResult command(String command) { this.command = command; return this; }
    public ToolResult exitCode(Integer exitCode) { this.exitCode = exitCode; return this; }
    public ToolResult durationMs(long durationMs) { this.durationMs = durationMs; return this; }
    public ToolResult output(String output) { this.output = output; return this; }

    public ToolResult add(Finding finding) {
        findings.add(finding);
        return this;
    }

    public ToolResult addAll(List<Finding> list) {
        findings.addAll(list);
        return this;
    }

    public String toJson() {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"id\":").append(Json.quote(id));
        sb.append(",\"kind\":").append(Json.quote(kind));
        sb.append(",\"status\":").append(Json.quote(status == null ? "UNKNOWN" : status.name()));
        sb.append(",\"command\":").append(Json.quote(command));
        sb.append(",\"exitCode\":").append(exitCode == null ? "null" : exitCode);
        sb.append(",\"durationMs\":").append(durationMs);
        sb.append(",\"output\":").append(Json.quote(Json.oneLine(output, 3000)));
        sb.append(",\"findings\":[");
        for (int i = 0; i < findings.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(findings.get(i).toJson());
        }
        return sb.append("]}").toString();
    }
}
