package com.aegisj.adversary;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/** Reads the exact successes/failures recorded by scripts/build-adversary.ps1. */
final class ToolDiscovery {
    record BuildEntry(String status, String command, String error) {
    }

    private final Map<String, BuildEntry> entries = new HashMap<>();
    private final Path adversaryDir;

    private ToolDiscovery(Path adversaryDir) {
        this.adversaryDir = adversaryDir;
    }

    static ToolDiscovery load(Path adversaryDir) {
        ToolDiscovery d = new ToolDiscovery(adversaryDir);
        Path file = adversaryDir.resolve("build").resolve("tools-status.tsv");
        try {
            if (Files.isRegularFile(file)) {
                for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                    String[] parts = line.split("\\t", 4);
                    if (parts.length >= 4) {
                        d.entries.put(parts[0], new BuildEntry(parts[1], parts[2], parts[3]));
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("[aegisj-adversary] cannot read tool status: " + e.getMessage());
        }
        return d;
    }

    Path dir() { return adversaryDir; }
    Path jars() { return adversaryDir.resolve("jars"); }
    Path build() { return adversaryDir.resolve("build"); }

    Path jar(String name) { return jars().resolve(name); }
    Path builtJar(String name) { return build().resolve(name); }

    BuildEntry entry(String id) {
        return entries.getOrDefault(id, new BuildEntry("UNKNOWN", "", "no tools-status.tsv entry"));
    }

    boolean isBlocked(String id) {
        return "BLOCKED".equals(entry(id).status());
    }

    /** Adds a BLOCKED finding with the exact command and error from the build script. */
    ToolResult blockedResult(String id, String kind) {
        BuildEntry e = entry(id);
        ToolResult r = new ToolResult(id, kind)
                .status(ToolResult.Status.BLOCKED)
                .command(e.command())
                .output(e.error());
        r.add(new Finding(id, "build", id, Finding.Category.BLOCKED,
                "tool not built/downloaded", e.command() + " -> " + e.error()));
        return r;
    }
}
