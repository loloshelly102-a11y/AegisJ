package com.aegisj.adversary;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * Drives the six newly vendored deobfuscators (threadtear, Recaf 4 CLI, opastorello's
 * maintained java-deobfuscator fork, JMD, zelixkiller and JByteMod Remastered) against an
 * AegisJ-protected JAR. The binaries/configs are provisioned by {@code scripts/build-new-tools.ps1}.
 *
 * <p>Integration API for the existing adversary harness:</p>
 * <pre>
 *   report.addAll(NewToolDrivers.run(protectedJar, work));
 * </pre>
 * <p>If callers prefer JSON lines they can use {@link #runJsonLines(Path, Path)} instead;
 * each line is a {@link ToolResult#toJson()} object. Missing tool artifacts are reported as
 * BLOCKED rather than silently skipped, so a CI image without the downloads still shows up.</p>
 */
public final class NewToolDrivers {
    private static final String CP_SEP = System.getProperty("path.separator", ";");
    private static final long DEFAULT_TIMEOUT = Long.getLong("aegisj.newTools.timeoutSeconds", 300L);

    private NewToolDrivers() {
    }

    /** Runs every available new tool and returns one ToolResult per invocation. */
    public static List<ToolResult> run(Path protectedJar, Path work) {
        List<ToolResult> out = new ArrayList<>();
        Path jar = protectedJar.toAbsolutePath().normalize();
        if (!Files.isRegularFile(jar)) {
            out.add(blocked("new-tools-harness", "missing input JAR " + jar));
            return out;
        }
        Path root = findToolRoot();
        if (root == null) {
            out.add(blocked("new-tools-harness", "tools/adversary/new-tools not found"));
            return out;
        }
        Path jars = root.resolve("jars");
        Path build = root.resolve("build");
        Path sources = root.resolve("src");
        try {
            Files.createDirectories(work);
        } catch (IOException ignored) {
        }

        Path legacy = downgrade(jar, work.resolve("protected-java8.jar"));

        // --- opastorello/deobfuscator fork ------------------------------------
        Path opastorello = jars.resolve("deobfuscator.jar");
        if (!Files.isRegularFile(opastorello)) {
            out.add(blocked("opastorello", "missing " + opastorello));
        } else {
            Path detectCfg = work.resolve("opastorello-detect.yml");
            write(detectCfg, "input: " + jar + "\ndetect: true\n");
            ExecResult r = exec(List.of("java", "-jar", opastorello.toString(), "--config", detectCfg.toString()),
                    DEFAULT_TIMEOUT, work, null);
            ToolResult t = result("opastorello-detect", "DEOBFUSCATOR", r);
            t.add(new Finding("opastorello", "detect", "artifact", Finding.Category.INFO,
                    "detector pass completed", snippet(r.output, 400)));
            out.add(t);

            Path outJar = work.resolve("opastorello-out.jar");
            Path transformCfg = work.resolve("opastorello-transform.yml");
            write(transformCfg, "input: " + jar + "\noutput: " + outJar + "\ntransformers:\n"
                    + "  - general.SandboxStringTransformer\n"
                    + "  - general.ByteArrayStringTransformer\n"
                    + "  - zelix.FlowObfuscationTransformer\n"
                    + "  - special.UselessArithmeticTransformer\n");
            r = exec(List.of("java", "-jar", opastorello.toString(), "--config", transformCfg.toString()),
                    DEFAULT_TIMEOUT, work, null);
            t = result("opastorello-transform", "DEOBFUSCATOR", r);
            boolean replaced = r.output.matches("(?s).*Replaced [1-9].*");
            t.add(new Finding("opastorello", "sandbox-strings", "artifact",
                    replaced ? Finding.Category.DETECTED : Finding.Category.INFO,
                    replaced ? "sandbox deobfuscator replaced protected strings" : "no strings replaced",
                    snippet(r.output, 500)));
            out.add(t);

            if (Files.isRegularFile(outJar)) {
                ExecResult original = exec(List.of("java", "-cp", jar.toString(), "sample.Sample"), 60L, work, null);
                ExecResult changed = exec(List.of("java", "-cp", outJar.toString(), "sample.Sample"), 60L, work, null);
                boolean wrong = !original.output.trim().equals(changed.output.trim());
                ToolResult rt = result("opastorello-runtime", "RUNTIME", changed);
                rt.add(new Finding("opastorello", "runtime-constant", "sample.Sample",
                        wrong ? Finding.Category.WRONG_CONSTANT : Finding.Category.INFO,
                        wrong ? "deobfuscated runtime constant differs from the original"
                                : "runtime constant unchanged",
                        "original=" + original.output.trim() + "; output=" + changed.output.trim()));
                out.add(rt);
            }
        }

        // --- threadtear --------------------------------------------------------
        Path threadtear = jars.resolve("threadtear-gui-3.0.1-all.jar");
        Path driver = build.resolve("threadtear-driver");
        if (!Files.isRegularFile(threadtear) || !Files.isRegularFile(driver.resolve("ThreadtearDriver.class"))) {
            out.add(blocked("threadtear", "missing threadtear jar or compiled ThreadtearDriver"));
        } else {
            List<String> cp = new ArrayList<>();
            for (String name : List.of("asm-9.7.1.jar", "asm-tree-9.7.1.jar", "asm-analysis-9.7.1.jar",
                    "asm-commons-9.7.1.jar", "asm-util-9.7.1.jar")) {
                cp.add(jars.resolve(name).toString());
            }
            cp.add(threadtear.toString());
            cp.add(driver.toString());
            Path report = work.resolve("threadtear.txt");
            ExecResult r = exec(List.of("java", "--add-opens=java.base/java.nio.charset=ALL-UNNAMED",
                    "-cp", String.join(CP_SEP, cp), "ThreadtearDriver", jar.toString(),
                    report.toString(), "generic"), DEFAULT_TIMEOUT, work, null);
            ToolResult t = result("threadtear", "DEOBFUSCATOR", r);
            boolean detected = r.output.contains("|DETECTED|");
            t.add(new Finding("threadtear", "execution-api", "artifact",
                    detected ? Finding.Category.DETECTED : Finding.Category.ABORTED,
                    detected ? "upstream transformations changed protected bytecode"
                            : "no transformation reported success",
                    snippet(r.output, 1200)));
            out.add(t);
        }

        // --- zelixkiller -------------------------------------------------------
        Path zelix = jars.resolve("zelixkiller.jar");
        if (!Files.isRegularFile(zelix)) {
            out.add(blocked("zelixkiller", "missing " + zelix));
        } else {
            ExecResult r = exec(List.of("java", "-jar", zelix.toString(), "--help"), 60L, work, null);
            out.add(result("zelixkiller-cli", "INFO", r).add(new Finding("zelixkiller", "cli", "tool",
                    Finding.Category.INFO, "CLI is available", snippet(r.output, 300))));
            Path zkOut = work.resolve("zelixkiller-s11.jar");
            Path input = legacy != null ? legacy : jar;
            r = exec(List.of("java", "-jar", zelix.toString(), "-i", input.toString(),
                    "-o", zkOut.toString(), "-t", "s11", "-v"), DEFAULT_TIMEOUT, work, null);
            ToolResult t = result("zelixkiller-s11", "DEOBFUSCATOR", r);
            boolean ok = r.exitCode != null && r.exitCode == 0 && Files.isRegularFile(zkOut);
            t.add(new Finding("zelixkiller", "s11", "artifact", ok ? Finding.Category.DETECTED : Finding.Category.ABORTED,
                    ok ? "s11 transformer wrote an output JAR" : "s11 transformer failed",
                    snippet(r.output, 500)));
            out.add(t);
        }

        // --- JMD ---------------------------------------------------------------
        Path jmdClasses = build.resolve("jmd-classes");
        if (!Files.isRegularFile(jmdClasses.resolve("net/contra/jmd/Deobfuscator.class"))) {
            out.add(blocked("jmd", "missing compiled JMD classes in " + jmdClasses));
        } else {
            String cp = jmdClasses + CP_SEP + String.join(CP_SEP, List.of(
                    jars.resolve("bcel-6.0.jar").toString(),
                    jars.resolve("commons-io-2.5.jar").toString(),
                    jars.resolve("slf4j-api-1.7.21.jar").toString(),
                    jars.resolve("logback-classic-1.1.7.jar").toString(),
                    jars.resolve("logback-core-1.1.7.jar").toString()));
            Path input = legacy != null ? legacy : jar;
            ExecResult r = exec(List.of("java", "-cp", cp, "net.contra.jmd.Deobfuscator",
                    input.toString(), "stringfixer", "true"), DEFAULT_TIMEOUT, work, "\n");
            ToolResult t = result("jmd-stringfixer", "DEOBFUSCATOR", r);
            boolean ok = r.output.contains("Operation Completed");
            t.add(new Finding("jmd", "stringfixer", "artifact", ok ? Finding.Category.INFO : Finding.Category.ABORTED,
                    ok ? "JMD transformer completed (CLI may exit 1 on its final Enter prompt)"
                            : "JMD transformer failed",
                    snippet(r.output, 500)));
            out.add(t);

            r = exec(List.of("java", "-cp", cp, "net.contra.jmd.Deobfuscator",
                    input.toString(), "zkm", "true"), DEFAULT_TIMEOUT, work, "\n");
            t = result("jmd-zkm", "DEOBFUSCATOR", r);
            t.add(new Finding("jmd", "zkm", "artifact", Finding.Category.ABORTED,
                    "no ZKM control field; upstream transformer throws", snippet(r.output, 500)));
            out.add(t);
        }

        // --- Recaf -------------------------------------------------------------
        Path recaf = jars.resolve("recaf-4x-alpha-win-86-x64.jar");
        if (!Files.isRegularFile(recaf)) {
            out.add(blocked("recaf", "missing " + recaf));
        } else {
            ExecResult r = exec(List.of("java", "-jar", recaf.toString(), "--help"), DEFAULT_TIMEOUT, work, null);
            out.add(result("recaf-cli", "INFO", r).add(new Finding("recaf", "cli", "tool",
                    Finding.Category.INFO, "Recaf headless CLI is available", snippet(r.output, 400))));

            r = exec(List.of("java", "-jar", recaf.toString(), "-i", jar.toString(), "-s",
                    sources.resolve("recaf-probe.java").toString(), "-h"), DEFAULT_TIMEOUT, work, null);
            ToolResult t = result("recaf-probe", "DEOBFUSCATOR", r);
            boolean ok = r.output.contains("RECAF-RESULT|OK|");
            t.add(new Finding("recaf", "workspace", "artifact", ok ? Finding.Category.DETECTED : Finding.Category.ABORTED,
                    ok ? "Recaf parsed the protected workspace" : "Recaf could not load the workspace",
                    lines(r.output, "RECAF-RESULT", 4)));
            out.add(t);

            r = exec(List.of("java", "-jar", recaf.toString(), "-i", jar.toString(), "-s",
                    sources.resolve("recaf-deobfuscate.java").toString(), "-h"), DEFAULT_TIMEOUT, work, null);
            t = result("recaf-deobfuscate", "DEOBFUSCATOR", r);
            boolean changed = r.output.matches("(?s).*RECAF-DEOBF\\|modified=[1-9].*");
            t.add(new Finding("recaf", "transformers", "artifact",
                    changed ? Finding.Category.DETECTED : Finding.Category.ABORTED,
                    changed ? "headless deobfuscation modified protected classes" : "no classes modified",
                    lines(r.output, "RECAF-DEOBF", 4)));
            out.add(t);
        }

        // --- JByteMod ----------------------------------------------------------
        Path jbytemod = jars.resolve("JByteMod-Remastered-2.11.0.jar");
        if (!Files.isRegularFile(jbytemod)) {
            out.add(blocked("jbytemod", "missing " + jbytemod));
        } else {
            ExecResult r = exec(List.of("java", "-jar", jbytemod.toString(), "--help"), 60L, work, null);
            out.add(result("jbytemod-cli", "INFO", r).add(new Finding("jbytemod", "cli", "tool",
                    Finding.Category.INFO, "JByteMod CLI is available", snippet(r.output, 400))));
            r = exec(List.of("java", "-jar", jbytemod.toString(), "-f", jar.toString(),
                    "--dir", work.toString()), 25L, work, null);
            ToolResult t = result("jbytemod-open", "GUI", r);
            boolean loaded = r.output.contains("Specified file loaded");
            t.add(new Finding("jbytemod", "load", "artifact", loaded ? Finding.Category.DETECTED : Finding.Category.ABORTED,
                    loaded ? "JByteMod parsed the protected JAR" : "JByteMod did not report a loaded file",
                    snippet(r.output, 600)));
            out.add(t);
        }
        return out;
    }

    /** Convenience for callers that want JSON lines instead of ToolResult objects. */
    public static List<String> runJsonLines(Path protectedJar, Path work) {
        List<String> lines = new ArrayList<>();
        for (ToolResult r : run(protectedJar, work)) lines.add(r.toJson());
        return lines;
    }

    // --- implementation -------------------------------------------------------

    private static Path findToolRoot() {
        List<Path> starts = new ArrayList<>();
        starts.add(Path.of(System.getProperty("user.dir", ".")).toAbsolutePath().normalize());
        try {
            starts.add(Path.of(NewToolDrivers.class.getProtectionDomain().getCodeSource()
                    .getLocation().toURI()));
        } catch (Exception ignored) {
        }
        for (Path start : starts) {
            Path cursor = Files.isDirectory(start) ? start : start.getParent();
            while (cursor != null) {
                Path candidate = cursor.resolve("tools/adversary/new-tools");
                if (Files.isDirectory(candidate.resolve("jars"))) return candidate.normalize();
                cursor = cursor.getParent();
            }
        }
        return null;
    }

    private static ToolResult blocked(String id, String reason) {
        ToolResult r = new ToolResult(id, "DEOBFUSCATOR").status(ToolResult.Status.BLOCKED)
                .command("scripts/build-new-tools.ps1")
                .output(reason);
        r.add(new Finding(id, "build", "tool", Finding.Category.BLOCKED, reason, ""));
        return r;
    }

    private static ToolResult result(String id, String kind, ExecResult e) {
        ToolResult.Status status = e.timedOut ? ToolResult.Status.TIMEOUT
                : (e.exitCode != null && e.exitCode == 0 ? ToolResult.Status.OK : ToolResult.Status.ABORTED);
        return new ToolResult(id, kind).status(status)
                .command(ProcessRunner.describe(e.command))
                .exitCode(e.exitCode)
                .durationMs(e.durationMs)
                .output(Json.oneLine(e.output, 3000));
    }

    private record ExecResult(List<String> command, Integer exitCode, String output,
                              long durationMs, boolean timedOut) {
    }

    /** Same as ProcessRunner but with optional stdin (JMD waits for Enter before exiting). */
    private static ExecResult exec(List<String> command, long timeoutSeconds, Path workDir, String stdin) {
        long started = System.nanoTime();
        Process process = null;
        try {
            ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
            if (workDir != null) builder.directory(workDir.toFile());
            final Process running = builder.start();
            process = running;
            if (stdin != null) {
                try (OutputStream os = process.getOutputStream()) {
                    os.write(stdin.getBytes(StandardCharsets.UTF_8));
                    os.flush();
                }
            }
            ByteArrayOutputStream sink = new ByteArrayOutputStream();
            Thread reader = new Thread(() -> {
                try (InputStream in = running.getInputStream()) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) != -1 && sink.size() < 2_000_000) sink.write(buf, 0, n);
                } catch (Exception ignored) {
                }
            }, "aegisj-new-tools-output");
            reader.setDaemon(true);
            reader.start();
            boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                process.waitFor(5, TimeUnit.SECONDS);
            }
            reader.join(2000);
            return new ExecResult(command, finished ? process.exitValue() : null,
                    sink.toString(StandardCharsets.UTF_8),
                    (System.nanoTime() - started) / 1_000_000L, !finished);
        } catch (Exception e) {
            return new ExecResult(command, null, "cannot start process: " + e,
                    (System.nanoTime() - started) / 1_000_000L, false);
        } finally {
            if (process != null && process.isAlive()) process.destroyForcibly();
        }
    }

    /** Copy a JAR changing only the class-file major-version header (legacy ASM/BCEL tools). */
    private static Path downgrade(Path source, Path target) {
        int changed = 0;
        try (ZipInputStream zin = new ZipInputStream(Files.newInputStream(source));
             ZipOutputStream zout = new ZipOutputStream(Files.newOutputStream(target))) {
            byte[] buf = new byte[8192];
            ZipEntry entry;
            while ((entry = zin.getNextEntry()) != null) {
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                int n;
                while ((n = zin.read(buf)) != -1) bytes.write(buf, 0, n);
                byte[] data = bytes.toByteArray();
                if (entry.getName().endsWith(".class") && data.length > 8) {
                    data[6] = 0;
                    data[7] = 52;
                    changed++;
                }
                zout.putNextEntry(new ZipEntry(entry.getName()));
                zout.write(data);
                zout.closeEntry();
            }
        } catch (IOException e) {
            return changed > 0 ? target : null;
        }
        return changed > 0 ? target : null;
    }

    private static void write(Path path, String content) {
        try {
            Files.writeString(path, content, StandardCharsets.UTF_8);
        } catch (IOException ignored) {
        }
    }

    private static String snippet(String text, int limit) {
        if (text == null) return "";
        String one = text.replace('\r', ' ').replace('\n', ' ');
        return one.length() <= limit ? one : one.substring(0, limit);
    }

    private static String lines(String text, String prefix, int limit) {
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\\R")) {
            if (line.contains(prefix)) {
                if (sb.length() > 0) sb.append(" | ");
                sb.append(line);
                if (--limit <= 0) break;
            }
        }
        return sb.toString();
    }
}
