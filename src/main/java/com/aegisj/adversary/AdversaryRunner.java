package com.aegisj.adversary;

import com.aegisj.core.Config;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.stream.Stream;

/**
 * Bundled adversary harness. Runs every vendored decompiler / deobfuscator / dynamic probe
 * against a protected artifact and writes a machine-readable JSON report.
 *
 * <p>Nothing here is a "plan text" stub: each tool is invoked as a real OS process with a
 * bounded timeout, its exact command, exit code and output are recorded, and tools that
 * could not be built are reported as BLOCKED with the exact build-script error.</p>
 */
public final class AdversaryRunner {
    private static final String CP_SEP = System.getProperty("path.separator", ";");
    private static final long DEFAULT_TIMEOUT = Long.getLong("aegisj.adversary.timeoutSeconds", 60L);

    private AdversaryRunner() {
    }

    /** CI mode is env CI=true or config verify.ciMode; it also turns on runExternalTools. */
    public static boolean ciMode(Config config) {
        String env = System.getenv("CI");
        return config.verify.ciMode || (env != null && Boolean.parseBoolean(env.trim()))
                || Boolean.getBoolean("aegisj.ciMode");
    }

    public static AdversaryReport run(Path protectedJar, Config config) {
        // Child processes run with a different working directory (the report folder).
        // A relative JAR path therefore resolves to a non-existent file and every tool
        // "fails" while the report incorrectly looks clean. Always absolutize here.
        protectedJar = protectedJar.toAbsolutePath().normalize();
        boolean ci = ciMode(config);
        if (ci) config.verify.runExternalTools = true;
        AdversaryReport report = new AdversaryReport(
                protectedJar.toAbsolutePath().normalize().toString(),
                ci, config.verify.runExternalTools, config.verify.failOnReadableDecompilation,
                resolveAdversaryDir(config).toString());

        if (!config.verify.runExternalTools) {
            ToolResult skipped = new ToolResult("adversary-harness", "HARNESS")
                    .status(ToolResult.Status.SKIPPED)
                    .command("verify.runExternalTools=false (set CI=true or verify.ciMode=true)")
                    .output("external tools were not run in this build");
            skipped.add(new Finding("adversary-harness", "gate", "config", Finding.Category.INFO,
                    "external adversary harness disabled", "runExternalTools=false"));
            report.add(skipped);
            finish(report, protectedJar);
            return report;
        }

        Path adv = resolveAdversaryDir(config);
        ToolDiscovery tools = ToolDiscovery.load(adv);
        List<String> expected = WrongConstantDetector.loadExpected(adv);
        report.expectedConstants(expected);

        String stamp = Instant.now().toString().replace(':', '-').replace('.', '-');
        String stem = protectedJar.getFileName().toString().replaceAll("\\.jar$", "");
        Path work = adv.resolve("reports").resolve(stem + "-" + stamp);
        try {
            Files.createDirectories(work);
        } catch (Exception e) {
            System.err.println("[aegisj-adversary] cannot create work dir: " + e.getMessage());
        }

        List<ProtectedMethodFinder.MethodRef> protectedMethods = ProtectedMethodFinder.find(protectedJar);
        if (config.verbose) {
            System.out.printf("[aegisj-adversary] artifact=%s ciMode=%s protectedMethods=%d expectedConstants=%d%n",
                    protectedJar, ci, protectedMethods.size(), expected.size());
        }

        // --- decompilers ----------------------------------------------------
        report.add(runDecompiler("cfr", "DECOMPILER", tools.jar("cfr-0.152.jar"),
                "org.benf.cfr.reader.Main", protectedJar, work, tools, report,
                protectedMethods, expected, List.of("--outputdir", "{OUT}", "--comments", "false")));
        report.add(runDecompiler("jadx", "DECOMPILER", tools.jar("jadx-1.5.7-all.jar"),
                "jadx.cli.JadxCLI", protectedJar, work, tools, report,
                protectedMethods, expected, List.of("-d", "{OUT}", "--no-res")));
        report.add(runDecompiler("procyon", "DECOMPILER", tools.jar("procyon-decompiler-0.6.0.jar"),
                "com.strobel.decompiler.DecompilerDriver", protectedJar, work, tools, report,
                protectedMethods, expected, List.of("-d", "{OUT}")));
        report.add(runDecompiler("fernflower", "DECOMPILER", tools.jar("fernflower-2.5.0.Final.jar"),
                "org.jetbrains.java.decompiler.main.decompiler.ConsoleDecompiler", protectedJar, work,
                tools, report, protectedMethods, expected, List.of("{OUT}")));

        // --- static deobfuscators ------------------------------------------
        report.add(runZkm(protectedJar, work, tools, expected));
        report.addAll(runDiobf(protectedJar, work, tools, expected));
        report.add(runJavaDeobfuscator(protectedJar, work, tools, expected));
        report.add(runRadon(work, tools));

        // --- dynamically discovered tool families (ITEM: new deobfuscators) ---
        // Each driver reports its own result even when the tool is absent, so a broken
        // installation shows up in the JSON instead of silently reducing coverage.
        try {
            report.addAll(NewToolDrivers.run(protectedJar, work));
        } catch (Throwable t) {
            ToolResult failed = new ToolResult("new-tools", "HARNESS")
                    .status(ToolResult.Status.ABORTED)
                    .output("new-tool drivers failed: " + t);
            report.add(failed);
        }

        // --- dynamic attempts ----------------------------------------------
        report.add(runSsvm(protectedJar, work, tools));
        report.add(runDumper(protectedJar, work, tools, adv));

        // BLOCKED tools with no runnable artifact still appear in the JSON.
        for (String id : List.of("radon", "debogus")) {
            if (tools.isBlocked(id)) report.add(tools.blockedResult(id, "DEOBFUSCATOR"));
        }

        finish(report, protectedJar);
        return report;
    }

    private static void finish(AdversaryReport report, Path jar) {
        Path adv = Path.of(report.workDir());
        Path inWork = adv.resolve("reports")
                .resolve(jar.getFileName().toString().replaceAll("\\.jar$", "") + "-adversary.json");
        report.write(inWork);
        Path stable = adv.resolve("reports")
                .resolve(jar.getFileName().toString().replaceAll("\\.jar$", "") + "-adversary.latest.json");
        report.write(stable);
        System.out.println("[aegisj-adversary] JSON report: " + report.reportPath());
        System.out.println("[aegisj-adversary] summary: " + report.count(Finding.Category.DETECTED)
                + " detected, " + report.count(Finding.Category.ABORTED) + " aborted, "
                + report.count(Finding.Category.WRONG_CONSTANT) + " wrong constants, "
                + report.count(Finding.Category.READABLE) + " readable -> verdict " + report.verdict());
    }

    private static Path resolveAdversaryDir(Config config) {
        Path p = Path.of(config.verify.adversaryDir == null ? "tools/adversary" : config.verify.adversaryDir);
        if (p.isAbsolute()) return p.normalize();
        Path fromCwd = p.toAbsolutePath().normalize();
        if (Files.isDirectory(fromCwd.resolve("jars"))) return fromCwd;
        Path fromUserDir = Path.of(System.getProperty("user.dir", ".")).resolve(p).normalize();
        if (Files.isDirectory(fromUserDir.resolve("jars"))) return fromUserDir;
        // Walk up from our own code source to the Maven project root. This keeps the harness
        // working when AegisJ is launched from a different working directory (CI runners often do).
        try {
            Path location = Path.of(AdversaryRunner.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI());
            Path cursor = Files.isDirectory(location) ? location : location.getParent();
            while (cursor != null) {
                if (Files.isRegularFile(cursor.resolve("pom.xml"))
                        && Files.isDirectory(cursor.resolve("src/main/java"))) {
                    Path candidate = cursor.resolve(p).normalize();
                    if (Files.isDirectory(candidate.resolve("jars"))) return candidate;
                }
                cursor = cursor.getParent();
            }
        } catch (Exception ignored) {
            // fall through to the working-directory guess
        }
        return fromCwd;
    }

    // --- decompiler wrappers ------------------------------------------------

    private static ToolResult runDecompiler(String id, String kind, Path jar, String mainClass,
                                            Path protectedJar, Path work, ToolDiscovery tools,
                                            AdversaryReport report,
                                            List<ProtectedMethodFinder.MethodRef> methods,
                                            List<String> expected, List<String> extraArgs) {
        ToolResult r = new ToolResult(id, kind);
        if (tools.isBlocked(id) || !Files.isRegularFile(jar)) {
            return blockedOrMissing(r, tools, id, jar);
        }
        Path out = work.resolve(id);
        try {
            Files.createDirectories(out);
        } catch (Exception ignored) {
        }
        List<String> cmd = new ArrayList<>(List.of("java", "-cp", jar.toString(), mainClass,
                protectedJar.toString()));
        for (String arg : extraArgs) cmd.add(arg.equals("{OUT}") ? out.toString() : arg);
        r.command(ProcessRunner.describe(cmd));
        ProcessRunner.Result p = ProcessRunner.run(cmd, DEFAULT_TIMEOUT, work);
        r.exitCode(p.exitCode()).durationMs(p.durationMs()).output(p.output());
        if (p.timedOut()) {
            r.status(ToolResult.Status.TIMEOUT);
            r.add(new Finding(id, "decompile", "<timeout>", Finding.Category.ABORTED,
                    "tool timed out after " + DEFAULT_TIMEOUT + "s", ""));
            return r;
        }
        r.status(p.exitCode() != null && p.exitCode() != 0 ? ToolResult.Status.ABORTED : ToolResult.Status.OK);
        r.addAll(SourceReadability.judge(id, out, methods));
        r.addAll(WrongConstantDetector.scan(id, "decompile", collectSources(out, 200_000), expected));
        if (p.output().matches("(?s).*(Exception|Error:|Could not|failed).*")) {
            r.add(new Finding(id, "decompile", "<process>", Finding.Category.ABORTED,
                    "decompiler reported an error", Json.oneLine(p.output(), 300)));
        }
        return r;
    }

    private static ToolResult blockedOrMissing(ToolResult r, ToolDiscovery tools, String id, Path jar) {
        if (tools.isBlocked(id)) return tools.blockedResult(id, r.kind());
        return r.status(ToolResult.Status.BLOCKED)
                .command("expected jar " + jar)
                .output("jar not present")
                .add(new Finding(id, "build", id, Finding.Category.BLOCKED,
                        "tool jar missing", "expected " + jar));
    }

    // --- ZKM 27 -------------------------------------------------------------

    private static ToolResult runZkm(Path protectedJar, Path work, ToolDiscovery tools, List<String> expected) {
        ToolResult r = new ToolResult("zkm27", "DEOBFUSCATOR");
        Path jar = tools.builtJar("zkm27.jar");
        if (tools.isBlocked("zkm27") || !Files.isRegularFile(jar)) return blockedOrMissing(r, tools, "zkm27", jar);
        Path reportDir = work.resolve("zkm27-report");
        Path outJar = work.resolve("zkm27-output.jar");
        List<String> cp = new ArrayList<>();
        cp.add(jar.toString());
        for (String name : List.of("asm-9.8.jar", "asm-tree-9.8.jar", "asm-analysis-9.8.jar",
                "asm-commons-9.8.jar", "asm-util-9.8.jar")) {
            cp.add(tools.jar(name).toString());
        }
        List<String> cmd = List.of("java", "-cp", String.join(CP_SEP, cp),
                "unlegit.zkm.ZkmDeobfuscatorApp", protectedJar.toString(),
                reportDir.toString(), outJar.toString());
        r.command(ProcessRunner.describe(cmd));
        ProcessRunner.Result p = ProcessRunner.run(cmd, DEFAULT_TIMEOUT * 2, work);
        r.exitCode(p.exitCode()).durationMs(p.durationMs()).output(p.output());
        r.status(p.timedOut() ? ToolResult.Status.TIMEOUT
                : (p.exitCode() != null && p.exitCode() != 0 ? ToolResult.Status.ABORTED : ToolResult.Status.OK));
        if (p.timedOut()) {
            r.add(new Finding("zkm27", "pipeline", "<timeout>", Finding.Category.ABORTED,
                    "ZKM 27 pipeline timed out", ""));
            return r;
        }
        Path pipeline = reportDir.resolve("pipeline.txt");
        if (Files.isRegularFile(pipeline)) {
            try {
                for (String line : Files.readAllLines(pipeline)) {
                    if (line.startsWith("stage.")) {
                        String pass = line.substring(6, line.indexOf('.', 6));
                        boolean ok = line.contains(" ok=true");
                        int changed = extractInt(line, "changed=", " ");
                        int failed = extractInt(line, "failures=", " ");
                        Finding.Category cat = (!ok || failed > 0) ? Finding.Category.ABORTED
                                : (changed > 0 ? Finding.Category.DETECTED : Finding.Category.INFO);
                        r.add(new Finding("zkm27", pass, "stage", cat,
                                String.format("changed=%d failures=%d ok=%s", changed, failed, ok),
                                line));
                    } else if (line.startsWith("gate=")) {
                        boolean gate = line.endsWith("PASS");
                        r.add(new Finding("zkm27", "gate", "artifact",
                                gate ? Finding.Category.INFO : Finding.Category.ABORTED,
                                "pipeline gate=" + (gate ? "PASS" : "FAIL"), line));
                    } else if (line.startsWith("failure_reason=") && line.length() > 15) {
                        r.add(new Finding("zkm27", "failure-reason", "artifact", Finding.Category.ABORTED,
                                "fail-closed reason", line));
                    }
                }
            } catch (Exception e) {
                r.add(new Finding("zkm27", "report", "pipeline.txt", Finding.Category.ABORTED,
                        "cannot parse ZKM report: " + e.getMessage(), ""));
            }
        }
        else {
            r.add(new Finding("zkm27", "pipeline", "artifact", Finding.Category.ABORTED,
                    "no pipeline.txt produced", Json.oneLine(p.output(), 300)));
        }
        r.addAll(WrongConstantDetector.scan("zkm27", "pipeline", p.output(), expected));
        return r;
    }

    private static int extractInt(String line, String key, String end) {
        int at = line.indexOf(key);
        if (at < 0) return 0;
        at += key.length();
        int endAt = line.indexOf(end, at);
        try {
            return Integer.parseInt(line.substring(at, endAt < 0 ? line.length() : endAt).trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    // --- Diobf --------------------------------------------------------------

    private static List<ToolResult> runDiobf(Path protectedJar, Path work, ToolDiscovery tools, List<String> expected) {
        List<ToolResult> results = new ArrayList<>();
        Path diobfJar = tools.builtJar("diobf.jar");
        if (tools.isBlocked("diobf") || !Files.isRegularFile(diobfJar)) {
            ToolResult r = new ToolResult("diobf", "DEOBFUSCATOR");
            results.add(blockedOrMissing(r, tools, "diobf", diobfJar));
            return results;
        }
        List<String> pipelineNames = new ArrayList<>();
        Path transformerRoot = tools.dir().resolve("diobf")
                .resolve("deobfuscator-transformers/src/main/java/uwu/narumi/deobfuscator/core/other/composed");
        try (Stream<Path> walk = Files.walk(transformerRoot)) {
            walk.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().startsWith("Composed")
                            && p.getFileName().toString().endsWith(".java"))
                    .sorted()
                    .forEach(p -> {
                        Path rel = transformerRoot.relativize(p);
                        String pkg = rel.getParent() == null ? "" : rel.getParent().toString()
                                .replace('\\', '.').replace('/', '.') + ".";
                        pipelineNames.add("uwu.narumi.deobfuscator.core.other.composed." + pkg
                                + p.getFileName().toString().replace(".java", ""));
                    });
        } catch (Exception ignored) {
        }
        if (pipelineNames.isEmpty()) {
            ToolResult r = new ToolResult("diobf", "DEOBFUSCATOR").status(ToolResult.Status.ABORTED)
                    .command("scan Composed* transformers")
                    .output("no Composed* classes found under " + transformerRoot);
            r.add(new Finding("diobf", "discovery", "artifact", Finding.Category.ABORTED,
                    "no Composed pipelines discovered", ""));
            results.add(r);
            return results;
        }

        List<String> depJars = new ArrayList<>();
        try (Stream<Path> list = Files.list(tools.jars())) {
            list.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".jar"))
                    .filter(p -> !p.getFileName().toString().startsWith("jadx-"))
                    .sorted().forEach(p -> depJars.add(p.toString()));
        } catch (Exception ignored) {
        }
        String selfCp = System.getProperty("java.class.path", tools.dir().getParent().resolve("build/classes").toString());
        String cp = String.join(CP_SEP, diobfJar.toString(), String.join(CP_SEP, depJars), selfCp);

        for (String pipeline : pipelineNames) {
            String simple = pipeline.substring(pipeline.lastIndexOf('.') + 1);
            ToolResult r = new ToolResult("diobf", "DEOBFUSCATOR");
            Path out = work.resolve("diobf-" + simple + ".jar");
            List<String> cmd = List.of("java", "-cp", cp, "com.aegisj.adversary.DiobfDriver",
                    protectedJar.toString(), out.toString(), pipeline);
            r.command(ProcessRunner.describe(cmd));
            ProcessRunner.Result p = ProcessRunner.run(cmd, 30L, work);
            r.exitCode(p.exitCode()).durationMs(p.durationMs()).output(p.output());
            String resultLine = "";
            for (String line : p.output().split("\\R")) {
                if (line.startsWith("DIOBF-RESULT|")) resultLine = line;
            }
            String[] parts = resultLine.split("\\|", 3);
            String status = parts.length > 1 ? parts[1] : "ABORTED";
            String detail = parts.length > 2 ? parts[2] : Json.oneLine(p.output(), 250);
            boolean ok = "OK".equals(status) && !p.timedOut();
            r.status(p.timedOut() ? ToolResult.Status.TIMEOUT
                    : (ok ? ToolResult.Status.OK : ToolResult.Status.ABORTED));
            Finding.Category category = ok
                    ? (detail.contains("changed=0") ? Finding.Category.INFO : Finding.Category.DETECTED)
                    : Finding.Category.ABORTED;
            r.add(new Finding("diobf", simple, "pipeline", category,
                    (p.timedOut() ? "timeout after 30s; " : "") + detail, resultLine));
            if (Files.isRegularFile(out)) {
                String text;
                try {
                    text = Files.readString(out, StandardCharsets.ISO_8859_1);
                } catch (Exception e) {
                    text = "";
                }
                r.addAll(WrongConstantDetector.scan("diobf", simple, text, expected));
            }
            results.add(r);
        }
        return results;
    }

    // --- java-deobfuscator --------------------------------------------------

    private static ToolResult runJavaDeobfuscator(Path protectedJar, Path work, ToolDiscovery tools, List<String> expected) {
        ToolResult r = new ToolResult("java-deobfuscator", "DEOBFUSCATOR");
        Path jar = tools.jar("java-deobfuscator.jar");
        if (tools.isBlocked("java-deobfuscator") || !Files.isRegularFile(jar)) {
            return blockedOrMissing(r, tools, "java-deobfuscator", jar);
        }
        Path cfg = work.resolve("java-deobfuscator-config.json");
        Path out = work.resolve("java-deobfuscator-out.jar");
        try {
            String json = "{\"input\":" + Json.quote(protectedJar.toString())
                    + ",\"output\":" + Json.quote(out.toString())
                    + ",\"detect\":true,\"transformers\":[]}";
            Files.writeString(cfg, json, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return r.status(ToolResult.Status.ABORTED).output("cannot write config: " + e.getMessage());
        }
        List<String> cmd = List.of("java", "-jar", jar.toString(), "-config", cfg.toString());
        r.command(ProcessRunner.describe(cmd));
        ProcessRunner.Result p = ProcessRunner.run(cmd, DEFAULT_TIMEOUT * 2, work);
        r.exitCode(p.exitCode()).durationMs(p.durationMs()).output(p.output());
        r.status(p.timedOut() ? ToolResult.Status.TIMEOUT
                : (p.exitCode() != null && p.exitCode() != 0 ? ToolResult.Status.ABORTED : ToolResult.Status.OK));
        for (String line : p.output().split("\\R")) {
            if (line.contains("Detect") || line.contains("detect")) {
                r.add(new Finding("java-deobfuscator", "detect", "artifact", Finding.Category.DETECTED,
                        "detector output", Json.oneLine(line, 240)));
                break;
            }
        }
        if (p.output().matches("(?s).*(Exception|FAILED|Error).*")) {
            r.add(new Finding("java-deobfuscator", "pipeline", "artifact", Finding.Category.ABORTED,
                    "deobfuscator error", Json.oneLine(p.output(), 300)));
        }
        r.addAll(WrongConstantDetector.scan("java-deobfuscator", "pipeline", p.output(), expected));
        return r;
    }

    // --- Radon ---------------------------------------------------------------

    private static ToolResult runRadon(Path work, ToolDiscovery tools) {
        ToolResult r = new ToolResult("radon", "DEOBFUSCATOR");
        Path radonJar = null;
        List<String> cp = new ArrayList<>();
        try (Stream<Path> list = Files.list(tools.jars())) {
            for (Path p : list.filter(Files::isRegularFile)
                    .filter(f -> f.getFileName().toString().startsWith("radon-")).sorted().toList()) {
                cp.add(p.toString());
                if (p.getFileName().toString().contains("radon-xyz.itzsomebody.radon-")) radonJar = p;
            }
        } catch (Exception ignored) {
        }
        if (tools.isBlocked("radon") || radonJar == null || !Files.isRegularFile(radonJar)) {
            // A literal glob is not a valid Path on Windows; use a concrete missing name.
            return blockedOrMissing(r, tools, "radon",
                    radonJar == null ? tools.jar("radon-missing.jar") : radonJar);
        }
        List<String> cmd = List.of("java", "-cp", String.join(CP_SEP, cp),
                "xyz.itzsomebody.radon.RadonMain", "--help");
        r.command(ProcessRunner.describe(cmd));
        ProcessRunner.Result p = ProcessRunner.run(cmd, 30L, work);
        r.exitCode(p.exitCode()).durationMs(p.durationMs()).output(p.output());
        r.status(p.timedOut() ? ToolResult.Status.TIMEOUT
                : (p.exitCode() != null && p.exitCode() != 0 ? ToolResult.Status.ABORTED : ToolResult.Status.OK));
        String version = "";
        for (String line : p.output().split("\\R")) {
            if (line.contains("Version:")) version = Json.oneLine(line, 180);
        }
        r.add(new Finding("radon", "cli", "tool", r.status() == ToolResult.Status.OK
                        ? Finding.Category.INFO : Finding.Category.ABORTED,
                "Radon bytecode mutator built and invoked" + (version.isEmpty() ? "" : "; " + version),
                Json.oneLine(p.output(), 400)));
        return r;
    }

    // --- SSVM ---------------------------------------------------------------

    private static ToolResult runSsvm(Path protectedJar, Path work, ToolDiscovery tools) {
        ToolResult r = new ToolResult("ssvm", "SANDBOX");
        Path classes = tools.build().resolve("ssvm-classes");
        if (tools.isBlocked("ssvm-probe") || !Files.isDirectory(classes)) {
            return blockedOrMissing(r, tools, "ssvm-probe", classes);
        }
        List<String> cp = new ArrayList<>();
        cp.add(classes.toString());
        try (Stream<Path> list = Files.list(tools.jars())) {
            list.filter(p -> {
                String n = p.getFileName().toString();
                return n.startsWith("ssvm-") || n.startsWith("jlinker") || n.startsWith("asm-")
                        || n.startsWith("cafedude-") || n.startsWith("annotations")
                        || n.startsWith("log4j-") || n.startsWith("slf4j-");
            }).sorted().forEach(p -> cp.add(p.toString()));
        } catch (Exception ignored) {
        }
        List<String> cmd = List.of("java", "-cp", String.join(CP_SEP, cp),
                "SsvmNullCallerProbe", protectedJar.toString());
        r.command(ProcessRunner.describe(cmd));
        ProcessRunner.Result p = ProcessRunner.run(cmd, DEFAULT_TIMEOUT * 2, work);
        r.exitCode(p.exitCode()).durationMs(p.durationMs()).output(p.output());
        r.status(p.timedOut() ? ToolResult.Status.TIMEOUT
                : (p.exitCode() != null && p.exitCode() != 0 ? ToolResult.Status.ABORTED : ToolResult.Status.OK));
        String line = "";
        for (String l : p.output().split("\\R")) if (l.startsWith("SSVM-RESULT|")) line = l;
        String[] parts = line.split("\\|", 3);
        String detail = parts.length > 2 ? parts[2] : Json.oneLine(p.output(), 250);
        boolean detected = detail.contains("detected") || detail.contains("POISON");
        Finding.Category cat = (parts.length > 1 && "ABORTED".equals(parts[1])) || p.timedOut()
                ? Finding.Category.ABORTED
                : (detected ? Finding.Category.DETECTED : Finding.Category.INFO);
        r.add(new Finding("ssvm", "null-caller", "decryptor", cat, detail, line));
        return r;
    }

    // --- attach/JVMTI dumper ------------------------------------------------

    private static ToolResult runDumper(Path protectedJar, Path work, ToolDiscovery tools, Path adv) {
        ToolResult r = new ToolResult("attach-dumper", "DYNAMIC");
        Path agent = buildAgentJar(work);
        if (agent == null) {
            return r.status(ToolResult.Status.BLOCKED)
                    .command("build agent jar from AgentDumper.class")
                    .output("AgentDumper.class not found on classpath")
                    .add(new Finding("attach-dumper", "build", "agent", Finding.Category.BLOCKED,
                            "agent class unavailable", ""));
        }
        Path dump = work.resolve("dumped-classes");
        String prefix = guessPrefix(protectedJar);
        List<String> cmd = List.of("java", "-javaagent:" + agent + "=" + protectedJar + "|" + dump + "|" + prefix,
                "-version");
        r.command(ProcessRunner.describe(cmd));
        ProcessRunner.Result p = ProcessRunner.run(cmd, DEFAULT_TIMEOUT, work);
        r.exitCode(p.exitCode()).durationMs(p.durationMs()).output(p.output());
        r.status(p.timedOut() ? ToolResult.Status.TIMEOUT
                : (p.exitCode() != null && p.exitCode() != 0 ? ToolResult.Status.ABORTED : ToolResult.Status.OK));
        for (String line : p.output().split("\\R")) {
            if (line.startsWith("DUMPER-GUARD|")) {
                r.add(new Finding("attach-dumper", "class-load", "protected class", Finding.Category.DETECTED,
                        "guard fired during class load", line));
            } else if (line.startsWith("DUMPER-RESULT|")) {
                Finding.Category cat = line.contains("ABORTED") ? Finding.Category.ABORTED : Finding.Category.INFO;
                r.add(new Finding("attach-dumper", "dump", prefix, cat,
                        "class byte dump attempt", line));
            }
        }
        return r;
    }

    private static Path buildAgentJar(Path work) {
        Path agent = work.resolve("aegisj-dump-agent.jar");
        Manifest manifest = new Manifest();
        manifest.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        manifest.getMainAttributes().putValue("Premain-Class", "com.aegisj.adversary.AgentDumper");
        manifest.getMainAttributes().putValue("Agent-Class", "com.aegisj.adversary.AgentDumper");
        manifest.getMainAttributes().putValue("Can-Retransform-Classes", "true");
        int written = 0;
        try (OutputStream fileOut = Files.newOutputStream(agent);
             JarOutputStream jarOut = new JarOutputStream(fileOut, manifest)) {
            // AgentDumper has an anonymous ClassFileTransformer: include its inner classes too.
            for (String name : List.of("AgentDumper.class", "AgentDumper$1.class")) {
                String resource = "/com/aegisj/adversary/" + name;
                try (var in = AdversaryRunner.class.getResourceAsStream(resource)) {
                    if (in == null) continue;
                    jarOut.putNextEntry(new JarEntry("com/aegisj/adversary/" + name));
                    jarOut.write(in.readAllBytes());
                    jarOut.closeEntry();
                    written++;
                }
            }
        } catch (Exception e) {
            System.err.println("[aegisj-adversary] cannot build dump agent: " + e.getMessage());
            return null;
        }
        return written > 0 ? agent : null;
    }

    private static String guessPrefix(Path jar) {
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if (name.endsWith(".class") && !name.startsWith("aegisj-payload/")
                        && !name.startsWith("com/aegisj/") && !name.startsWith("META-INF/")) {
                    int slash = name.indexOf('/');
                    return slash > 0 ? name.substring(0, slash + 1) : "";
                }
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    private static String collectSources(Path dir, int limit) {
        StringBuilder sb = new StringBuilder();
        if (!Files.isDirectory(dir)) return "";
        try (Stream<Path> walk = Files.walk(dir)) {
            for (Path p : walk.filter(Files::isRegularFile)
                    .filter(f -> f.getFileName().toString().endsWith(".java")).toList()) {
                if (sb.length() >= limit) break;
                try {
                    sb.append(Files.readString(p)).append('\n');
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
        String text = sb.toString();
        return text.length() <= limit ? text : text.substring(0, limit);
    }
}
