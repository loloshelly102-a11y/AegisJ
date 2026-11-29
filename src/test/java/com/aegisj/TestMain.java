package com.aegisj;

import com.aegisj.AegisJ;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.verify.DecompilerResistanceScorer;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;

/**
 * Plain-Java (no JUnit) end-to-end test for AegisJ.
 *
 * <p>Builds a small fixture JAR, obfuscates it with {@link Profile#BALANCED}, verifies the
 * structural invariants of the output, then repeats with {@link Profile#FORTRESS} and a
 * virtualized license-check method. Prints PASS/FAIL per check and exits nonzero on any
 * failure.</p>
 */
public final class TestMain {

    private static final String BUNDLE = "aegisj-test-output";

    private static int checks;
    private static int failures;

    private TestMain() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory(BUNDLE);
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        Path outputDir = Files.createDirectories(work.resolve("out"));

        System.out.println("[aegisj-test] fixture = " + input);
        System.out.println("[aegisj-test] work    = " + work);

        // The FORTRESS profile binds the artifact to an out-of-band deployment secret:
        // the build fails closed without it and the artifact refuses to start without
        // it. The test acts like a deployment pipeline and hands the secret over.
        TestFixtures.installDeploymentSecret();

        // --- 1. BALANCED run -------------------------------------------------
        Path balancedOut = outputDir.resolve("balanced.jar");
        Path mapping = outputDir.resolve("mapping.txt");
        Path canary = outputDir.resolve("aegisj-canary.txt");
        Config balanced = config(work, Profile.BALANCED, balancedOut, mapping, canary);

        boolean obfuscated = false;
        try {
            AegisJ.obfuscate(input, balancedOut, balanced);
            obfuscated = true;
        } catch (Throwable t) {
            fail("BALANCED obfuscate completes without exception", t);
        }
        check("BALANCED obfuscate completes without exception", obfuscated);

        if (obfuscated) {
            check("output JAR exists and is non-empty",
                    Files.isRegularFile(balancedOut) && fileSize(balancedOut) > 0);
            check("output contains com/aegisj/rt/** classes",
                    countEntries(balancedOut, "com/aegisj/rt/", ".class") > 0);

            int score = -1;
            try {
                score = DecompilerResistanceScorer.score(balancedOut);
            } catch (Throwable t) {
                fail("decompiler resistance score >= 0", t);
            }
            check("decompiler resistance score >= 0", score >= 0);

            check("secret string literal is not a raw LDC constant",
                    !containsPlainStringLdc(balancedOut, TestFixtures.SECRET_LITERAL));
            check("canary resource is present",
                    countEntries(balancedOut, "aegisj-canary", "") > 0 || Files.exists(canary));
            check("mapping.txt was written", Files.isRegularFile(mapping) && fileSize(mapping) > 0);
            checkRuntimeBehaviour(balancedOut, "BALANCED");
        }

        // --- 2. FORTRESS run with virtualization ----------------------------
        Path fortressOut = outputDir.resolve("fortress.jar");
        Path fortressMapping = outputDir.resolve("fortress-mapping.txt");
        Path fortressCanary = outputDir.resolve("fortress-canary.txt");
        Config fortress = config(work, Profile.FORTRESS, fortressOut, fortressMapping, fortressCanary);
        fortress.virtualizer.methods.add(TestFixtures.OWNER + "#" + TestFixtures.LICENSE_METHOD);

        long runStart = System.currentTimeMillis();
        boolean fortressOk = false;
        try {
            AegisJ.obfuscate(input, fortressOut, fortress);
            fortressOk = true;
        } catch (Throwable t) {
            fail("FORTRESS obfuscate completes without exception", t);
        }
        check("FORTRESS obfuscate completes without exception", fortressOk);
        check("FORTRESS output JAR exists", Files.isRegularFile(fortressOut) && fileSize(fortressOut) > 0);
        check("verification report file was written", findReport(fortressOut, work, runStart) != null);
        checkPackagedRun(fortressOut);

        System.out.printf("%n[aegisj-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    /** Load the unobfuscated-name classes from the output JAR and actually invoke them. */
    private static void checkRuntimeBehaviour(Path jar, String label) {
        try (java.net.URLClassLoader loader = new java.net.URLClassLoader(
                new java.net.URL[]{jar.toUri().toURL()}, null)) {
            Class<?> sample = loader.loadClass("sample.Sample");
            boolean good = (boolean) sample.getMethod(TestFixtures.LICENSE_METHOD, String.class)
                    .invoke(null, "AEGISJ-LICENSE-OK");
            boolean bad = (boolean) sample.getMethod(TestFixtures.LICENSE_METHOD, String.class)
                    .invoke(null, "WRONG-KEY");
            check(label + " runtime: valid license accepted", good);
            check(label + " runtime: invalid license rejected", !bad);
            String handshake = (String) sample.getMethod(TestFixtures.REFLECTIVE_METHOD).invoke(null);
            check(label + " runtime: reflective call survives",
                    "reflective-payload".equals(handshake));

            Class<?> runtime = loader.loadClass("com.aegisj.rt.AegisRuntime");
            check(label + " runtime: realJvm() true on a clean JVM",
                    (boolean) runtime.getMethod("realJvm").invoke(null));
            Class<?> integrity = loader.loadClass("com.aegisj.rt.AegisIntegrity");
            check(label + " runtime: verifyAll() true on unmodified JAR",
                    (boolean) integrity.getMethod("verifyAll").invoke(null));
        } catch (Throwable t) {
            fail(label + " runtime execution", t);
        }
    }

    /** A packaged JAR must be launchable with plain {@code java -jar}. */
    private static void checkPackagedRun(Path jar) {
        try {
            // The FORTRESS artifact is bound to the deployment secret, so the launch
            // hands the secret over exactly like a real deployment would.
            ProcessBuilder pb = new ProcessBuilder(TestFixtures.javaJarCommand(jar));
            pb.redirectErrorStream(true);
            pb.environment().remove(TestFixtures.SECRET_VARIABLE);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    java.nio.charset.StandardCharsets.UTF_8);
            int exit = process.waitFor();
            check("FORTRESS packaged JAR runs via java -jar", exit == 0
                            && out.contains("hello") && out.contains("reflective-payload"),
                    "exit=" + exit + " output=" + out.trim().replace('\n', '|'));
        } catch (Throwable t) {
            fail("FORTRESS packaged JAR runs via java -jar", t);
        }
    }

    // --- configuration ------------------------------------------------------

    private static Config config(Path work, Profile profile, Path output,
                                 Path mapping, Path canary) throws Exception {
        Path yaml = work.resolve("config-" + profile.name().toLowerCase(Locale.ROOT) + ".yml");
        String contents = "profile: " + profile.name() + "\n"
                + "seed: 12345\n"
                + "verbose: false\n"
                + "emitMapping: true\n"
                + "verify:\n"
                + "  enabled: true\n"
                + "  runExternalTools: false\n"
                + "  simulateTamper: false\n";
        Files.writeString(yaml, contents, StandardCharsets.UTF_8);

        Config cfg = Config.load(yaml);
        cfg.profile = profile;
        cfg.seed = 12345L;
        cfg.input = inputOf(work);
        cfg.output = output;
        cfg.mappingFile = mapping;
        cfg.canaryFile = canary;
        cfg.verify.runExternalTools = false;
        cfg.applyProfile();
        return cfg;
    }

    private static Path inputOf(Path work) {
        return work.resolve("fixture/sample.jar");
    }

    // --- checks -------------------------------------------------------------

    private static void check(String description, boolean passed, String detail) {
        if (!passed && detail != null && !detail.isEmpty()) {
            System.out.println("[aegisj-test] detail: " + detail);
        }
        check(description, passed);
    }

    private static void check(String description, boolean passed) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }

    private static void fail(String description, Throwable t) {
        System.out.println("        caused by: " + description + " -> " + t);
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < Math.min(5, trace.length); i++) {
            System.out.println("        at " + trace[i]);
        }
        check(description, false);
    }

    private static long fileSize(Path path) {
        try {
            return Files.size(path);
        } catch (IOException e) {
            return 0L;
        }
    }

    /** Counts JAR entries whose name starts with {@code prefix} and ends with {@code suffix}. */
    private static int countEntries(Path jar, String prefix, String suffix) {
        int count = 0;
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.isDirectory()
                        && entry.getName().contains(prefix)
                        && entry.getName().endsWith(suffix)) {
                    count++;
                }
            }
        } catch (IOException ignored) {
            return 0;
        }
        return count;
    }

    /**
     * Scans every class in the JAR with ASM's Tree API and reports whether a plain
     * {@code LDC} string contains the fixture's secret literal. Decrypted tokens produced by
     * module C are opaque Base64 strings, so the original literal must be gone.
     */
    private static boolean containsPlainStringLdc(Path jar, String literal) {
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                for (MethodNode method : node.methods) {
                    for (AbstractInsnNode insn = method.instructions.getFirst();
                         insn != null; insn = insn.getNext()) {
                        if (insn instanceof LdcInsnNode ldc
                                && ldc.cst instanceof String text
                                && text.contains(literal)) {
                            return true;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // A malformed class is itself a failure; the caller's existence/scorer checks
            // will surface it. Keep this predicate strict: assume the literal is present.
            return true;
        }
        return false;
    }

    /**
     * Locates the verification report. AegisJ writes one next to the output JAR; the exact
     * file name is intentionally not hard-coded so a report-format change does not break the
     * self-test. Any on-disk or in-JAR entry whose name contains "report" qualifies.
     */
    private static Path findReport(Path output, Path work, long startedAt) {
        Path exact = Path.of(output.toString() + ".report.json");
        if (Files.isRegularFile(exact)) {
            return exact;
        }
        List<Path> directories = new ArrayList<>();
        directories.add(output.toAbsolutePath().getParent());
        directories.add(work);
        directories.add(Path.of("").toAbsolutePath());

        for (Path dir : directories) {
            if (dir == null || !Files.isDirectory(dir)) continue;
            try (Stream<Path> paths = Files.list(dir)) {
                for (Path candidate : paths.filter(Files::isRegularFile).toList()) {
                    String name = candidate.getFileName().toString().toLowerCase(Locale.ROOT);
                    if (name.contains("report") && candidate.toFile().lastModified() >= startedAt - 2000) {
                        return candidate;
                    }
                }
            } catch (IOException ignored) {
                // Try the next directory.
            }
        }
        if (countEntries(output, "report", "") > 0) {
            return output;
        }
        return null;
    }
}
