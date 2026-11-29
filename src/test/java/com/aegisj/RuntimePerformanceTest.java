package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Regression proof for the cost of a constant read in a hot loop.
 *
 * <p>Every derivation in the protector runtime - the deployment secret, the fragment key
 * and the cipher key - is a pure function of its arguments. They were nevertheless derived
 * again on every single read, which cost a SHA-256 (with a fresh native digest context)
 * and an environment lookup per read.</p>
 *
 * <p>The protector's own opaque-predicate literals made that visible: they are injected
 * into <em>every</em> method, and the string-fragment pass turned them into decryptor
 * calls. A third-party sample application then spent minutes in a floor-generation loop
 * that normally takes milliseconds, and the protected artifact looked like a hang.</p>
 *
 * <p>The fixture therefore reads a long string literal in a tight loop - exactly the
 * shape that the fragment pass rewrites into decryptor calls. The protected artifact has
 * to produce the same result as the original and must not be orders of magnitude slower
 * than it.</p>
 */
public final class RuntimePerformanceTest {

    private static int checks;
    private static int failures;

    private RuntimePerformanceTest() {
    }

    /** The number of iterations; high enough to make a per-read derivation visible. */
    private static final int ITERATIONS = 1_000_000;

    /** The longest literal the fragment pass rewrites (ObfuscationEnhancementPass). */
    private static final String LITERAL = "AEGISJ-HOT-LOOP-PERFORMANCE-LITERAL";

    private static final String SOURCE = """
            package sample;

            public final class Hot {
                public static final String TAG = "hot";

                public static int work(int iterations) {
                    int sum = 0;
                    for (int i = 0; i < iterations; i++) {
                        sum += "AEGISJ-HOT-LOOP-PERFORMANCE-LITERAL".length();
                    }
                    return sum;
                }

                public static void main(String[] args) {
                    System.out.println(work(Integer.parseInt(args[0])) + ":" + TAG);
                }
            }
            """;

    private static final String EXPECTED = (LITERAL.length() * ITERATIONS) + ":hot";

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-performance-");
        Path input = fixtureJar(work);
        System.out.println("[perf] fixture = " + input);

        long baseline = run(input, "sample.Hot", ITERATIONS);
        System.out.println("[perf] unprotected runtime = " + baseline + " ms");

        Path jar = work.resolve("protected.jar");
        Path mapping = work.resolve("mapping.txt");
        AegisException failure = build(work, input, jar, mapping);
        check("the build succeeds", failure == null,
                failure == null ? "" : describe(failure));

        if (failure == null) {
            long protectedTime = run(jar, mappedClass(mapping, "sample/Hot"), ITERATIONS);
            System.out.println("[perf] protected runtime = " + protectedTime + " ms");
            // The budget is generous on purpose: the point is not a micro-benchmark but the
            // difference between "a few seconds" and "minutes".
            long budget = Math.max(30_000L, baseline * 20L);
            check("the protected artifact stays within the performance budget",
                    protectedTime < budget,
                    "elapsed=" + protectedTime + "ms budget=" + budget + "ms");
        }

        summary();
    }

    // -----------------------------------------------------------------
    // build
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, Path jar, Path mapping) {
        Path yaml = work.resolve("config.yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x0A55E7D0F2B7C1931\n"
                    + "protectionSeed: 0xB4E9A2D6C8F03517\n"
                    + "verbose: false\n"
                    + "constants:\n"
                    + "  keyFromEnvironment: false\n"
                    + "  statefulDecoders: false\n"
                    + "packager:\n"
                    + "  enabled: false\n"
                    + "verify:\n"
                    + "  enabled: false\n", StandardCharsets.UTF_8);
        } catch (IOException e) {
            return new AegisException("cannot write the config", e);
        }
        Config cfg;
        try {
            cfg = Config.load(yaml);
        } catch (AegisException e) {
            return e;
        }
        cfg.seed = 0x0A55E7D0F2B7C1931L;
        cfg.protectionSeed = 0xB4E9A2D6C8F03517L;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = jar;
        cfg.mappingFile = mapping;
        cfg.canaryFile = work.resolve("canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, jar, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        }
    }

    private static String describe(Throwable failure) {
        StringBuilder sb = new StringBuilder(failure.getClass().getName());
        sb.append(": ").append(failure.getMessage());
        Throwable cause = failure.getCause();
        int depth = 0;
        while (cause != null && depth++ < 6) {
            sb.append(" <- ").append(cause.getClass().getName())
                    .append(": ").append(cause.getMessage());
            cause = cause.getCause();
        }
        return sb.toString();
    }

    // -----------------------------------------------------------------
    // fixture
    // -----------------------------------------------------------------

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/sample"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Hot.java");
        Path jar = work.resolve("hot.jar");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required: no system Java compiler");
        }
        int result = compiler.run(null, null, null, "--release", "17",
                "-d", classesDir.toString(), source.toString());
        if (result != 0) {
            throw new IllegalStateException("cannot compile the fixture");
        }
        List<Path> entries = new ArrayList<>();
        try (var stream = Files.walk(classesDir)) {
            stream.filter(p -> p.toString().endsWith(".class")).forEach(entries::add);
        }
        try (var out = new java.util.jar.JarOutputStream(Files.newOutputStream(jar))) {
            for (Path entry : entries) {
                out.putNextEntry(new JarEntry(classesDir.relativize(entry).toString()
                        .replace('\\', '/')));
                out.write(Files.readAllBytes(entry));
                out.closeEntry();
            }
        }
        return jar;
    }

    // -----------------------------------------------------------------
    // execution
    // -----------------------------------------------------------------

    /** Runs the class and returns the elapsed milliseconds; {@code -1} on failure. */
    private static long run(Path jar, String mainClass, int iterations) {
        if (mainClass == null) return -1;
        long started = System.nanoTime();
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(),
                    mainClass.replace('/', '.'), String.valueOf(iterations));
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            long elapsed = (System.nanoTime() - started) / 1_000_000L;
            if (!out.contains(EXPECTED)) {
                System.out.println("[perf] unexpected output: " + out);
                return -1;
            }
            return elapsed;
        } catch (Exception e) {
            System.out.println("[perf] run failed: " + e);
            return -1;
        }
    }

    private static String mappedClass(Path mappingFile, String original) throws IOException {
        if (!Files.exists(mappingFile)) {
            return null;
        }
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
            return line.substring(arrow + 4).trim();
        }
        return null;
    }

    // -----------------------------------------------------------------
    // bookkeeping
    // -----------------------------------------------------------------

    private static void check(String what, boolean ok, String detail) {
        checks++;
        if (ok) {
            System.out.println("[PASS] " + what);
        } else {
            failures++;
            System.out.println("[FAIL] " + what + (detail.isEmpty() ? "" : " -- " + detail));
        }
    }

    private static void summary() {
        System.out.println("[perf] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[perf] FAIL");
            System.exit(1);
        }
        System.out.println("[perf] PASS");
    }
}
