package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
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
 * Regression proof for the cost of a <em>small method call</em> in a hot loop.
 *
 * <p>P47: the enhancement pass used to inject a loop-based opaque predicate (Collatz,
 * Fibonacci or Fermat modular exponentiation - up to thirty iterations of
 * {@code IMUL}/{@code IREM}) into <strong>every method</strong>, and it recomputed that
 * invariant on <strong>every call</strong>. A leaf method such as
 * {@code int idx(int x, int y) { return y * w + x; }} - three instructions - therefore paid
 * hundreds of instructions per call. A real third-party application (a roguelike whose
 * field-of-view pass calls {@code idx} tens of millions of times) ran about 150&times;
 * slower than its unprotected original.</p>
 *
 * <p>The invariant is now computed <strong>once per class</strong>, in the owning class's
 * {@code <clinit>}, and stored in a synthetic mutable static field. The per-call site only
 * reads that field and applies an O(1) universal invariant to it.</p>
 *
 * <p>The proof has two parts:</p>
 * <ol>
 *   <li>a <strong>static</strong> proof on the protected artifact: the hot method contains
 *       no loop at all (no backward branch) and stays below an instruction budget, so its
 *       per-call cost is bounded no matter how often it is called;</li>
 *   <li>a <strong>runtime</strong> proof: the protected artifact computes the same result
 *       as the unprotected one and stays inside a generous performance budget.</li>
 * </ol>
 */
public final class HotMethodOverheadTest {

    private static int checks;
    private static int failures;

    /** The number of calls; high enough to make a per-call overhead visible. */
    private static final int ITERATIONS = 10_000_000;

    /**
     * The instruction budget of the protected hot method. The original body is three
     * instructions; the protector adds an opaque check, an MBA rewrite, an anti-AI shape,
     * three dead exception regions and a bogus-flow landing pad. Most of that is on
     * never-taken paths, so the <em>executed</em> cost stays small - but the static size
     * is still bounded. Before P47 the method additionally carried a thirty-iteration
     * modular exponentiation (or a Collatz / Fibonacci loop) and blew through this bound.
     */
    private static final int METHOD_INSTRUCTION_BUDGET = 220;

    private static final String SOURCE = """
            package sample;

            public final class Tiny {
                public static final String TAG = "tiny";

                /** The hot leaf method: three instructions in the original. */
                public static int idx(int w, int x, int y) {
                    return y * w + x;
                }

                public static int work(int iterations) {
                    int sum = 0;
                    for (int i = 0; i < iterations; i++) {
                        sum += idx(7, i & 15, i & 7);
                    }
                    return sum;
                }

                public static void main(String[] args) {
                    System.out.println(work(Integer.parseInt(args[0])) + ":" + TAG);
                }
            }
            """;

    private HotMethodOverheadTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-hotmethod-");
        Path input = fixtureJar(work);
        System.out.println("[hot] fixture = " + input);

        Run baseline = run(input, "sample.Tiny", ITERATIONS);
        System.out.println("[hot] unprotected runtime = " + baseline.millis + " ms");

        Path jar = work.resolve("protected.jar");
        Path mapping = work.resolve("mapping.txt");
        AegisException failure = build(work, input, jar, mapping);
        check("the build succeeds", failure == null,
                failure == null ? "" : describe(failure));

        if (failure == null) {
            Run protectedRun = run(jar, mappedClass(mapping, "sample/Tiny"), ITERATIONS);
            System.out.println("[hot] protected runtime = " + protectedRun.millis + " ms");
            check("the protected artifact computes the same result",
                    protectedRun.output.equals(baseline.output),
                    "expected=" + baseline.output + " actual=" + protectedRun.output);
            long budget = Math.max(20_000L, baseline.millis * 40L);
            check("the protected artifact stays within the performance budget",
                    protectedRun.millis >= 0 && protectedRun.millis < budget,
                    "elapsed=" + protectedRun.millis + "ms budget=" + budget + "ms");

            checkStaticShape(jar, mapping);
        }

        summary();
    }

    // -----------------------------------------------------------------
    // static proof
    // -----------------------------------------------------------------

    /**
     * The protected hot method must not contain a loop and must stay inside the
     * instruction budget. A backward branch is the fingerprint of the old per-call
     * invariant computation.
     */
    private static void checkStaticShape(Path jar, Path mapping) throws Exception {
        String className = mappedClass(mapping, "sample/Tiny");
        String methodName = mappedMethod(mapping, "sample/Tiny#idx");
        check("the mapping file names the protected class", className != null, "mapping=" + mapping);
        check("the mapping file names the protected hot method", methodName != null,
                "mapping=" + mapping);
        if (className == null || methodName == null) return;

        MethodNode hot = null;
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(className + ".class");
            check("the protected class is present in the artifact", entry != null,
                    "entry=" + className + ".class");
            if (entry == null) return;
            ClassNode cn = new ClassNode();
            try (var in = file.getInputStream(entry)) {
                new ClassReader(in.readAllBytes()).accept(cn,
                        ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            }
            for (MethodNode mn : cn.methods) {
                if (mn.name.equals(methodName) && mn.desc.equals("(III)I")) hot = mn;
            }
        }
        check("the protected hot method is found", hot != null, "method=" + methodName);
        if (hot == null) return;

        int instructions = hot.instructions.size();
        check("the protected hot method stays inside the instruction budget",
                instructions <= METHOD_INSTRUCTION_BUDGET,
                "instructions=" + instructions + " budget=" + METHOD_INSTRUCTION_BUDGET);

        // A backward jump is the fingerprint of the old per-call invariant computation.
        boolean hasBackwardJump = false;
        AbstractInsnNode[] insns = hot.instructions.toArray();
        for (int i = 0; i < insns.length; i++) {
            if (!(insns[i] instanceof org.objectweb.asm.tree.JumpInsnNode jump)) continue;
            int target = indexOf(insns, jump.label);
            if (target >= 0 && target <= i) hasBackwardJump = true;
        }
        check("the protected hot method contains no loop", !hasBackwardJump,
                "instructions=" + instructions);

        // The fourth family (String.hashCode) had no loop but called String.hashCode on
        // every call, so it needs its own check.
        boolean hashes = false;
        for (AbstractInsnNode insn : insns) {
            if (insn instanceof org.objectweb.asm.tree.MethodInsnNode call
                    && "java/lang/String".equals(call.owner)
                    && "hashCode".equals(call.name) && "()I".equals(call.desc)) {
                hashes = true;
            }
        }
        check("the protected hot method does not call String.hashCode", !hashes,
                "method=" + methodName);
    }

    private static int indexOf(AbstractInsnNode[] insns, Object label) {
        for (int i = 0; i < insns.length; i++) {
            if (insns[i] == label) return i;
        }
        return -1;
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
        Path source = sourceDir.resolve("Tiny.java");
        Path jar = work.resolve("tiny.jar");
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

    private static final class Run {
        final long millis;
        final String output;

        Run(long millis, String output) {
            this.millis = millis;
            this.output = output;
        }
    }

    private static Run run(Path jar, String mainClass, int iterations) {
        if (mainClass == null) return new Run(-1, "");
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
            return new Run(elapsed, out.trim());
        } catch (Exception e) {
            System.out.println("[hot] run failed: " + e);
            return new Run(-1, "");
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

    private static String mappedMethod(Path mappingFile, String original) throws IOException {
        if (!Files.exists(mappingFile)) {
            return null;
        }
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("METHOD ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("METHOD ".length(), arrow).equals(original)) continue;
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
        System.out.println("[hot] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[hot] FAIL");
            System.exit(1);
        }
        System.out.println("[hot] PASS");
    }
}
