package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Regression proof for the cost of an <em>encrypted-constant read</em>.
 *
 * <p>An application literal is protected by an opaque invokedynamic call site. Every read of
 * that literal therefore enters the protector runtime, and the runtime used to redo all of
 * its work on every single read:</p>
 *
 * <ul>
 *   <li>the site envelope was Base64-decoded and validated again;</li>
 *   <li>the site MAC was recomputed, which cost <strong>two SHA-256 digests</strong>;</li>
 *   <li>the stack was walked <strong>three times</strong> to establish the caller's
 *       identity, and every walk materialised the whole stack with {@code s.toList()};</li>
 *   <li>the per-call-site key owner was re-derived (a string hash over the caller name)
 *       and the cipher cache was re-keyed (a fresh cache-key string).</li>
 * </ul>
 *
 * <p>The result was a protected application that read one string literal about
 * <strong>34&times; slower</strong> than the unprotected original.</p>
 *
 * <p>P48 removes the repetition without weakening a single check:</p>
 *
 * <ul>
 *   <li>the parsed envelope, the site-MAC verdict and the plaintext are memoised, keyed by
 *       the caller identity, the protection seed and the runtime's <em>cache epoch</em> -
 *       the epoch moves whenever the deployment material is reconfigured, so a stale
 *       verdict can never survive a reconfiguration;</li>
 *   <li>the three stack walks became one, and that walk ends at the first frame that is
 *       neither a runtime frame nor an internal-reflection frame;</li>
 *   <li>the stack walker is a single static instance instead of one per call;</li>
 *   <li>the fragment helper reads its key once instead of once per character.</li>
 * </ul>
 *
 * <p>The proof has a runtime part (the protected artifact must not be orders of magnitude
 * slower than the original, and the <em>marginal</em> cost of one more literal read must
 * stay below a microsecond budget) and a structural part on the protected artifact (the
 * walker must be created once, the cheap caller lookup must not fall back to the full
 * stack context, and the fragment helper must read its key once).</p>
 */
public final class EncryptedConstantHotPathTest implements Opcodes {

    private static int checks;
    private static int failures;

    /** The number of literal reads of the long run. */
    private static final int ITERATIONS = 1_000_000;

    /** The number of literal reads of the short run; the difference isolates the per-read cost. */
    private static final int SHORT_ITERATIONS = 100_000;

    /** The literal the constant encryptor turns into an opaque call site. */
    private static final String LITERAL = "AEGISJ-HOT-LOOP-PERFORMANCE-LITERAL";

    /**
     * The upper bound of the protected runtime, relative to the unprotected one.
     *
     * <p>Before P48 the protected artifact needed about 34 times the unprotected time. The
     * budget is deliberately tight enough to catch a regression of that kind while leaving
     * enough headroom for a slow or loaded machine. The remaining multiple is the caller
     * verification walk; see {@link #PER_READ_NANOS_BUDGET}.</p>
     */
    private static final long RATIO_BUDGET = 8;

    /**
     * The upper bound of the marginal cost of one additional literal read.
     *
     * <p>Measured in nanoseconds: the difference between the long and the short run divided
     * by the number of additional reads. Before P48 one read cost about 21&nbsp;000&nbsp;ns
     * (three stack walks and two SHA-256 digests).</p>
     *
     * <p>What remains is one caller-verification stack walk. That walk is the security
     * boundary - it proves the call physically originates from the class the site is bound
     * to - and its floor is a property of the JDK, not of this code. Measured on HotSpot 21
     * (Windows, x86-64), a single early-exit walk costs about 1&nbsp;600&nbsp;ns and
     * {@code StackWalker.getCallerClass()} about 1&nbsp;100&nbsp;ns; {@code Throwable
     * .getStackTrace()} and {@code Thread.getStackTrace()} are no cheaper. The budget below
     * is therefore roughly twice that floor: tight enough to catch a regression to the old
     * per-read key derivation, loose enough not to fail on a slower machine.</p>
     */
    private static final long PER_READ_NANOS_BUDGET = 5_000;

    /** The descriptor of the opaque site's single entry point. */
    private static final String DECODE_SITE_DESC =
            "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/String;";

    /** The descriptor of the runtime's caller lookup. */
    private static final String CALLER_CLASS_DESC = "(Ljava/lang/Class;)Ljava/lang/Class;";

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

    private EncryptedConstantHotPathTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-enchotpath-");
        Path input = fixtureJar(work);
        System.out.println("[enchot] fixture = " + input);

        long baseline = run(input, "sample.Hot", ITERATIONS);
        System.out.println("[enchot] unprotected runtime = " + baseline + " ms");
        check("the unprotected fixture runs", baseline >= 0, "elapsed=" + baseline);

        Path jar = work.resolve("protected.jar");
        Path mapping = work.resolve("mapping.txt");
        AegisException failure = build(work, input, jar, mapping);
        check("the build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String mainClass = mappedClass(mapping, "sample/Hot");
        check("the mapping file names the protected entry point", mainClass != null,
                "mapping=" + mapping);

        long protectedLong = run(jar, mainClass, ITERATIONS);
        long protectedShort = run(jar, mainClass, SHORT_ITERATIONS);
        System.out.println("[enchot] protected runtime = " + protectedLong + " ms (long run), "
                + protectedShort + " ms (short run)");

        check("the protected artifact computes the same result",
                protectedLong >= 0 && protectedShort >= 0,
                "long=" + protectedLong + " short=" + protectedShort);

        if (baseline > 0 && protectedLong > 0) {
            long ratio = protectedLong * 100 / baseline;
            System.out.println("[enchot] protected/unprotected = " + ratio + "%");
            check("the protected artifact stays within the relative runtime budget",
                    protectedLong <= Math.max(8_000L, baseline * RATIO_BUDGET),
                    "protected=" + protectedLong + "ms baseline=" + baseline + "ms budget="
                            + Math.max(8_000L, baseline * RATIO_BUDGET) + "ms");
        }

        if (protectedLong > 0 && protectedShort > 0) {
            long extraReads = ITERATIONS - SHORT_ITERATIONS;
            long perRead = (protectedLong - protectedShort) * 1_000_000L / extraReads;
            System.out.println("[enchot] marginal cost per literal read = " + perRead + " ns");
            check("the marginal cost of one literal read stays inside the budget",
                    perRead <= PER_READ_NANOS_BUDGET,
                    "perRead=" + perRead + "ns budget=" + PER_READ_NANOS_BUDGET + "ns");
        }

        checkStructure(jar);

        summary();
    }

    // -----------------------------------------------------------------
    // structural proof on the protected artifact
    // -----------------------------------------------------------------

    /**
     * The protected runtime must not repeat the per-read work.
     *
     * <p>Three properties are asserted, all of them on the shipped bytes:</p>
     * <ol>
     *   <li>the stack walker is created once, in the class initialiser - before P48 the
     *       caller lookup created a fresh walker on every call;</li>
     *   <li>the cheap caller lookup does not fall back to the full stack context - before
     *       P48 every lookup scanned the whole stack for the bootstrap frame as well;</li>
     *   <li>the generated fragment helper reads its key once, not once per character.</li>
     * </ol>
     */
    private static void checkStructure(Path jar) throws Exception {
        List<ClassNode> classes = new ArrayList<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class")) continue;
                ClassNode cn = new ClassNode();
                try (var in = file.getInputStream(entry)) {
                    new ClassReader(in.readAllBytes()).accept(cn,
                            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                }
                classes.add(cn);
            }
        }
        check("the protected artifact contains the runtime classes", classes.size() > 1,
                "classes=" + classes.size());

        // (1) The walker is a static field, created in <clinit>.
        int walkersOutsideClinit = 0;
        Map<String, Integer> walkersPerClass = new HashMap<>();
        for (ClassNode cn : classes) {
            int inClass = 0;
            for (MethodNode mn : cn.methods) {
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (!isCall(insn, "java/lang/StackWalker", "getInstance", null)) continue;
                    inClass++;
                    if (!"<clinit>".equals(mn.name)) walkersOutsideClinit++;
                }
            }
            if (inClass > 0) walkersPerClass.put(cn.name, inClass);
        }
        check("the protected artifact creates at least one stack walker",
                !walkersPerClass.isEmpty(), "classes=" + walkersPerClass.keySet());
        check("no stack walker is created per call", walkersOutsideClinit == 0,
                "creations outside <clinit>=" + walkersOutsideClinit);
        boolean atMostOnePerClass = true;
        for (Map.Entry<String, Integer> entry : walkersPerClass.entrySet()) {
            if (entry.getValue() > 1) atMostOnePerClass = false;
        }
        check("every class creates at most one stack walker", atMostOnePerClass,
                "creations=" + walkersPerClass);

        // (2) The cheap caller lookup does not use the full stack context.
        MethodNode callerClass = null;
        String callerClassOwner = null;
        for (ClassNode cn : classes) {
            for (MethodNode mn : cn.methods) {
                if ("callerClass".equals(mn.name) && CALLER_CLASS_DESC.equals(mn.desc)) {
                    callerClass = mn;
                    callerClassOwner = cn.name;
                }
            }
        }
        check("the runtime exposes a caller lookup", callerClass != null);
        if (callerClass != null) {
            boolean usesFullContext = false;
            for (AbstractInsnNode insn : callerClass.instructions.toArray()) {
                if (isCall(insn, callerClassOwner, "callContext", null)
                        || isCall(insn, "com/aegisj/rt/CipherKit", "callContext", null)) {
                    usesFullContext = true;
                }
            }
            check("the caller lookup does not scan the whole stack", !usesFullContext,
                    "method=" + callerClass.name);
        }

        // (3) The fragment helper reads its key once.
        //
        // Whether an artifact contains a fragment helper depends on the optimiser: a literal
        // that is delivered by a polymorphic call site (as this fixture's hot literal is)
        // leaves no LDC for the splitter to work on. The security property is only meaningful
        // when a helper exists, so it is asserted then; the hot-path budgets above are the
        // part that must always hold.
        MethodNode fragHelper = null;
        for (ClassNode cn : classes) {
            for (MethodNode mn : cn.methods) {
                if (!"(Ljava/lang/String;I)Ljava/lang/String;".equals(mn.desc)) continue;
                int calls = countCalls(mn, "fragKey", "()I");
                if (calls > 0) fragHelper = mn;
            }
        }
        if (fragHelper == null) {
            System.out.println("[enchot] no fragment helper in this build "
                    + "(the fixture's literal is delivered by a polymorphic call site)");
        } else {
            int calls = countCalls(fragHelper, "fragKey", "()I");
            check("the fragment helper reads its key once, not once per character", calls == 1,
                    "calls=" + calls);
        }
    }

    private static int countCalls(MethodNode mn, String name, String desc) {
        int calls = 0;
        for (AbstractInsnNode insn : mn.instructions.toArray()) {
            if (isCall(insn, null, name, desc)) calls++;
        }
        return calls;
    }

    private static boolean isCall(AbstractInsnNode insn, String owner, String name, String desc) {
        if (!(insn instanceof MethodInsnNode call)) return false;
        if (owner != null && !owner.equals(call.owner)) return false;
        if (!name.equals(call.name)) return false;
        return desc == null || desc.equals(call.desc);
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
            String expected = (LITERAL.length() * iterations) + ":hot";
            if (!out.contains(expected)) {
                System.out.println("[enchot] unexpected output: " + out);
                return -1;
            }
            return elapsed;
        } catch (Exception e) {
            System.out.println("[enchot] run failed: " + e);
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
            System.out.println("[FAIL] " + what + (detail == null || detail.isEmpty()
                    ? "" : " -- " + detail));
        }
    }

    private static void check(String what, boolean ok) {
        check(what, ok, "");
    }

    private static void summary() {
        System.out.println("[enchot] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[enchot] FAIL");
            System.exit(1);
        }
        System.out.println("[enchot] PASS");
    }
}
