package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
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
 * Regression proof for the static-write duplication of the constant encryptor.
 *
 * <p>{@code constants.writeFieldsTwice} writes every {@code static final} field twice in
 * {@code <clinit>}, so a constant-inlining pass refuses to inline the value. The
 * duplication clones the instruction that produced the value.</p>
 *
 * <p>The bug this suite pins down: {@code NEWARRAY} (and {@code MULTIANEWARRAY}) are
 * {@link org.objectweb.asm.tree.IntInsnNode}s like {@code BIPUSH}, but they take their
 * element count from the operand stack. Cloning the array creation without the count
 * leaves the second creation with nothing to pop, the method's stack map frames can no
 * longer be computed, and the build dies with
 * {@code NegativeArraySizeException: -1} inside {@code ASM Frame.merge}.</p>
 *
 * <p>The fixture therefore initialises its constants with array creations - the exact
 * shape that broke the FORTRESS build of the third-party sample application. The value is
 * duplicated on the operand stack, so the array creation itself is never cloned.</p>
 */
public final class StaticWriteDuplicationTest {

    private static int checks;
    private static int failures;

    private StaticWriteDuplicationTest() {
    }

    /**
     * A class whose <clinit> creates arrays and stores them in static final fields.
     *
     * <p>The fields are allocated <em>without</em> an initialiser list on purpose: the
     * allocation instruction then sits directly in front of the {@code PUTSTATIC}, which is
     * exactly the shape that used to be cloned without its element count.</p>
     */
    private static final String ARRAY_SOURCE = """
            package arrays;

            public final class Holder {
                public static final boolean[] FLAGS = new boolean[3];
                public static final int[] NUMBERS = new int[4];
                public static final String[] WORDS = new String[2];
                public static final byte[] BYTES = new byte[3];

                static {
                    FLAGS[0] = true;
                    FLAGS[2] = true;
                    NUMBERS[0] = 1;
                    NUMBERS[1] = 2;
                    NUMBERS[2] = 3;
                    NUMBERS[3] = 4;
                    WORDS[0] = "alpha";
                    WORDS[1] = "beta";
                    BYTES[0] = 7;
                    BYTES[1] = 8;
                    BYTES[2] = 9;
                }

                public static String describe() {
                    return FLAGS.length + ":" + NUMBERS.length + ":" + WORDS.length
                            + ":" + BYTES.length + ":" + FLAGS[0] + ":" + WORDS[1]
                            + ":" + NUMBERS[3] + ":" + BYTES[0];
                }

                public static void main(String[] args) {
                    System.out.println(describe());
                }
            }
            """;

    private static final String EXPECTED = "3:4:2:3:true:beta:4:7";

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-static-writes-");
        Path input = arrayJar(work);
        System.out.println("[writes] fixture = " + input);

        // ---- (1) the build must succeed ------------------------------------
        AegisException failure = build(work, input, "duplicated", true);
        check("the build with writeFieldsTwice succeeds", failure == null,
                failure == null ? "" : describe(failure));

        AegisException baselineFailure = build(work, input, "single", false);
        check("the build without writeFieldsTwice succeeds", baselineFailure == null,
                baselineFailure == null ? "" : describe(baselineFailure));

        // ---- (2) the artifact must still run --------------------------------
        Path duplicated = work.resolve("duplicated.jar");
        Path duplicatedMapping = work.resolve("duplicated-mapping.txt");
        if (Files.exists(duplicated)) {
            String output = run(duplicated, duplicatedMapping);
            check("the protected artifact prints the expected line",
                    output.contains(EXPECTED), "output=" + output);
        } else {
            check("the protected artifact exists", false, "missing " + duplicated);
        }

        // ---- (3) the artifact must carry the shape -------------------------
        if (Files.exists(duplicated)) {
            int arrayCreates = countArrayCreations(duplicated);
            check("the protected artifact still creates the arrays", arrayCreates >= 4,
                    "arrayCreations=" + arrayCreates);
        }

        // ---- (4) the duplication must be visible ----------------------------
        if (Files.exists(duplicated)) {
            int writes = countStaticWrites(duplicated, duplicatedMapping);
            check("every static final field is written twice", writes == 8,
                    "staticWrites=" + writes);
        }

        // ---- (5) the baseline must not contain the duplication --------------
        Path single = work.resolve("single.jar");
        Path singleMapping = work.resolve("single-mapping.txt");
        if (Files.exists(single)) {
            int writes = countStaticWrites(single, singleMapping);
            check("the baseline writes each static final field once", writes == 4,
                    "staticWrites=" + writes);
        }

        summary();
    }

    // -----------------------------------------------------------------
    // build
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, String label,
                                        boolean writeFieldsTwice) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x0A55E7D0F2B7C1931\n"
                    + "protectionSeed: 0x0A55E7D0F2B7C1931\n"
                    + "verbose: false\n"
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
        cfg.constants.writeFieldsTwice = writeFieldsTwice;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        Path out = work.resolve(label + ".jar");
        cfg.output = out;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, out, cfg);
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

    private static Path arrayJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/arrays"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Holder.java");
        Path jar = work.resolve("arrays.jar");
        Files.writeString(source, ARRAY_SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required: no system Java compiler");
        }
        int result = compiler.run(null, null, null, "--release", "21",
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

    private static String run(Path jar, Path mappingFile) {
        try {
            String mainClass = findMainClass(jar, mappingFile);
            if (mainClass == null) {
                return "NO_MAIN_CLASS";
            }
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(), mainClass);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out;
        } catch (Exception e) {
            return "PROCESS_ERROR: " + e;
        }
    }

    /**
     * Locates the fixture's {@code main} method in the protected artifact.
     *
     * <p>The renamer moves the class into a neutral package but deliberately keeps the
     * {@code main} name, so the entry point can still be found by scanning the artifact.
     * The packager is disabled for this suite, so the artifact has no {@code Main-Class}
     * manifest attribute and the class has to be started by name. The mapping file names
     * the relocated class, which keeps the scan unambiguous (the injected runtime also
     * carries a {@code main} method).</p>
     */
    private static String findMainClass(Path jar, Path mappingFile) throws IOException {
        String relocated = mappedClass(mappingFile, "arrays/Holder");
        if (relocated == null) {
            return null;
        }
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(relocated + ".class");
            if (entry == null) {
                return null;
            }
            ClassNode cn = new ClassNode();
            try (var in = file.getInputStream(entry)) {
                new ClassReader(in.readAllBytes()).accept(cn,
                        ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            }
            for (MethodNode mn : cn.methods) {
                if (!mn.name.equals("main")) continue;
                if (!"([Ljava/lang/String;)V".equals(mn.desc)) continue;
                if ((mn.access & Opcodes.ACC_STATIC) == 0) continue;
                return cn.name.replace('/', '.');
            }
        }
        return null;
    }

    /** Reads {@code CLASS <old> -> <new>} out of the renamer's mapping file. */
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
    // artifact inspection
    // -----------------------------------------------------------------

    /** Counts the array creation instructions that survive in the artifact. */
    private static int countArrayCreations(Path jar) throws IOException {
        int count = 0;
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                ClassNode cn = new ClassNode();
                try (var in = file.getInputStream(entry)) {
                    new ClassReader(in.readAllBytes()).accept(cn,
                            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                }
                for (MethodNode mn : cn.methods) {
                    for (AbstractInsnNode insn : mn.instructions.toArray()) {
                        int op = insn.getOpcode();
                        if (op == Opcodes.NEWARRAY || op == Opcodes.ANEWARRAY
                                || op == Opcodes.MULTIANEWARRAY) {
                            count++;
                        }
                    }
                }
            }
        }
        return count;
    }

    /**
     * Counts the {@code PUTSTATIC} instructions that write the fixture's own
     * {@code static final} fields.
     *
     * <p>{@code constants.writeFieldsTwice} writes every one of them twice, so the
     * protected artifact must contain at least two writes per declared field.</p>
     */
    /**
     * Counts the {@code PUTSTATIC} instructions that write the fixture's own
     * {@code static final} array fields.
     *
     * <p>{@code constants.writeFieldsTwice} writes every one of them twice, so the
     * protected artifact must contain exactly two writes per array field. Other passes add
     * synthetic static fields of their own (markers, opaque predicates), so only the four
     * array-typed fields of the fixture are counted here.</p>
     */
    private static int countStaticWrites(Path jar, Path mappingFile) throws IOException {
        int count = 0;
        String relocated = mappedClass(mappingFile, "arrays/Holder");
        if (relocated == null) {
            return -1;
        }
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(relocated + ".class");
            if (entry == null) {
                return -1;
            }
            ClassNode cn = new ClassNode();
            try (var in = file.getInputStream(entry)) {
                new ClassReader(in.readAllBytes()).accept(cn,
                        ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            }
            java.util.Set<String> arrayFields = new java.util.HashSet<>();
            for (var field : cn.fields) {
                if ((field.access & Opcodes.ACC_STATIC) == 0) continue;
                if ((field.access & Opcodes.ACC_FINAL) == 0) continue;
                if (!field.desc.startsWith("[")) continue;
                arrayFields.add(field.name + ":" + field.desc);
            }
            for (MethodNode mn : cn.methods) {
                for (AbstractInsnNode insn : mn.instructions.toArray()) {
                    if (insn instanceof FieldInsnNode put
                            && put.getOpcode() == Opcodes.PUTSTATIC
                            && put.owner.equals(cn.name)
                            && arrayFields.contains(put.name + ":" + put.desc)) {
                        count++;
                    }
                }
            }
        }
        return count;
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
        System.out.println("[writes] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[writes] FAIL");
            System.exit(1);
        }
        System.out.println("[writes] PASS");
    }
}
