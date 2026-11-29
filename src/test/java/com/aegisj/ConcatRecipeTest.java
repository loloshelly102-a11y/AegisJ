package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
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
 * Proof that string concatenation does not leave its recipe in the artifact.
 *
 * <p>javac compiles {@code "prefix" + a + b} to an {@code invokedynamic} whose bootstrap
 * argument is the recipe {@code "prefix\u0001\u0001"} — a plain UTF-8 string in the constant
 * pool. Renaming and flattening the surrounding method do nothing about it; round 3
 * recovered a licence-checksum format from exactly this constant. The lowering pass replaces
 * the call site with a {@code StringBuilder} chain, after which the literal parts are
 * ordinary {@code LDC}s and the constant encryptor rewrites them.</p>
 */
public final class ConcatRecipeTest {

    private static int checks;
    private static int failures;

    private static final String SOURCE = """
            package concat;

            public final class Main {
                /** A distinctive prefix that must not survive in the artifact. */
                static String build(int a, long b, String c, char d, double e) {
                    return "R7-PREFIX-91c4|" + a + "|" + b + "|" + c + "|" + d + "|" + e;
                }

                public static void main(String[] args) {
                    System.out.println(build(7, 1234567890123L, "mid", 'x', 1.5d));
                }
            }
            """;

    private ConcatRecipeTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-concat-");
        Path input = fixtureJar(work);

        String plain = run(input, "concat.Main");
        System.out.println("[concat] plaintext: " + plain);
        check("the plaintext fixture runs",
                plain != null && plain.startsWith("R7-PREFIX-91c4|7|"), "output=" + plain);

        Path output = work.resolve("protected.jar");
        AegisException failure = build(work, input, output);
        check("the build succeeds", failure == null, failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String mainClass = mappedClass(work.resolve("mapping.txt"), "concat/Main");
        String prot = run(output, mainClass);
        System.out.println("[concat] protected: " + prot);
        check("the protected artifact computes the same string",
                plain != null && plain.equals(prot), "plain=" + plain + " protected=" + prot);

        ClassNode node = readClass(output, mainClass);
        check("the protected class could be read", node != null);
        if (node == null) {
            summary();
            return;
        }

        int recipes = 0;
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (!(insn instanceof InvokeDynamicInsnNode indy)) continue;
                if (indy.bsmArgs == null) continue;
                for (Object argument : indy.bsmArgs) {
                    if (argument instanceof String text && text.contains("\u0001")) recipes++;
                }
            }
        }
        check("P-C3 no concat recipe survives in the artifact", recipes == 0,
                "recipes=" + recipes);

        // The literal prefix must not be a constant-pool UTF-8 entry any more. Searching the
        // raw class bytes is the same check an analyst performs with `strings`.
        byte[] bytes = readEntry(output, mainClass + ".class");
        check("P-C3 the literal prefix is not in the class constant pool",
                bytes != null && !contains(bytes, "R7-PREFIX-91c4|"),
                "bytes=" + (bytes == null ? "null" : bytes.length));

        summary();
    }

    private static boolean contains(byte[] haystack, String needle) {
        byte[] target = needle.getBytes(StandardCharsets.UTF_8);
        outer:
        for (int i = 0; i + target.length <= haystack.length; i++) {
            for (int j = 0; j < target.length; j++) {
                if (haystack[i + j] != target[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static byte[] readEntry(Path jar, String name) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            return entry == null ? null : file.getInputStream(entry).readAllBytes();
        }
    }

    private static ClassNode readClass(Path jar, String internalName) throws IOException {
        byte[] bytes = readEntry(jar, internalName + ".class");
        if (bytes == null) return null;
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
        return node;
    }

    private static String mappedClass(Path mappingFile, String original) throws IOException {
        if (!Files.exists(mappingFile)) return original;
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
            return line.substring(arrow + 4).trim();
        }
        return original;
    }

    private static AegisException build(Path work, Path input, Path output) {
        Path yaml = work.resolve("config.yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DE99112233\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - concat.Main\n"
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
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve("mapping.txt");
        cfg.canaryFile = work.resolve("canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        }
    }

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/concat"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("concat.jar");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("A JDK is required");
        if (compiler.run(null, null, null, "--release", "17",
                "-d", classesDir.toString(), source.toString()) != 0) {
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

    private static String run(Path jar, String mainClass) {
        if (mainClass == null) return null;
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(),
                    mainClass.replace('/', '.'));
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out.trim();
        } catch (Exception e) {
            System.out.println("[concat] run failed: " + e);
            return null;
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
        System.out.println("[concat] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[concat] FAIL");
            System.exit(1);
        }
        System.out.println("[concat] PASS");
    }
}
