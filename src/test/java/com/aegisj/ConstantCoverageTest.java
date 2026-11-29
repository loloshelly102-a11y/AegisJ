package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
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
import java.util.jar.JarOutputStream;

/**
 * Proof that the constant encryptor covers the remaining scalar kinds:
 * {@code float}, {@code double} and object/array class literals.
 *
 * <p>Before this suite only strings, ints and longs were moved. A protected class therefore
 * still carried {@code LDC 1.2345678f}, {@code LDC -0.0d} and {@code LDC java/lang/String},
 * which a reader can turn back into source without touching any decryptor. The float/double
 * path uses the raw bit pattern so NaN payloads and {@code -0.0} survive exactly; the class
 * literal path resolves the decrypted name against the declaring class's loader.</p>
 */
public final class ConstantCoverageTest {

    private static final String SOURCE = """
            package coverage;

            public final class Main {
                static final float F = 1.2345678f;
                static final double D = -0.0d;

                public static void main(String[] args) {
                    System.out.println(F);
                    System.out.println(D);
                    System.out.println(Float.floatToRawIntBits(F));
                    System.out.println(Double.doubleToRawLongBits(D));
                    System.out.println(String.class.getName());
                    System.out.println(java.util.ArrayList.class.getName());
                    System.out.println(int[].class.getName());
                    System.out.println(String[][].class.getName());
                }
            }
            """;

    private static int checks;
    private static int failures;

    private ConstantCoverageTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-constants-");
        Path input = fixtureJar(work);

        String plain = run(input, "coverage.Main");
        System.out.println("[coverage] plaintext: " + plain.replace('\n', ';'));
        check("the plaintext fixture runs", plain != null && plain.contains("1.2345678"),
                "output=" + plain);

        Path output = work.resolve("protected.jar");
        AegisException failure = build(work, input, output);
        check("the build succeeds", failure == null, failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String mainClass = mappedClass(work.resolve("mapping.txt"), "coverage/Main");
        String prot = run(output, mainClass);
        System.out.println("[coverage] protected: " + prot.replace('\n', ';'));
        check("the protected artifact prints exactly the same values",
                plain != null && plain.equals(prot), "plain=" + plain + " protected=" + prot);

        ClassNode node = readClass(output, mainClass);
        check("the protected class could be read", node != null);
        if (node == null) {
            summary();
            return;
        }

        int floats = 0;
        int doubles = 0;
        int targetLiterals = 0;
        int arrayLiterals = 0;
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (!(insn instanceof LdcInsnNode ldc)) continue;
                if (ldc.cst instanceof Float) floats++;
                if (ldc.cst instanceof Double) doubles++;
                if (ldc.cst instanceof org.objectweb.asm.Type type) {
                    if (type.getSort() == org.objectweb.asm.Type.ARRAY) arrayLiterals++;
                    if (type.getSort() == org.objectweb.asm.Type.OBJECT) {
                        String name = type.getInternalName();
                        if ("java/lang/String".equals(name)
                                || "java/util/ArrayList".equals(name)
                                || "coverage/Main".equals(name)) targetLiterals++;
                    }
                }
            }
        }

        check("no float literal survives in the protected class", floats == 0,
                "float LDCs=" + floats);
        check("no double literal survives in the protected class", doubles == 0,
                "double LDCs=" + doubles);
        // The declaring class anchor is a legal loader hint; the target types must be gone.
        check("no target object class literal survives", targetLiterals == 0,
                "target object LDCs=" + targetLiterals);
        check("no array class literal survives", arrayLiterals == 0,
                "array LDCs=" + arrayLiterals);

        byte[] bytes = readEntry(output, mainClass + ".class");
        check("the float source text is not in the class constant pool",
                bytes != null && !contains(bytes, "1.2345678"), "bytes="
                        + (bytes == null ? "null" : bytes.length));
        check("a non-descriptor class literal name is not in the constant pool",
                bytes != null && !contains(bytes, "java/util/ArrayList"), "bytes="
                        + (bytes == null ? "null" : bytes.length));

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
                    + "seed: 0x51E7C0DE77112233\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - coverage.Main\n"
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
        Path sourceDir = Files.createDirectories(work.resolve("src/coverage"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("coverage.jar");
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
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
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
            System.out.println("[coverage] run failed: " + e);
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
        System.out.println("[coverage] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[coverage] FAIL");
            System.exit(1);
        }
        System.out.println("[coverage] PASS");
    }
}
