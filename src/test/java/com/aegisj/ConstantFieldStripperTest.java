package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodInsnNode;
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
 * Proof for P71 — {@code ConstantValue} elimination.
 *
 * <p>The fixture declares a {@code static final String}, a {@code static final int}, a
 * {@code static final long} and an instance {@code String}. The plaintext build prints them;
 * the protected build must print exactly the same text while:</p>
 *
 * <ul>
 *   <li>every field's {@code ConstantValue} attribute is gone;</li>
 *   <li>the original string does not appear as raw bytes in the class file;</li>
 *   <li>{@code <clinit>} carries a decryptor call for the static fields;</li>
 *   <li>the flag-off build still carries the plaintext {@code ConstantValue}.</li>
 * </ul>
 */
public final class ConstantFieldStripperTest {

    private static int checks;
    private static int failures;

    private static final String SOURCE = """
            package cf;

            public final class Main {
                static final String GREETING = "hello-field";
                static final String UNUSED = "unused-field";
                static final int NUMBER = 4242;
                static final long BIG = 1234567890123L;
                final String instanceText = "instance-field";

                public static void main(String[] args) {
                    Main main = new Main();
                    System.out.println(GREETING + "|" + NUMBER + "|" + BIG + "|" + main.instanceText);
                }
            }
            """;

    private static final String CLASS_NAME = "cf/Main";
    private static final String[] PLAINTEXT_STRINGS = {"hello-field", "unused-field"};

    private ConstantFieldStripperTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-cf-");
        Path input = fixtureJar(work);
        String plain = run(input, "cf.Main");
        System.out.println("[cf] plaintext: " + plain);
        check("the plaintext fixture runs", plain != null && plain.startsWith("hello-field|4242|"),
                "output=" + plain);

        Path output = work.resolve("stripped.jar");
        AegisException failure = build(work, input, output, true, "stripped");
        check("the ConstantValue-stripping build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String protectedOutput = run(output, CLASS_NAME);
        System.out.println("[cf] protected: " + protectedOutput);
        check("P71 the protected artifact computes the same result",
                plain != null && plain.equals(protectedOutput),
                "plain=" + plain + " protected=" + protectedOutput);

        ClassNode node = readClass(output, CLASS_NAME);
        check("the protected class could be read", node != null);
        if (node == null) {
            summary();
            return;
        }

        check("P71 no eligible field keeps a ConstantValue",
                node.fields.stream().noneMatch(f -> f.value != null),
                "values=" + values(node));
        check("P71 the field descriptors survive",
                field(node, "GREETING") != null && field(node, "NUMBER") != null
                        && field(node, "BIG") != null && field(node, "instanceText") != null,
                "fields=" + names(node));
        check("P71 the static initialiser decrypts the fields",
                hasRuntimeDecode(node, "<clinit>"), "clinit=" + calls(node, "<clinit>"));

        byte[] protectedBytes = classBytes(output, CLASS_NAME);
        for (String literal : PLAINTEXT_STRINGS) {
            check("P71 '" + literal + "' is not a raw class-file string",
                    !contains(protectedBytes, literal));
        }

        Path off = work.resolve("plain-values.jar");
        AegisException offFailure = build(work, input, off, false, "off");
        check("the flag-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure == null) {
            String offOutput = run(off, CLASS_NAME);
            check("the flag-off build still computes the same result",
                    plain != null && plain.equals(offOutput), "off=" + offOutput);
            ClassNode offNode = readClass(off, CLASS_NAME);
            check("P71 with the flag off the fields keep their ConstantValue",
                    offNode != null && hasValue(offNode, "GREETING", "hello-field")
                            && hasValue(offNode, "NUMBER", Integer.valueOf(4242))
                            && hasValue(offNode, "BIG", Long.valueOf(1234567890123L)),
                    offNode == null ? "no class" : "values=" + values(offNode));
        }

        summary();
    }

    // -----------------------------------------------------------------
    // config / build
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, Path output, boolean strip,
                                        String tag) {
        Path yaml = work.resolve("cf-" + tag + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DE0F1E2D3C\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "renamer:\n"
                    + "  enabled: false\n"
                    + "constants:\n"
                    + "  keyFromEnvironment: false\n"
                    + "  statefulDecoders: false\n"
                    + "  stripFieldValues: " + strip + "\n"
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
        cfg.renamer.enabled = false;
        cfg.constants.stripFieldValues = strip;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.packager.enabled = false;
        cfg.verify.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve("mapping-" + tag + ".txt");
        cfg.canaryFile = work.resolve("canary-" + tag + ".txt");
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        }
    }

    // -----------------------------------------------------------------
    // class inspection
    // -----------------------------------------------------------------

    private static boolean hasRuntimeDecode(ClassNode node, String methodName) {
        for (MethodNode method : node.methods) {
            if (!methodName.equals(method.name) || method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call
                        && call.getOpcode() == Opcodes.INVOKESTATIC
                        && call.owner.startsWith("com/aegisj/rt/AegisRuntime")) {
                    return true;
                }
            }
        }
        return false;
    }

    private static List<String> calls(ClassNode node, String methodName) {
        List<String> out = new ArrayList<>();
        for (MethodNode method : node.methods) {
            if (!methodName.equals(method.name) || method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call) out.add(call.owner + "." + call.name);
            }
        }
        return out;
    }

    private static boolean hasValue(ClassNode node, String fieldName, Object expected) {
        FieldNode field = field(node, fieldName);
        return field != null && expected.equals(field.value);
    }

    private static FieldNode field(ClassNode node, String name) {
        for (FieldNode field : node.fields) {
            if (field.name.equals(name)) return field;
        }
        return null;
    }

    private static List<String> names(ClassNode node) {
        List<String> out = new ArrayList<>();
        for (FieldNode field : node.fields) out.add(field.name + "=" + field.value);
        return out;
    }

    private static List<String> values(ClassNode node) {
        return names(node);
    }

    // -----------------------------------------------------------------
    // fixture / io
    // -----------------------------------------------------------------

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/cf"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("cf.jar");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("a JDK is required");
        if (compiler.run(null, null, null, "--release", "17", "-g",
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

    private static ClassNode readClass(Path jar, String internalName) throws IOException {
        byte[] bytes = classBytes(jar, internalName);
        if (bytes == null) return null;
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
        return node;
    }

    private static byte[] classBytes(Path jar, String internalName) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(internalName + ".class");
            return entry == null ? null : file.getInputStream(entry).readAllBytes();
        }
    }

    private static boolean contains(byte[] haystack, String needle) {
        byte[] pattern = needle.getBytes(StandardCharsets.UTF_8);
        outer:
        for (int i = 0; i + pattern.length <= haystack.length; i++) {
            for (int j = 0; j < pattern.length; j++) {
                if (haystack[i + j] != pattern[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static String run(Path jar, String mainClass) {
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
            System.out.println("[cf] run failed: " + e);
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
        System.out.println("[cf] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[cf] FAIL");
            System.exit(1);
        }
        System.out.println("[cf] PASS");
    }
}
