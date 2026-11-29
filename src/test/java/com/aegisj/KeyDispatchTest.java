package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;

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
import java.util.zip.ZipFile;

/**
 * Proof for key dispatch (P59).
 *
 * <p>Two properties are asserted, one structural and one behavioural:</p>
 *
 * <ol>
 *   <li><strong>structural</strong> — an eligible method's descriptor carries the hidden
 *       {@code long}, every call site pushes a {@code long} constant in front of the call,
 *       and a shape that must not change ({@code main}, {@code <init>}, a public method,
 *       a method reference) keeps its descriptor;</li>
 *   <li><strong>behavioural</strong> — the protected artifact computes exactly what the
 *       plaintext build computed, including a recursive call and a method reference.</li>
 * </ol>
 */
public final class KeyDispatchTest {

    private static int checks;
    private static int failures;

    private static final String SOURCE = """
            package kd;

            public final class Main {
                private static int add(int a, int b) {
                    return a + b;
                }

                private static int twice(int value) {
                    return add(value, value);
                }

                /** Recursion through a private static method. */
                private static int factorial(int n) {
                    return n <= 1 ? 1 : n * factorial(n - 1);
                }

                /** Called through a method handle, so its descriptor must not change. */
                private static int quadruple(int value) {
                    return value * 4;
                }

                /** Public: an external caller could exist, so the descriptor must not change. */
                public static int open(int value) {
                    return value + 1;
                }

                public static void main(String[] args) throws Exception {
                    System.out.println("add=" + add(2, 3));
                    System.out.println("twice=" + twice(11));
                    System.out.println("fact=" + factorial(5));
                    java.util.function.IntUnaryOperator op = Main::quadruple;
                    System.out.println("quad=" + op.applyAsInt(6));
                    System.out.println("open=" + open(6));
                }
            }
            """;

    private KeyDispatchTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-kd-");
        Path input = fixtureJar(work);

        String plain = run(input, "kd.Main");
        System.out.println("[kd] plaintext: " + plain);
        check("the plaintext fixture runs", plain != null && plain.contains("add=5"),
                "output=" + plain);

        Path output = work.resolve("protected.jar");
        AegisException failure = build(work, input, output, true);
        check("the key-dispatch build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String mainClass = mappedClass(work.resolve("mapping.txt"), "kd/Main");
        check("the protected class was renamed", mainClass != null, "mapped=" + mainClass);
        if (mainClass == null) {
            summary();
            return;
        }

        String prot = run(output, mainClass);
        System.out.println("[kd] protected: " + prot);
        check("P59 the protected artifact computes the same result",
                plain != null && plain.equals(prot), "plain=" + plain + " protected=" + prot);

        ClassNode node = readClass(output, mainClass);
        check("the protected class could be read", node != null);
        if (node == null) {
            summary();
            return;
        }

        // The renamer has already renamed every method, so the assertions are keyed by
        // descriptor: a descriptor is exactly what the pass changes, and it stays
        // unambiguous across a rename.
        check("P59 a private static method carries the hidden long",
                countDescriptor(node, "(IIJ)I") == 1, "descriptors=" + descriptors(node));
        check("P59 the other private static methods carry it too",
                countDescriptor(node, "(IJ)I") == 2, "descriptors=" + descriptors(node));
        check("P59 the original private descriptor is gone",
                countDescriptor(node, "(II)I") == 0, "descriptors=" + descriptors(node));
        check("P59 main keeps its descriptor",
                countDescriptor(node, "([Ljava/lang/String;)V") == 1);
        check("P59 the constructor keeps its descriptor",
                countNamedDescriptor(node, "<init>", "()V"), "descriptors=" + descriptors(node));
        check("P59 a public method keeps its descriptor",
                countDescriptor(node, "(I)I") == 2, "descriptors=" + descriptors(node));

        // Every call to a rewritten method must push its key first. A call to a method that
        // was deliberately left alone (the public one) must not.
        List<String> keyed = List.of("(IIJ)I", "(IJ)I");
        int keyedSites = 0;
        int unkeyed = 0;
        for (MethodNode method : node.methods) {
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (!(insn instanceof MethodInsnNode call)) continue;
                if (!node.name.equals(call.owner)) continue;
                if (!keyed.contains(call.desc)) continue;
                if (pushedLongBefore(call)) {
                    keyedSites++;
                } else {
                    unkeyed++;
                }
            }
        }
        check("P59 every rewritten call site pushes its key",
                keyedSites == 5 && unkeyed == 0,
                "keyed=" + keyedSites + " unkeyed=" + unkeyed);

        // A build with the flag off must keep the original descriptors: the rewrite is the
        // flag's work, not an accident of some other pass.
        Path plainJar = work.resolve("no-key.jar");
        AegisException off = build(work, input, plainJar, false);
        check("the build with key dispatch off succeeds", off == null,
                off == null ? "" : describe(off));
        if (off == null) {
            String plainClass = mappedClass(work.resolve("mapping-nokey.txt"), "kd/Main");
            ClassNode offNode = readClass(plainJar, plainClass);
            check("P59 with the flag off the descriptors are untouched",
                    offNode != null && countDescriptor(offNode, "(II)I") == 1
                            && countDescriptor(offNode, "(IIJ)I") == 0,
                    offNode == null ? "no class" : "descriptors=" + descriptors(offNode));
        }

        summary();
    }

    // -----------------------------------------------------------------
    // helpers
    // -----------------------------------------------------------------

    private static boolean pushedLongBefore(MethodInsnNode call) {
        AbstractInsnNode previous = call.getPrevious();
        while (previous != null && previous.getOpcode() < 0) previous = previous.getPrevious();
        return previous instanceof LdcInsnNode ldc && ldc.cst instanceof Long;
    }

    private static int countDescriptor(ClassNode node, String descriptor) {
        int count = 0;
        for (MethodNode method : node.methods) {
            if (method.desc.equals(descriptor)) count++;
        }
        return count;
    }

    private static boolean countNamedDescriptor(ClassNode node, String name, String descriptor) {
        for (MethodNode method : node.methods) {
            if (method.name.equals(name) && method.desc.equals(descriptor)) return true;
        }
        return false;
    }

    private static List<String> descriptors(ClassNode node) {
        List<String> out = new ArrayList<>();
        for (MethodNode method : node.methods) out.add(method.name + method.desc);
        return out;
    }

    private static ClassNode readClass(Path jar, String internalName) throws IOException {
        if (internalName == null) return null;
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(internalName + ".class");
            if (entry == null) return null;
            ClassNode node = new ClassNode();
            new ClassReader(file.getInputStream(entry).readAllBytes())
                    .accept(node, ClassReader.SKIP_FRAMES);
            return node;
        }
    }

    private static String mappedClass(Path mappingFile, String original) throws IOException {
        if (!Files.exists(mappingFile)) return null;
        for (String line : Files.readAllLines(mappingFile, StandardCharsets.UTF_8)) {
            if (!line.startsWith("CLASS ")) continue;
            int arrow = line.indexOf(" -> ");
            if (arrow < 0) continue;
            if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
            return line.substring(arrow + 4).trim();
        }
        return null;
    }

    private static AegisException build(Path work, Path input, Path output, boolean keyDispatch) {
        Path yaml = work.resolve(keyDispatch ? "key.yml" : "nokey.yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DE12345678\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "keyDispatch:\n"
                    + "  enabled: " + keyDispatch + "\n"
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
        cfg.keyDispatch.enabled = keyDispatch;
        cfg.packager.enabled = false;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve(keyDispatch ? "mapping.txt" : "mapping-nokey.txt");
        cfg.canaryFile = work.resolve(keyDispatch ? "canary.txt" : "canary-nokey.txt");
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
        Path sourceDir = Files.createDirectories(work.resolve("src/kd"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("kd.jar");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required");
        }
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
            System.out.println("[kd] run failed: " + e);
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
        System.out.println("[kd] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[kd] FAIL");
            System.exit(1);
        }
        System.out.println("[kd] PASS");
    }
}
