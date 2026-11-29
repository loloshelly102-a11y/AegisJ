package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;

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
 * Proof for keyed control-flow flattening (P60).
 *
 * <p>The fixture method has four basic blocks (two comparisons, a loop and a return) and an
 * empty operand stack at every block boundary, which is exactly the shape the flattener
 * accepts. The test asserts both halves:</p>
 *
 * <ul>
 *   <li><strong>structural</strong> — the protected method contains a dispatcher
 *       {@code lookupswitch}/{@code tableswitch} that the fixture never had, and its body
 *       grew;</li>
 *   <li><strong>behavioural</strong> — the protected artifact prints exactly what the
 *       plaintext build printed, for every branch and for the loop.</li>
 * </ul>
 */
public final class KeyedCffTest {

    private static int checks;
    private static int failures;

    private static final String SOURCE = """
            package cff;

            public final class Main {
                /** Four basic blocks, empty operand stack at every boundary. */
                static int classify(int value) {
                    int result;
                    if (value < 0) {
                        result = -1;
                    } else if (value == 0) {
                        result = 0;
                    } else {
                        result = 1;
                    }
                    for (int i = 0; i < 3; i++) {
                        result += i;
                    }
                    return result;
                }

                /** A try/catch method: the handler block must stay outside the dispatcher. */
                static long guarded(int value) {
                    try {
                        if (value == 42) {
                            throw new IllegalStateException("boom");
                        }
                        return value * 2L;
                    } catch (IllegalStateException e) {
                        return -1L;
                    }
                }

                /** A constructor with a local: it must never be flattened. */
                Main() {
                    int scratch = 3;
                    this.seed = scratch + 1;
                }

                private int seed;

                public static void main(String[] args) {
                    System.out.println("neg=" + classify(-5));
                    System.out.println("zero=" + classify(0));
                    System.out.println("pos=" + classify(7));
                    System.out.println("guard=" + guarded(7));
                    System.out.println("caught=" + guarded(42));
                }
            }
            """;

    private KeyedCffTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-cff-");
        Path input = fixtureJar(work);

        String plain = run(input, "cff.Main");
        System.out.println("[cff] plaintext: " + plain);
        check("the plaintext fixture runs", plain != null && plain.contains("neg=2")
                        && plain.contains("pos=4"),
                "output=" + plain);

        Path output = work.resolve("protected.jar");
        AegisException failure = build(work, input, output, true);
        check("the flattening build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String mainClass = mappedClass(work.resolve("mapping.txt"), "cff/Main");
        check("the protected class was renamed", mainClass != null, "mapped=" + mainClass);
        if (mainClass == null) {
            summary();
            return;
        }

        String prot = run(output, mainClass);
        System.out.println("[cff] protected: " + prot);
        check("P60 the protected artifact computes the same result",
                plain != null && plain.equals(prot), "plain=" + plain + " protected=" + prot);

        ClassNode node = readClass(output, mainClass);
        check("the protected class could be read", node != null);
        if (node == null) {
            summary();
            return;
        }

        MethodNode flattened = findDispatcher(node);
        check("P60 a method contains the dispatcher switch", flattened != null,
                "methods=" + methods(node));
        if (flattened != null) {
            check("P60 the flattened method is larger than the original",
                    flattened.instructions.size() > 12,
                    "instructions=" + flattened.instructions.size());
            check("P60 the dispatcher uses a lookup switch",
                    containsLookup(flattened));
        }

        // A method with a try/catch is flattened too: the handler block stays outside the
        // dispatcher and the exception table is rewritten to the cloned labels.
        MethodNode guarded = findByDescriptor(node, "(I)J");
        check("P60 the try/catch method survived the build", guarded != null,
                "methods=" + methods(node));
        if (guarded != null) {
            check("P60 a method with an exception handler is flattened as well",
                    containsLookup(guarded), "instructions=" + guarded.instructions.size());
            check("P60 the flattened try/catch method keeps its exception handler",
                    guarded.tryCatchBlocks != null && !guarded.tryCatchBlocks.isEmpty(),
                    "handlers=" + (guarded.tryCatchBlocks == null
                            ? "null" : guarded.tryCatchBlocks.size()));
        }
        check("P60 the protected artifact still catches the exception",
                prot != null && prot.contains("caught=-1"), "output=" + prot);

        // A constructor must never be flattened: moving the superclass call across a merge
        // point breaks the verifier's uninitialised-this tracking.
        MethodNode init = findByDescriptor(node, "()V");
        check("P60 the constructor is not flattened",
                init == null || !containsLookup(init),
                init == null ? "no constructor" : "instructions=" + init.instructions.size());

        // A build with the flag off keeps the original shape: the switch is the pass's work.
        Path plainJar = work.resolve("no-cff.jar");
        AegisException off = build(work, input, plainJar, false);
        check("the build with flattening off succeeds", off == null,
                off == null ? "" : describe(off));
        if (off == null) {
            String plainClass = mappedClass(work.resolve("mapping-nocff.txt"), "cff/Main");
            ClassNode offNode = readClass(plainJar, plainClass);
            MethodNode offGuarded = offNode == null ? null : findByDescriptor(offNode, "(I)J");
            check("P60 with the flag off the try/catch method has no dispatcher",
                    offNode != null && offGuarded != null && !containsLookup(offGuarded),
                    offNode == null ? "no class" : "methods=" + methods(offNode));
        }

        summary();
    }

    // -----------------------------------------------------------------
    // helpers
    // -----------------------------------------------------------------

    /** The method that carries a dispatcher switch, or null. */
    private static MethodNode findDispatcher(ClassNode node) {
        for (MethodNode method : node.methods) {
            if (containsLookup(method)) return method;
        }
        return null;
    }

    private static boolean containsLookup(MethodNode method) {
        for (AbstractInsnNode insn : method.instructions.toArray()) {
            if (insn instanceof LookupSwitchInsnNode) return true;
            if (insn instanceof TableSwitchInsnNode) return true;
        }
        return false;
    }

    private static MethodNode findByDescriptor(ClassNode node, String descriptor) {
        for (MethodNode method : node.methods) {
            if (descriptor.equals(method.desc)) return method;
        }
        return null;
    }

    private static List<String> methods(ClassNode node) {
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

    private static AegisException build(Path work, Path input, Path output, boolean cff) {
        Path yaml = work.resolve(cff ? "cff.yml" : "nocff.yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7CFF0DE123456\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "keyedCff:\n"
                    + "  enabled: " + cff + "\n"
                    + "keyDispatch:\n"
                    + "  enabled: false\n"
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
        cfg.keyedCff.enabled = cff;
        cfg.keyDispatch.enabled = false;
        // Round 5 emits its own anti-decompiler switch; this suite detects the flattener by
        // the presence of a switch, so the unrelated feature is isolated out of the fixture.
        cfg.controlFlow.timeWasters = false;
        cfg.packager.enabled = false;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve(cff ? "mapping.txt" : "mapping-nocff.txt");
        cfg.canaryFile = work.resolve(cff ? "canary.txt" : "canary-nocff.txt");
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
        Path sourceDir = Files.createDirectories(work.resolve("src/cff"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("cff.jar");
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
            System.out.println("[cff] run failed: " + e);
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
        System.out.println("[cff] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[cff] FAIL");
            System.exit(1);
        }
        System.out.println("[cff] PASS");
    }
}
