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
import java.util.jar.JarOutputStream;

/**
 * Proof for the opt-in parameter-packing pass.
 *
 * <p>Selected private static methods stop taking their declared arguments and take one
 * {@code Object[]}; every call site boxes into a fresh array and the method prologue
 * unboxes. The body and the result are unchanged. The suite builds the same fixture with
 * the switch off and on, checks the descriptors in the artifact, and runs both artifacts.</p>
 */
public final class ParameterPackingTest {

    private static final String SOURCE = """
            package pack;

            public final class Main {
                private static int add(int a, int b) {
                    return a + b;
                }

                private static String join(String text, long value) {
                    return text + ":" + value;
                }

                private static double mix(double left, float right) {
                    return left * right;
                }

                private static int sum(int... values) {
                    int total = 0;
                    for (int value : values) {
                        total += value;
                    }
                    return total;
                }

                public static void main(String[] args) {
                    System.out.println(add(2, 3));
                    System.out.println(join("n", 7L));
                    System.out.println(mix(1.5d, 2.0f));
                    System.out.println(sum(1, 2, 3));
                }
            }
            """;

    private static int checks;
    private static int failures;

    private ParameterPackingTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-params-");
        Path input = fixtureJar(work);
        String plain = run(input, "pack.Main");
        check("the plaintext fixture runs", plain != null && plain.contains("5"),
                "output=" + plain);

        Path off = work.resolve("off.jar");
        AegisException offFailure = build(work, input, off, false, "off");
        check("the packing-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure != null) {
            summary();
            return;
        }
        ClassNode offClass = readClass(off, mappedClass(work.resolve("off-mapping.txt"),
                "pack/Main"));
        check("the packing-off class keeps the original descriptors",
                offClass != null && has(offClass, "(II)I") && has(offClass, "(Ljava/lang/String;J)Ljava/lang/String;")
                        && has(offClass, "(DF)D"), "methods=" + methods(offClass));

        Path on = work.resolve("on.jar");
        AegisException onFailure = build(work, input, on, true, "on");
        check("the packing-on build succeeds", onFailure == null,
                onFailure == null ? "" : describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }
        ClassNode onClass = readClass(on, mappedClass(work.resolve("on-mapping.txt"),
                "pack/Main"));
        check("the packed class was read", onClass != null, "");
        if (onClass == null) {
            summary();
            return;
        }
        check("the int method takes an Object[]",
                has(onClass, "([Ljava/lang/Object;)I"), "methods=" + methods(onClass));
        check("the String/long method takes an Object[]",
                has(onClass, "([Ljava/lang/Object;)Ljava/lang/String;"),
                "methods=" + methods(onClass));
        check("the double/float method takes an Object[]",
                has(onClass, "([Ljava/lang/Object;)D"), "methods=" + methods(onClass));
        check("the original descriptors are gone",
                !has(onClass, "(II)I")
                        && !has(onClass, "(Ljava/lang/String;J)Ljava/lang/String;")
                        && !has(onClass, "(DF)D"), "methods=" + methods(onClass));
        check("the public entry point is not packed", has(onClass, "([Ljava/lang/String;)V"),
                "methods=" + methods(onClass));
        check("a varargs method is left alone in safe mode", has(onClass, "([I)I"),
                "methods=" + methods(onClass));

        String protectedOut = run(on, mappedClass(work.resolve("on-mapping.txt"),
                "pack/Main"));
        check("the packed artifact behaves exactly like the plaintext build",
                plain != null && plain.equals(protectedOut), "output=" + protectedOut);

        summary();
    }

    private static boolean has(ClassNode cn, String desc) {
        for (MethodNode method : cn.methods) {
            if (desc.equals(method.desc)) return true;
        }
        return false;
    }

    private static List<String> methods(ClassNode cn) {
        List<String> out = new ArrayList<>();
        if (cn != null) {
            for (MethodNode method : cn.methods) out.add(method.name + method.desc);
        }
        return out;
    }

    private static ClassNode readClass(Path jar, String internalName) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(internalName + ".class");
            if (entry == null) return null;
            byte[] bytes;
            try (var in = file.getInputStream(entry)) {
                bytes = in.readAllBytes();
            }
            ClassNode node = new ClassNode(Opcodes.ASM9);
            new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
            return node;
        }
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

    private static AegisException build(Path work, Path input, Path output,
                                        boolean packing, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DE99113377\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - pack.Main\n"
                    + "packing:\n"
                    + "  enabled: " + packing + "\n"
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
        cfg.packing.enabled = packing;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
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
        Path sourceDir = Files.createDirectories(work.resolve("src/pack"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("pack.jar");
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
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(), mainClass);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return output.trim();
        } catch (Exception e) {
            return null;
        }
    }

    private static String runJar(Path jar) {
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-jar", jar.toString());
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return process.exitValue() == 0 ? output.trim()
                    : "exit=" + process.exitValue() + " " + output;
        } catch (Exception e) {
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

    private static void summary() {
        System.out.println("[params] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[params] FAIL");
            System.exit(1);
        }
        System.out.println("[params] PASS");
    }
}
