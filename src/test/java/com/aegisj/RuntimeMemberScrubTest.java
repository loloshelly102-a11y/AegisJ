package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof that the loader's vocabulary does not survive structure hiding.
 *
 * <p>The class and package names are already seed-randomised. Before this suite the methods
 * and fields were not: a reader of the artifact could still see {@code decryptString},
 * {@code payloadSecret}, {@code verifyAll} and {@code BUILD_SEED}, which reconstructs the
 * loader's design without reading a single class name. Every non-preserved runtime member is
 * now remapped with the same per-build seed, while the JVM entry points and reflective names
 * are kept stable.</p>
 */
public final class RuntimeMemberScrubTest {

    private static final String[] FORBIDDEN = {
            "decryptString", "decryptInt", "decryptLong", "payloadSecret",
            "requireDeploymentSecret", "verifyAll", "BUILD_SEED",
            "tampered", "watchdog", "canaryCheck", "configureTamperIndex"
    };

    private static int checks;
    private static int failures;

    private RuntimeMemberScrubTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-runtime-members-");
        Path input = TestFixtures.richJar(work.resolve("fixture"));
        String plain = run(input, "sample.Rich");
        check("the plaintext fixture runs", TestFixtures.RICH_EXPECTED.equals(plain),
                "output=" + plain);

        Path first = work.resolve("first.jar");
        AegisException firstFailure = build(work, input, first, 0x0BADF00D12345678L, "first");
        check("the first hidden build succeeds", firstFailure == null,
                firstFailure == null ? "" : describe(firstFailure));
        if (firstFailure != null) {
            summary();
            return;
        }

        List<ClassNode> classes = classes(first);
        ClassNode bootstrap = bootstrapClass(first, classes);
        check("the artifact still exposes the bootstrap main", bootstrap != null, "");
        if (bootstrap == null) {
            summary();
            return;
        }
        String runtimePackage = bootstrap.name.substring(0, bootstrap.name.lastIndexOf('/') + 1);
        Set<String> members = members(classes.stream()
                .filter(cn -> cn.name.startsWith(runtimePackage)).toList());
        List<String> leaked = new ArrayList<>();
        for (String name : members) {
            for (String forbidden : FORBIDDEN) {
                if (name.equals(forbidden)) leaked.add(name);
            }
        }
        check("no readable runtime member name survives", leaked.isEmpty(),
                "leaked=" + leaked);

        check("the bootstrap's helpers are renamed",
                bootstrap.methods.stream().noneMatch(m -> "resolveMainClass".equals(m.name)
                        || "hiddenClassMode".equals(m.name)),
                "methods=" + methodNames(bootstrap));

        String firstOutput = runJar(first);
        check("the protected artifact runs after the member scrub",
                firstOutput != null && firstOutput.contains(TestFixtures.RICH_EXPECTED),
                "output=" + firstOutput);

        Path second = work.resolve("second.jar");
        AegisException secondFailure = build(work, input, second, 0x0BADF00D87654321L, "second");
        check("the second hidden build succeeds", secondFailure == null,
                secondFailure == null ? "" : describe(secondFailure));
        if (secondFailure == null) {
            List<ClassNode> otherClasses = classes(second);
            ClassNode other = bootstrapClass(second, otherClasses);
            check("a different seed produces different helper names",
                    other != null && !methodNames(bootstrap).equals(methodNames(other)),
                    "first=" + methodNames(bootstrap) + " second="
                            + (other == null ? "none" : methodNames(other)));
        }

        summary();
    }

    private static Set<String> members(List<ClassNode> classes) {
        Set<String> out = new HashSet<>();
        for (ClassNode cn : classes) {
            for (FieldNode field : cn.fields) out.add(field.name);
            for (MethodNode method : cn.methods) out.add(method.name);
        }
        return out;
    }

    private static List<String> methodNames(ClassNode cn) {
        List<String> out = new ArrayList<>();
        for (MethodNode method : cn.methods) {
            if (!"main".equals(method.name)) out.add(method.name);
        }
        out.sort(String::compareTo);
        return out;
    }

    private static ClassNode bootstrapClass(Path jar, List<ClassNode> classes) throws IOException {
        String main;
        try (JarFile file = new JarFile(jar.toFile())) {
            var manifest = file.getManifest();
            main = manifest == null ? null
                    : manifest.getMainAttributes().getValue("Main-Class");
        }
        if (main == null) return null;
        String internal = main.replace('.', '/');
        for (ClassNode cn : classes) {
            if (internal.equals(cn.name)) return cn;
        }
        return null;
    }

    private static boolean hasMain(ClassNode cn) {
        for (MethodNode method : cn.methods) {
            if ("main".equals(method.name)
                    && "([Ljava/lang/String;)V".equals(method.desc)) return true;
        }
        return false;
    }

    private static List<ClassNode> classes(Path jar) throws IOException {
        List<ClassNode> out = new ArrayList<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode node = new ClassNode(Opcodes.ASM9);
                try {
                    new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
                } catch (Throwable encrypted) {
                    continue;
                }
                out.add(node);
            }
        }
        return out;
    }

    private static AegisException build(Path work, Path input, Path output,
                                        long seed, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: " + seed + "\n"
                    + "protectionSeed: 0x1234567890ABCDEF\n"
                    + "entryPoints:\n"
                    + "  - sample.Rich\n"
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
        cfg.seed = seed;
        cfg.protectionSeed = 0x1234567890ABCDEFL;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = true;
        cfg.packager.hideStructure = true;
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

    private record ProcessResult(int exit, String output) {
    }

    private static String runJar(Path jar) {
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-jar", jar.toString());
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return process.exitValue() == 0 ? output.trim() : "exit=" + process.exitValue()
                    + " " + output;
        } catch (Exception e) {
            return null;
        }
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
        System.out.println("[runtime-members] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[runtime-members] FAIL");
            System.exit(1);
        }
        System.out.println("[runtime-members] PASS");
    }
}
