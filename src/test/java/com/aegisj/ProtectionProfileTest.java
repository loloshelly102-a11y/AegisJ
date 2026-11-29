package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.core.ProtectionPolicy;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;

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
 * Proof for P72 — per-package protection profiles.
 *
 * <p>Three application classes live in {@code pp}, {@code pp.keep} and {@code pp.free}. The
 * profile freezes renaming for all of {@code pp}, re-enables it for {@code pp.free}, and
 * disables constant protection for {@code pp.keep}. The assertions cover the planner itself
 * (longest-prefix merge, inheritance across entries) and the emitted artifact (the frozen
 * package keeps its name and its plaintext literals; the other package is renamed and
 * encrypted).</p>
 */
public final class ProtectionProfileTest {

    private static int checks;
    private static int failures;

    private static final String MAIN_SOURCE = """
            package app;

            public final class Main {
                public static void main(String[] args) {
                    System.out.println(pp.keep.Hidden.message());
                    System.out.println(pp.free.Open.message());
                    System.out.println(pp.soft.Soft.message());
                }
            }
            """;

    private static final String HIDDEN_SOURCE = """
            package pp.keep;

            public final class Hidden {
                static final String SECRET = "keep-secret";

                public static String message() {
                    return SECRET;
                }
            }
            """;

    private static final String OPEN_SOURCE = """
            package pp.free;

            public final class Open {
                static final String SECRET = "free-secret";

                public static String message() {
                    return SECRET;
                }
            }
            """;

    private static final String SOFT_SOURCE = """
            package pp.soft;

            public final class Soft {
                static final String SECRET = "soft-secret";

                public static String message() {
                    return SECRET;
                }
            }
            """;

    private ProtectionProfileTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-pp-");
        Path input = fixtureJar(work);
        String plain = run(input, "app.Main");
        System.out.println("[pp] plaintext: " + plain);
        check("the plaintext fixture runs", plain != null
                && plain.contains("keep-secret") && plain.contains("free-secret")
                && plain.contains("soft-secret"),
                "output=" + plain);

        Config cfg = config(work, input, work.resolve("profiled.jar"));
        ProtectionPolicy policy = ProtectionPolicy.of(cfg);
        check("P72 the policy parses four profile entries", policy.size() == 4,
                "size=" + policy.size());
        check("P72 the longest prefix freezes the keep package",
                !policy.allows("pp/keep/Hidden", ProtectionPolicy.Facet.RENAME));
        check("P72 a more specific entry re-enables renaming",
                policy.allows("pp/free/Open", ProtectionPolicy.Facet.RENAME));
        check("P72 the parent entry freezes the intermediate class too",
                !policy.allows("pp/Intermediate", ProtectionPolicy.Facet.RENAME));
        check("P72 a facet that no entry names inherits the global value",
                policy.allows("pp/free/Open", ProtectionPolicy.Facet.CONSTANTS)
                        && policy.allows("other/Unrelated", ProtectionPolicy.Facet.RENAME));
        check("P72 a facet named by the most specific entry wins",
                !policy.allows("pp/keep/Hidden", ProtectionPolicy.Facet.CONSTANTS));
        check("P72 a renamed package can still opt out of constants",
                !policy.allows("pp/soft/Soft", ProtectionPolicy.Facet.CONSTANTS)
                        && policy.allows("pp/soft/Soft", ProtectionPolicy.Facet.RENAME));

        AegisException failure = build(cfg);
        check("the profiled build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String mainClass = mappedClass(work.resolve("mapping-pp.txt"), "app/Main");
        String openClass = mappedClass(work.resolve("mapping-pp.txt"), "pp/free/Open");
        String hiddenClass = mappedClass(work.resolve("mapping-pp.txt"), "pp/keep/Hidden");
        String softClass = mappedClass(work.resolve("mapping-pp.txt"), "pp/soft/Soft");
        check("P72 the unprotected entry class was renamed", mainClass != null,
                "mapped=" + mainClass);
        check("P72 the re-enabled package was renamed", openClass != null,
                "mapped=" + openClass);
        check("P72 a renamed package with constants off is still renamed",
                softClass != null, "mapped=" + softClass);
        check("P72 the frozen class was not renamed", hiddenClass == null,
                "mapped=" + hiddenClass);

        if (mainClass != null) {
            String protectedOutput = run(cfg.output, mainClass);
            System.out.println("[pp] protected: " + protectedOutput);
            check("P72 the profiled artifact computes the same result",
                    plain != null && plain.equals(protectedOutput),
                    "plain=" + plain + " protected=" + protectedOutput);
        }

        check("P72 the frozen class exists under its original name",
                classBytes(cfg.output, "pp/keep/Hidden") != null);
        byte[] hidden = classBytes(cfg.output, "pp/keep/Hidden");
        check("P72 the frozen package keeps its plaintext literal",
                hidden != null && contains(hidden, "keep-secret"));
        ClassNode hiddenNode = readClass(cfg.output, "pp/keep/Hidden");
        check("P72 the frozen package keeps its ConstantValue",
                hiddenNode != null && hasValue(hiddenNode, "SECRET", "keep-secret"),
                hiddenNode == null ? "no class" : "fields=" + hiddenNode.fields.size());

        if (openClass != null) {
            byte[] open = classBytes(cfg.output, openClass);
            check("P72 the protected package does not expose its literal",
                    open != null && !contains(open, "free-secret"));
            ClassNode openNode = readClass(cfg.output, openClass);
            check("P72 the protected package has no ConstantValue",
                    openNode != null && openNode.fields.stream().noneMatch(f -> f.value != null));
        }

        if (softClass != null) {
            byte[] soft = classBytes(cfg.output, softClass);
            check("P72 a renamed package with constants off keeps its plaintext literal",
                    soft != null && contains(soft, "soft-secret"));
            ClassNode softNode = readClass(cfg.output, softClass);
            check("P72 a renamed package with constants off keeps its ConstantValue",
                    softNode != null && hasValue(softNode, "SECRET", "soft-secret"));
        }

        summary();
    }

    // -----------------------------------------------------------------
    // config / build
    // -----------------------------------------------------------------

    private static Config config(Path work, Path input, Path output) throws Exception {
        Path yaml = work.resolve("pp.yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x51E7B22C0FFEE123\n"
                + "verbose: false\n"
                + "analysis:\n"
                + "  backend: LEGACY\n"
                + "constants:\n"
                + "  keyFromEnvironment: false\n"
                + "  statefulDecoders: false\n"
                + "packager:\n"
                + "  enabled: false\n"
                + "verify:\n"
                + "  enabled: false\n"
                + "protection:\n"
                + "  profiles:\n"
                + "    pp:\n"
                + "      rename: false\n"
                + "    pp.keep:\n"
                + "      constants: false\n"
                + "    pp.free:\n"
                + "      rename: true\n"
                + "    pp.soft:\n"
                + "      rename: true\n"
                + "      constants: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.packager.enabled = false;
        cfg.verify.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve("mapping-pp.txt");
        cfg.canaryFile = work.resolve("canary-pp.txt");
        return cfg;
    }

    private static AegisException build(Config cfg) {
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
    // helpers
    // -----------------------------------------------------------------

    private static boolean hasValue(ClassNode node, String fieldName, Object expected) {
        for (FieldNode field : node.fields) {
            if (field.name.equals(fieldName)) return expected.equals(field.value);
        }
        return false;
    }

    private static ClassNode readClass(Path jar, String internalName) throws IOException {
        byte[] bytes = classBytes(jar, internalName);
        if (bytes == null) return null;
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
        return node;
    }

    private static byte[] classBytes(Path jar, String internalName) throws IOException {
        if (internalName == null) return null;
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(internalName + ".class");
            return entry == null ? null : file.getInputStream(entry).readAllBytes();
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

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceRoot = Files.createDirectories(work.resolve("src"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path jar = work.resolve("pp.jar");
        List<Path> sources = List.of(
                write(sourceRoot, "app/Main.java", MAIN_SOURCE),
                write(sourceRoot, "pp/keep/Hidden.java", HIDDEN_SOURCE),
                write(sourceRoot, "pp/free/Open.java", OPEN_SOURCE),
                write(sourceRoot, "pp/soft/Soft.java", SOFT_SOURCE));
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("a JDK is required");
        List<String> arguments = new ArrayList<>(List.of("--release", "17", "-g",
                "-d", classesDir.toString()));
        for (Path source : sources) arguments.add(source.toString());
        if (compiler.run(null, null, null, arguments.toArray(new String[0])) != 0) {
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

    private static Path write(Path root, String path, String text) throws IOException {
        Path file = root.resolve(path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, text, StandardCharsets.UTF_8);
        return file;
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
            System.out.println("[pp] run failed: " + e);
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
        System.out.println("[pp] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[pp] FAIL");
            System.exit(1);
        }
        System.out.println("[pp] PASS");
    }
}
