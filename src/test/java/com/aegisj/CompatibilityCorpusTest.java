package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.CipherKit;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

/**
 * Modern-Java compatibility corpus: records and sealed interfaces under SSA, parameter
 * packing and (for the FORTRESS run) the packaged secret-bound path.
 */
public final class CompatibilityCorpusTest {

    private static final String SOURCE = """
            package modern;

            sealed interface Shape permits Circle, Square {
            }

            record Circle(int radius) implements Shape {
            }

            record Square(int side) implements Shape {
            }

            public final class Main {
                private static int area(Shape shape) {
                    if (shape instanceof Circle circle) {
                        return 3 * circle.radius() * circle.radius();
                    }
                    if (shape instanceof Square square) {
                        return square.side() * square.side();
                    }
                    return 0;
                }

                public static void main(String[] args) {
                    System.out.println(area(new Circle(2)) + area(new Square(3)));
                }
            }
            """;

    private static final String SECRET = "compat-corpus-secret-4e21";

    private static int checks;
    private static int failures;

    private CompatibilityCorpusTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-compat-");
        Path input = fixtureJar(work);
        String plain = run(input, "modern.Main");
        check("the plaintext records/sealed fixture runs", "21".equals(plain),
                "output=" + plain);

        Path hard = work.resolve("hard.jar");
        AegisException hardFailure = build(work, input, hard, false, "hard");
        check("the HARD SSA+packing build succeeds", hardFailure == null,
                hardFailure == null ? "" : describe(hardFailure));
        if (hardFailure != null) {
            summary();
            return;
        }
        String hardOut = run(hard, mappedClass(work.resolve("hard-mapping.txt"), "modern/Main"));
        check("the HARD artifact preserves the record/sealed result", "21".equals(hardOut),
                "output=" + hardOut);

        Path fortress = work.resolve("fortress.jar");
        AegisException fortressFailure = build(work, input, fortress, true, "fortress");
        check("the FORTRESS records/sealed build succeeds", fortressFailure == null,
                fortressFailure == null ? "" : describe(fortressFailure));
        if (fortressFailure == null) {
            String fortressOut = runJarWithSecret(fortress);
            check("the FORTRESS artifact preserves the record/sealed result",
                    "21".equals(fortressOut), "output=" + fortressOut);
        }

        summary();
    }

    private static AegisException build(Path work, Path input, Path output,
                                        boolean fortress, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: "
                    + (fortress ? Profile.FORTRESS.name() : Profile.HARD.name()) + "\n"
                    + "seed: 0x51E7C0DECC11DD99\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - modern.Main\n"
                    + "packing:\n"
                    + "  enabled: true\n"
                    + "ssa:\n"
                    + "  enabled: true\n"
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
        cfg.packing.enabled = true;
        cfg.ssa.enabled = true;
        cfg.verify.enabled = false;
        if (!fortress) cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        if (fortress) System.setProperty(CipherKit.ENV_PROPERTY, SECRET);
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        } finally {
            if (fortress) System.clearProperty(CipherKit.ENV_PROPERTY);
        }
    }

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceDir = Files.createDirectories(work.resolve("src/modern"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Main.java");
        Path jar = work.resolve("modern.jar");
        Files.writeString(source, SOURCE, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("A JDK is required");
        if (compiler.run(null, null, null, "--release", "17",
                "-d", classesDir.toString(), source.toString()) != 0) {
            throw new IllegalStateException("cannot compile the records/sealed fixture");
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

    private static String run(Path jar, String mainClass) {
        try {
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", jar.toString(), mainClass);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out.trim();
        } catch (Exception e) {
            return null;
        }
    }

    private static String runJarWithSecret(Path jar) {
        try {
            ProcessBuilder pb = new ProcessBuilder("java",
                    "-D" + CipherKit.ENV_PROPERTY + "=" + SECRET, "-jar", jar.toString());
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out.trim();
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
        System.out.println("[compat] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[compat] FAIL");
            System.exit(1);
        }
        System.out.println("[compat] PASS");
    }
}
