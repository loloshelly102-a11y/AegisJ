package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;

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
 * Proof that the metadata scrubber removes non-JVM source metadata without changing
 * behaviour.
 *
 * <p>Even with {@code stripDebug} on, a class still carries its generic {@code Signature}
 * and language-level annotations such as Kotlin's {@code @Metadata}. Those attributes are
 * exactly what a decompiler uses to reconstruct source-shaped names and types. The suite
 * builds the same fixture twice, with the switch off and on, and asserts the difference at
 * the class-file level plus identical runtime output.</p>
 */
public final class MetadataScrubTest {

    private static final String METADATA = """
            package kotlin;

            import java.lang.annotation.ElementType;
            import java.lang.annotation.Retention;
            import java.lang.annotation.RetentionPolicy;
            import java.lang.annotation.Target;

            @Retention(RetentionPolicy.RUNTIME)
            @Target(ElementType.TYPE)
            public @interface Metadata {
                String value() default "";
            }
            """;

    private static final String BOX = """
            package meta;

            @kotlin.Metadata("source-shape")
            public class Box<T> {
                public T value;

                public <U> U id(U input) {
                    return input;
                }

                public static void main(String[] args) {
                    Box<String> box = new Box<>();
                    System.out.println(box.id("metadata-ok"));
                }
            }
            """;

    private static int checks;
    private static int failures;

    private MetadataScrubTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-metadata-");
        Path input = fixtureJar(work);

        String plain = run(input, "meta.Box");
        check("the plaintext fixture runs", "metadata-ok".equals(plain), "output=" + plain);

        Path off = work.resolve("off.jar");
        AegisException offFailure = build(work, input, off, false, "off");
        check("the scrub-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure != null) {
            summary();
            return;
        }
        String offMain = mappedClass(work.resolve("off-mapping.txt"), "meta/Box");
        ClassNode offNode = readClass(off, offMain);
        check("the scrub-off class keeps its generic signature",
                offNode != null && offNode.signature != null,
                "signature=" + (offNode == null ? "null" : offNode.signature));
        check("the scrub-off class keeps kotlin.Metadata",
                offNode != null && hasMetadata(offNode), "");

        Path on = work.resolve("on.jar");
        AegisException onFailure = build(work, input, on, true, "on");
        check("the scrub-on build succeeds", onFailure == null,
                onFailure == null ? "" : describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }
        String onMain = mappedClass(work.resolve("on-mapping.txt"), "meta/Box");
        ClassNode onNode = readClass(on, onMain);
        check("the scrub-on class has no generic signature",
                onNode != null && onNode.signature == null,
                "signature=" + (onNode == null ? "null" : onNode.signature));
        check("the scrub-on class has no kotlin.Metadata",
                onNode != null && !hasMetadata(onNode), "");
        check("parameter names are gone", onNode != null && onNode.methods.stream()
                .noneMatch(method -> method.parameters != null && !method.parameters.isEmpty()),
                "");
        String shielded = run(on, onMain);
        check("the scrubbed artifact still computes the same result",
                "metadata-ok".equals(shielded), "output=" + shielded);

        summary();
    }

    private static boolean hasMetadata(ClassNode node) {
        return has(node.visibleAnnotations) || has(node.invisibleAnnotations);
    }

    private static boolean has(List<AnnotationNode> annotations) {
        if (annotations == null) return false;
        for (AnnotationNode annotation : annotations) {
            if (annotation != null && "Lkotlin/Metadata;".equals(annotation.desc)) return true;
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

    private static AegisException build(Path work, Path input, Path output,
                                        boolean scrub, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DE33119922\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "excludedClasses:\n"
                    + "  - kotlin.Metadata\n"
                    + "entryPoints:\n"
                    + "  - meta.Box\n"
                    + "renamer:\n"
                    + "  scrubMetadata: " + scrub + "\n"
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
        cfg.renamer.scrubMetadata = scrub;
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
        Path sourceRoot = Files.createDirectories(work.resolve("src"));
        Path kotlinDir = Files.createDirectories(sourceRoot.resolve("kotlin"));
        Path metaDir = Files.createDirectories(sourceRoot.resolve("meta"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Files.writeString(kotlinDir.resolve("Metadata.java"), METADATA, StandardCharsets.UTF_8);
        Files.writeString(metaDir.resolve("Box.java"), BOX, StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("A JDK is required");
        List<String> arguments = new ArrayList<>(List.of("--release", "17",
                "-d", classesDir.toString()));
        arguments.add(kotlinDir.resolve("Metadata.java").toString());
        arguments.add(metaDir.resolve("Box.java").toString());
        if (compiler.run(null, null, null, arguments.toArray(String[]::new)) != 0) {
            throw new IllegalStateException("cannot compile the fixture");
        }

        Path jar = work.resolve("metadata.jar");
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
            System.out.println("[metadata] run failed: " + e);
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
        System.out.println("[metadata] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[metadata] FAIL");
            System.exit(1);
        }
        System.out.println("[metadata] PASS");
    }
}
