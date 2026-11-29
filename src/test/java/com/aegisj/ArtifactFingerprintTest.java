package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof for the fingerprint-removal phase (P56, P57, P58).
 *
 * <ul>
 *   <li><strong>P56 — generated-helper renaming.</strong> Every member the protector plants
 *       is named {@code aj$...} or {@code aegisj$...}. That is a grep-able fingerprint: a
 *       deobfuscator only has to sort the declared members by prefix. The structure-hidden
 *       build must contain no such name.</li>
 *   <li><strong>P57 — reflection member filters.</strong> The planted members are still real
 *       fields, so {@code getDeclaredFields()} used to return them. The application's own
 *       enumeration must see the same field count as the plaintext build.</li>
 *   <li><strong>P58 — stack-introspection shape guard.</strong> A method that reads its own
 *       frames observes the binary name of every class on the stack. The reader and its
 *       direct callers must keep their names, and a method that reads the stack must not be
 *       moved to another class.</li>
 * </ul>
 */
public final class ArtifactFingerprintTest {

    private static int checks;
    private static int failures;

    private static final String MAIN_SOURCE = """
            package fp;

            public final class Main {
                public static void main(String[] args) {
                    System.out.println("shape=" + Shape.dump());
                    System.out.println("hot=" + Shape.hot(3));
                    System.out.println("caller=" + Caller.observed());
                }
            }
            """;

    private static final String SHAPE_SOURCE = """
            package fp;

            import java.lang.reflect.Field;
            import java.lang.reflect.Method;
            import java.util.ArrayList;
            import java.util.Collections;
            import java.util.List;

            public final class Shape {
                public int alpha;
                public int beta;

                /** A hot loop, so every opaque-predicate family installs its class state. */
                public static int hot(int seed) {
                    int acc = seed;
                    for (int i = 0; i < 64; i++) {
                        acc = acc * 31 + i;
                        acc ^= acc >>> 7;
                    }
                    return acc;
                }

                /** Enumerates the declared shape exactly like a framework would. */
                public static String dump() {
                    Field[] fields = Shape.class.getDeclaredFields();
                    Method[] methods = Shape.class.getDeclaredMethods();
                    List<String> names = new ArrayList<>();
                    for (Field field : fields) names.add(field.getName());
                    Collections.sort(names);
                    return fields.length + "/" + methods.length + "/" + names;
                }
            }
            """;

    private static final String PROBE_SOURCE = """
            package fp;

            public final class Probe {
                /** Reads the caller class of its own frame. */
                public static String readCaller() {
                    return StackWalker
                            .getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
                            .getCallerClass()
                            .getName();
                }
            }
            """;

    private static final String CALLER_SOURCE = """
            package fp;

            public final class Caller {
                /** Private and static, so the extraction pass may move it to a carrier. */
                private static String worker() {
                    return Probe.readCaller();
                }

                public static String observed() {
                    return worker();
                }
            }
            """;

    private ArtifactFingerprintTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-fp-");
        Path input = fixtureJar(work);
        System.out.println("[fp] fixture = " + input);

        String plain = run(input, "fp.Main");
        System.out.println("[fp] plaintext: " + plain);

        checkMemberNames(work, input);
        checkReflectionFilter(work, input, plain);
        checkStackGuard(work, input, plain);

        summary();
    }

    // -----------------------------------------------------------------
    // P56 — no planted member name survives structure hiding
    // -----------------------------------------------------------------

    private static void checkMemberNames(Path work, Path input) throws Exception {
        Path output = work.resolve("hidden.jar");
        AegisException failure = build(work, input, output, hiddenConfig(work), "hidden", true);
        check("P56 the structure-hidden build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) return;

        int classes = 0;
        int planted = 0;
        List<String> offenders = new ArrayList<>();
        try (JarFile jar = new JarFile(output.toFile())) {
            for (Enumeration<JarEntry> entries = jar.entries(); entries.hasMoreElements(); ) {
                JarEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class")) continue;
                byte[] bytes = jar.getInputStream(entry).readAllBytes();
                // Encrypted payloads also use the .class suffix; only real class files have
                // the magic number.
                if (bytes.length < 4 || (bytes[0] & 0xff) != 0xca || (bytes[1] & 0xff) != 0xfe
                        || (bytes[2] & 0xff) != 0xba || (bytes[3] & 0xff) != 0xbe) {
                    continue;
                }
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node, 0);
                classes++;
                for (FieldNode field : node.fields) {
                    if (isPlanted(field.name)) {
                        planted++;
                        offenders.add(node.name + "." + field.name);
                    }
                }
                for (MethodNode method : node.methods) {
                    if (isPlanted(method.name)) {
                        planted++;
                        offenders.add(node.name + "#" + method.name);
                    }
                }
            }
        }
        System.out.println("[fp] scanned " + classes + " classes; planted names=" + planted
                + (offenders.isEmpty() ? "" : "; e.g. " + offenders.subList(0, Math.min(5, offenders.size()))));
        check("P56 the artifact has classes to inspect", classes > 0, "classes=" + classes);
        check("P56 no field or method name starts with aj$ or aegisj$",
                planted == 0, "offenders=" + offenders.size());
    }

    private static boolean isPlanted(String name) {
        if (name == null) return false;
        if (name.startsWith("aj$")) return name.length() > 3;
        if (!name.startsWith("aegisj") || name.length() <= 6) return false;
        char next = name.charAt(6);
        return next == '$' || Character.isUpperCase(next);
    }

    // -----------------------------------------------------------------
    // P57 — the application's own enumeration does not see the planted fields
    // -----------------------------------------------------------------

    private static void checkReflectionFilter(Path work, Path input, String plain)
            throws Exception {
        Path output = work.resolve("plain-build.jar");
        AegisException failure = build(work, input, output, plainConfig(work, false), "plain", false);
        check("P57 the build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) return;

        String prot = run(output, mainClass(work, "fp/Main", "plain"));
        System.out.println("[fp] protected: " + prot);

        int plainFields = fieldCount(plain);
        int protFields = fieldCount(prot);
        check("P57 the plaintext build declares the two application fields",
                plainFields == 2, "plain=" + plain);
        check("P57 getDeclaredFields() returns the same count after protection",
                protFields == plainFields, "plain=" + plain + " protected=" + prot);
        check("P57 getDeclaredMethods() returns the same count after protection",
                methodCount(prot) == methodCount(plain),
                "plain=" + plain + " protected=" + prot);

        // The filtering must not rely on a runtime annotation: an annotation attribute names
        // the protector in every class that carries it, and a deobfuscator can list it.
        ClassNode shape = readClass(output, mainClass(work, "fp/Shape", "plain"));
        check("P57 the protected class could be read for the marker check", shape != null);
        if (shape == null) return;
        int visible = 0;
        for (org.objectweb.asm.tree.FieldNode field : shape.fields) {
            if (field.visibleAnnotations != null) visible += field.visibleAnnotations.size();
        }
        for (org.objectweb.asm.tree.MethodNode method : shape.methods) {
            if (method.visibleAnnotations != null) visible += method.visibleAnnotations.size();
        }
        check("P57 no member carries a runtime-visible marker annotation",
                visible == 0, "annotations=" + visible);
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

    private static int fieldCount(String line) {
        String shape = part(line, "shape=");
        if (shape == null) return -1;
        int slash = shape.indexOf('/');
        if (slash < 0) return -1;
        return parse(shape.substring(0, slash));
    }

    private static int methodCount(String line) {
        String shape = part(line, "shape=");
        if (shape == null) return -1;
        int first = shape.indexOf('/');
        int second = first < 0 ? -1 : shape.indexOf('/', first + 1);
        if (second < 0) return -1;
        return parse(shape.substring(first + 1, second));
    }

    private static int parse(String value) {
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static String part(String output, String key) {
        if (output == null) return null;
        for (String line : output.split("\\R")) {
            if (line.startsWith(key)) return line.substring(key.length()).trim();
        }
        return null;
    }

    // -----------------------------------------------------------------
    // P58 — the stack reader and its direct caller keep their names
    // -----------------------------------------------------------------

    private static void checkStackGuard(Path work, Path input, String plain) throws Exception {
        String plainCaller = part(plain, "caller=");
        check("P58 the plaintext build reports the calling class",
                plainCaller != null && plainCaller.endsWith("Caller"), "plain=" + plain);

        Path output = work.resolve("plain-build.jar");
        String prot = run(output, mainClass(work, "fp/Main", "plain"));
        String protCaller = part(prot, "caller=");
        System.out.println("[fp] P58 plaintext caller=" + plainCaller + " protected caller=" + protCaller);
        check("P58 the protected build reports the same calling class",
                plainCaller != null && plainCaller.equals(protCaller),
                "plain=" + plainCaller + " protected=" + protCaller);
    }

    // -----------------------------------------------------------------
    // config
    // -----------------------------------------------------------------

    /** No structure hiding, no packager: the raw planted names and the filter are visible. */
    private static Path plainConfig(Path work, boolean unused) throws IOException {
        Path yaml = work.resolve("plain.yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x51E7F1A6C0DE1234\n"
                + "verbose: false\n"
                + "analysis:\n"
                + "  backend: LEGACY\n"
                + "extraction:\n"
                + "  enabled: true\n"
                + "renamer:\n"
                + "  reorderMembers: false\n"
                + "constants:\n"
                + "  keyFromEnvironment: false\n"
                + "  statefulDecoders: false\n"
                + "packager:\n"
                + "  enabled: false\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        return yaml;
    }

    /** Structure hiding on, but the cleartext classes stay in the JAR for the scan. */
    private static Path hiddenConfig(Path work) throws IOException {
        Path yaml = work.resolve("hidden.yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x51E7F1A6C0DE5678\n"
                + "verbose: false\n"
                + "analysis:\n"
                + "  backend: LEGACY\n"
                + "constants:\n"
                + "  keyFromEnvironment: false\n"
                + "  statefulDecoders: false\n"
                + "packager:\n"
                + "  enabled: true\n"
                + "  hideStructure: true\n"
                + "  customClassLoader: false\n"
                + "  hiddenClass: false\n"
                + "  payloadSecret: false\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        return yaml;
    }

    private static AegisException build(Path work, Path input, Path output, Path yaml,
                                        String tag, boolean structureHiding) {
        Config cfg;
        try {
            cfg = Config.load(yaml);
        } catch (AegisException e) {
            return e;
        }
        cfg.applyProfile();
        // Config.applyProfile runs *after* the YAML and re-pins a fixed set of fields, so
        // the structure-hiding switch has to be flipped here, not in the file.
        if (structureHiding) {
            cfg.packager.enabled = true;
            cfg.packager.hideStructure = true;
            cfg.packager.customClassLoader = false;
            cfg.packager.hiddenClass = false;
            cfg.packager.payloadSecret = false;
        } else {
            cfg.packager.enabled = false;
        }
        cfg.extraction.enabled = true;
        cfg.renamer.reorderMembers = false;
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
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
    // fixture
    // -----------------------------------------------------------------

    private record Source(String path, String text) {
    }

    private static Path fixtureJar(Path work) throws IOException {
        Path sourceRoot = Files.createDirectories(work.resolve("src"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path jar = work.resolve("fp.jar");

        List<Source> sources = List.of(
                new Source("fp/Main.java", MAIN_SOURCE),
                new Source("fp/Shape.java", SHAPE_SOURCE),
                new Source("fp/Probe.java", PROBE_SOURCE),
                new Source("fp/Caller.java", CALLER_SOURCE));

        List<String> arguments = new ArrayList<>();
        arguments.add("--release");
        arguments.add("17");
        arguments.add("-d");
        arguments.add(classesDir.toString());
        for (Source source : sources) {
            Path file = sourceRoot.resolve(source.path());
            Files.createDirectories(file.getParent());
            Files.writeString(file, source.text(), StandardCharsets.UTF_8);
            arguments.add(file.toString());
        }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            throw new IllegalStateException("A JDK (not a JRE) is required: no system Java compiler");
        }
        if (compiler.run(null, null, null, arguments.toArray(new String[0])) != 0) {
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

    // -----------------------------------------------------------------
    // execution
    // -----------------------------------------------------------------

    private static String mainClass(Path work, String original, String tag) throws IOException {
        Path mapping = work.resolve("mapping-" + tag + ".txt");
        if (Files.exists(mapping)) {
            for (String line : Files.readAllLines(mapping, StandardCharsets.UTF_8)) {
                if (!line.startsWith("CLASS ")) continue;
                int arrow = line.indexOf(" -> ");
                if (arrow < 0) continue;
                if (!line.substring("CLASS ".length(), arrow).equals(original)) continue;
                return line.substring(arrow + 4).trim();
            }
        }
        return original;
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
            System.out.println("[fp] run failed: " + e);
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
        System.out.println("[fp] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[fp] FAIL");
            System.exit(1);
        }
        System.out.println("[fp] PASS");
    }
}
