package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * Proof for P70 — external access indirection.
 *
 * <p>The fixture calls four different shapes of external member:</p>
 * <ul>
 *   <li>{@code Map.get}/{@code Map.put} (interface call);</li>
 *   <li>{@code Math.max} (static call);</li>
 *   <li>{@code Helper.twice} (static call on a library the build cannot load);</li>
 *   <li>{@code Helper.VALUE} (static field read on the same library).</li>
 * </ul>
 *
 * <p>After the build the <em>caller</em> must contain no direct reference to any of them; the
 * generated carrier must contain the original instruction; the artifact must still print
 * exactly what the plaintext build printed; and the flag-off build must keep the direct
 * calls.</p>
 */
public final class AccessIndirectionTest {

    private static int checks;
    private static int failures;

    private static final String MAIN_SOURCE = """
            package ap;

            import java.util.Map;

            public final class Main {
                public static int probe(Map<String, Integer> map) {
                    map.put("k", 3);
                    return map.get("k");
                }

                public static void main(String[] args) {
                    Map<String, Integer> map = Factory.create();
                    System.out.println("map=" + probe(map));
                    System.out.println("max=" + Math.max(4, 9));
                    System.out.println("lib=" + libext.Helper.twice(21));
                    System.out.println("field=" + libext.Helper.VALUE);
                    System.out.println("decl=" + Main.class.getDeclaredFields().length);
                }
            }
            """;

    private static final String FACTORY_SOURCE = """
            package ap;

            import java.util.HashMap;
            import java.util.Map;

            public final class Factory {
                public static Map<String, Integer> create() {
                    return new HashMap<>();
                }
            }
            """;

    private static final String HELPER_SOURCE = """
            package libext;

            public final class Helper {
                public static String VALUE = "lib-field";

                public static int twice(int value) {
                    return value * 2;
                }
            }
            """;

    private AccessIndirectionTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-ai-");
        Path library = libraryJar(work);
        Path input = fixtureJar(work, library);
        String plain = run(input, library, "ap.Main");
        System.out.println("[ai] plaintext: " + plain);
        check("the plaintext fixture runs", plain != null && plain.contains("map=3")
                && plain.contains("lib=42") && plain.contains("field=lib-field")
                && plain.contains("decl=0"),
                "output=" + plain);

        Set<String> inputClasses = classNames(input);

        Path on = work.resolve("indirection.jar");
        AegisException failure = build(work, input, on, true, "on");
        check("the indirection build succeeds", failure == null,
                failure == null ? "" : describe(failure));
        if (failure != null) {
            summary();
            return;
        }

        String mainClass = mappedClass(work.resolve("mapping-on.txt"), "ap/Main");
        check("the protected entry class was renamed", mainClass != null, "mapped=" + mainClass);
        if (mainClass == null) {
            summary();
            return;
        }

        String protectedOutput = run(on, library, mainClass);
        System.out.println("[ai] protected: " + protectedOutput);
        check("P70 the protected artifact computes the same result",
                plain != null && plain.equals(protectedOutput),
                "plain=" + plain + " protected=" + protectedOutput);

        ClassNode main = readClass(on, mainClass);
        check("the protected caller could be read", main != null);
        if (main == null) {
            summary();
            return;
        }

        check("P70 the caller no longer calls Map.get directly",
                directCalls(main, "java/util/Map", "get") == 0);
        check("P70 the caller no longer calls Map.put directly",
                directCalls(main, "java/util/Map", "put") == 0);
        check("P70 the caller no longer calls Math.max directly",
                directCalls(main, "java/lang/Math", "max") == 0);
        check("P70 the caller no longer calls Helper.twice directly",
                directCalls(main, "libext/Helper", "twice") == 0);
        check("P70 the caller no longer reads Helper.VALUE directly",
                directFieldReads(main, "libext/Helper", "VALUE") == 0);
        check("P70 the caller contains INVOKESTATIC calls to generated carriers",
                carrierCalls(main, inputClasses) > 0);

        int wrappers = 0;
        int carrierClasses = 0;
        for (ClassNode node : readAll(on)) {
            if (inputClasses.contains(node.name)) continue;
            if (node.name.startsWith("com/aegisj/rt/")) continue;
            int found = directCalls(node, "java/util/Map", "get")
                    + directCalls(node, "java/util/Map", "put")
                    + directCalls(node, "java/lang/Math", "max")
                    + directCalls(node, "libext/Helper", "twice")
                    + directFieldReads(node, "libext/Helper", "VALUE");
            if (found > 0) {
                wrappers += found;
                carrierClasses++;
            }
        }
        check("P70 a generated carrier holds the original external calls",
                wrappers >= 4 && carrierClasses > 0,
                "wrappers=" + wrappers + " classes=" + carrierClasses);

        Path off = work.resolve("direct.jar");
        AegisException offFailure = build(work, input, off, false, "off");
        check("the flag-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure == null) {
            String offClass = mappedClass(work.resolve("mapping-off.txt"), "ap/Main");
            String offOutput = run(off, library, offClass);
            check("the flag-off build computes the same result",
                    plain != null && plain.equals(offOutput), "off=" + offOutput);
            ClassNode offNode = readClass(off, offClass);
            check("P70 with the flag off the direct calls survive",
                    offNode != null
                            && directCalls(offNode, "java/util/Map", "get") > 0
                            && directCalls(offNode, "java/lang/Math", "max") > 0
                            && directCalls(offNode, "libext/Helper", "twice") > 0,
                    offNode == null ? "no class" : "calls=" + callList(offNode));
        }

        summary();
    }

    // -----------------------------------------------------------------
    // inspection
    // -----------------------------------------------------------------

    private static int directCalls(ClassNode node, String owner, String name) {
        int count = 0;
        for (MethodNode method : node.methods) {
            if (method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call && owner.equals(call.owner)
                        && name.equals(call.name)) {
                    count++;
                }
            }
        }
        return count;
    }

    private static int directFieldReads(ClassNode node, String owner, String name) {
        int count = 0;
        for (MethodNode method : node.methods) {
            if (method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof FieldInsnNode field && owner.equals(field.owner)
                        && name.equals(field.name)) {
                    count++;
                }
            }
        }
        return count;
    }

    private static int carrierCalls(ClassNode node, Set<String> inputClasses) {
        int count = 0;
        for (MethodNode method : node.methods) {
            if (method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call
                        && call.getOpcode() == Opcodes.INVOKESTATIC
                        && !inputClasses.contains(call.owner)
                        && !call.owner.startsWith("java/")
                        && !call.owner.startsWith("javax/")
                        && !call.owner.startsWith("jdk/")
                        && !call.owner.startsWith("sun/")
                        && !call.owner.startsWith("com/aegisj/")) {
                    count++;
                }
            }
        }
        return count;
    }

    private static List<String> callList(ClassNode node) {
        List<String> out = new ArrayList<>();
        for (MethodNode method : node.methods) {
            if (method.instructions == null) continue;
            for (AbstractInsnNode insn : method.instructions.toArray()) {
                if (insn instanceof MethodInsnNode call) {
                    out.add(call.owner + "." + call.name);
                }
            }
        }
        return out;
    }

    private static Set<String> classNames(Path jar) throws IOException {
        Set<String> out = new HashSet<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            for (Enumeration<JarEntry> entries = file.entries(); entries.hasMoreElements(); ) {
                String name = entries.nextElement().getName();
                if (name.endsWith(".class")) {
                    out.add(name.substring(0, name.length() - ".class".length()));
                }
            }
        }
        return out;
    }

    private static List<ClassNode> readAll(Path jar) throws IOException {
        List<ClassNode> out = new ArrayList<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            for (Enumeration<JarEntry> entries = file.entries(); entries.hasMoreElements(); ) {
                JarEntry entry = entries.nextElement();
                if (!entry.getName().endsWith(".class")) continue;
                byte[] bytes = file.getInputStream(entry).readAllBytes();
                if (bytes.length < 4 || (bytes[0] & 0xff) != 0xca
                        || (bytes[1] & 0xff) != 0xfe) {
                    continue;   // encrypted payload with a .class suffix
                }
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
                out.add(node);
            }
        }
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

    // -----------------------------------------------------------------
    // config / build
    // -----------------------------------------------------------------

    private static AegisException build(Path work, Path input, Path output, boolean indirection,
                                        String tag) {
        Path yaml = work.resolve("ai-" + tag + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7A11D1EC71042\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "constants:\n"
                    + "  keyFromEnvironment: false\n"
                    + "  statefulDecoders: false\n"
                    + "indirection:\n"
                    + "  enabled: " + indirection + "\n"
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
        cfg.indirection.enabled = indirection;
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
    // fixture
    // -----------------------------------------------------------------

    private static Path fixtureJar(Path work, Path library) throws IOException {
        Path sourceRoot = Files.createDirectories(work.resolve("src"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path jar = work.resolve("ap.jar");
        List<Path> sources = List.of(write(sourceRoot, "ap/Main.java", MAIN_SOURCE),
                write(sourceRoot, "ap/Factory.java", FACTORY_SOURCE));
        compile(sources, classesDir, library);
        jarTo(classesDir, jar);
        return jar;
    }

    private static Path libraryJar(Path work) throws IOException {
        Path sourceRoot = Files.createDirectories(work.resolve("libsrc"));
        Path classesDir = Files.createDirectories(work.resolve("libclasses"));
        Path jar = work.resolve("libext.jar");
        compile(List.of(write(sourceRoot, "libext/Helper.java", HELPER_SOURCE)), classesDir, null);
        jarTo(classesDir, jar);
        return jar;
    }

    private static Path write(Path root, String path, String text) throws IOException {
        Path file = root.resolve(path);
        Files.createDirectories(file.getParent());
        Files.writeString(file, text, StandardCharsets.UTF_8);
        return file;
    }

    private static void compile(List<Path> sources, Path classesDir, Path classpath)
            throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("a JDK is required");
        List<String> arguments = new ArrayList<>(List.of("--release", "17", "-g",
                "-d", classesDir.toString()));
        if (classpath != null) {
            arguments.add("-cp");
            arguments.add(classpath.toString());
        }
        for (Path source : sources) arguments.add(source.toString());
        if (compiler.run(null, null, null, arguments.toArray(new String[0])) != 0) {
            throw new IllegalStateException("cannot compile the fixture");
        }
    }

    private static void jarTo(Path classesDir, Path jar) throws IOException {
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
    }

    private static String run(Path jar, Path library, String mainClass) {
        if (mainClass == null) return null;
        try {
            String classpath = jar + java.io.File.pathSeparator + library;
            ProcessBuilder pb = new ProcessBuilder("java", "-cp", classpath,
                    mainClass.replace('/', '.'));
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(),
                    StandardCharsets.UTF_8);
            process.waitFor();
            return out.trim();
        } catch (Exception e) {
            System.out.println("[ai] run failed: " + e);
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
        System.out.println("[ai] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[ai] FAIL");
            System.exit(1);
        }
        System.out.println("[ai] PASS");
    }
}
