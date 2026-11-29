package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.CipherKit;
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
 * First-slice J2C proof: one static int method is translated to C, compiled with Zig,
 * embedded, loaded and registered natively. The suite checks the native flag, the loader
 * call, the embedded library, and that the artifact prints the same result as the original.
 */
public final class J2cNativeTest {

    private static final String SOURCE = """
            package j2c;

            public final class Sample {
                public static int add(int a, int b) {
                    return mul(a, 2) + b;
                }

                public static int div(int a, int b) {
                    return a / b;
                }

                public static int rem(int a, int b) {
                    return a % b;
                }

                public static int mul(int a, int b) {
                    return a * b;
                }

                public static int shift(int a, int b) {
                    return a << b;
                }

                public static void main(String[] args) {
                    System.out.println(add(3, 4));
                    System.out.println(div(-7, 2));
                    System.out.println(rem(-7, 2));
                    System.out.println(mul(65536, 65536));
                    System.out.println(shift(1, 33));
                    System.out.println(div(Integer.MIN_VALUE, -1));
                    try {
                        div(1, 0);
                    } catch (ArithmeticException expected) {
                        System.out.println("div0");
                    }
                    int hash = 0;
                    for (int i = -500; i <= 500; i++) {
                        hash = hash * 31 + div(i, 7);
                        hash = hash * 31 + rem(i, 7);
                        hash = hash * 31 + mul(i, i);
                        hash = hash * 31 + shift(i, i);
                    }
                    System.out.println(hash);
                }
            }
            """;

    private static int checks;
    private static int failures;

    private J2cNativeTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-j2c-test-");
        Path input = fixtureJar(work);
        String plain = run(input, "j2c.Sample");
        check("the plaintext fixture runs", plain != null && !plain.isBlank(),
                "output=" + plain);

        Path off = work.resolve("off.jar");
        AegisException offFailure = build(work, input, off, false, "off");
        check("the J2C-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure != null) {
            summary();
            return;
        }
        ClassNode offClass = readClass(off, mappedClass(work.resolve("off-mapping.txt"),
                "j2c/Sample"));
        check("the J2C-off method is still Java bytecode",
                method(offClass, "(II)I") != null
                        && (method(offClass, "(II)I").access & Opcodes.ACC_NATIVE) == 0,
                "method=" + method(offClass, "(II)I"));

        Path on = work.resolve("on.jar");
        AegisException onFailure = build(work, input, on, true, "on");
        check("the J2C-on build succeeds", onFailure == null,
                onFailure == null ? "" : describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }
        String onMain = mappedClass(work.resolve("on-mapping.txt"), "j2c/Sample");
        ClassNode onClass = readClass(on, onMain);
        MethodNode nativeMethod = method(onClass, "(II)I");
        check("the selected method is native",
                nativeMethod != null && (nativeMethod.access & Opcodes.ACC_NATIVE) != 0,
                "method=" + nativeMethod);
        check("the selected method has no Java body",
                nativeMethod != null && nativeMethod.instructions.size() == 0, "");
        check("the class carries the J2C loader initializer",
                onClass != null && onClass.methods.stream().anyMatch(
                        m -> "<clinit>".equals(m.name) && "()V".equals(m.desc)), "");
        check("the native library is embedded", entry(on, "j2c/aegisj-j2c.dll") != null,
                "entries=" + entries(on));
        check("the native library digest is embedded",
                entry(on, "j2c/aegisj-j2c.dll.sha256") != null, "");

        Path tampered = work.resolve("tampered.jar");
        tamperLibrary(on, tampered);
        String tamperedOut = run(tampered, onMain);
        check("a replaced native library fails closed",
                tamperedOut != null && !tamperedOut.contains("10")
                        && tamperedOut.toLowerCase().contains("digest"),
                "output=" + tamperedOut);

        Path second = work.resolve("on2.jar");
        AegisException secondFailure = build(work, input, second, true, "on2");
        check("a second build with the same seed succeeds", secondFailure == null,
                secondFailure == null ? "" : describe(secondFailure));
        if (secondFailure == null) {
            check("the native library build is deterministic",
                    java.util.Arrays.equals(entry(on, "j2c/aegisj-j2c.dll"),
                            entry(second, "j2c/aegisj-j2c.dll")), "");
        }

        String protectedOut = run(on, onMain);
        check("the translated artifact prints exactly the Java result",
                plain != null && plain.equals(protectedOut), "output=" + protectedOut);

        String secret = "j2c-fortress-secret-91c4";
        Path fortress = work.resolve("fortress.jar");
        AegisException fortressFailure = buildFortress(work, input, fortress, secret);
        check("the FORTRESS + J2C build succeeds", fortressFailure == null,
                fortressFailure == null ? "" : describe(fortressFailure));
        if (fortressFailure == null) {
            check("the FORTRESS artifact keeps the J2C loader cleartext",
                    entry(fortress, "com/aegisj/j2c/J2cLoader.class") != null, "");
            String fortressOut = runJarWithSecret(fortress, secret);
            check("the FORTRESS + hideStructure J2C artifact prints the Java result",
                    plain != null && plain.equals(fortressOut), "output=" + fortressOut);
        }

        summary();
    }

    private static AegisException buildFortress(Path work, Path input, Path output,
                                                String secret) {
        Path yaml = work.resolve("config-fortress.yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.FORTRESS.name() + "\n"
                    + "seed: 0x51E7C0DEAA55DD88\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - j2c.Sample\n"
                    + "j2c:\n"
                    + "  enabled: true\n"
                    + "  methods:\n"
                    + "    - j2c.Sample#add\n"
                    + "    - j2c.Sample#div\n"
                    + "    - j2c.Sample#rem\n"
                    + "    - j2c.Sample#mul\n"
                    + "    - j2c.Sample#shift\n"
                    + "constants:\n"
                    + "  keyFromEnvironment: true\n"
                    + "verify:\n"
                    + "  enabled: false\n", StandardCharsets.UTF_8);
        } catch (IOException e) {
            return new AegisException("cannot write the fortress config", e);
        }
        Config cfg;
        try {
            cfg = Config.load(yaml);
        } catch (AegisException e) {
            return e;
        }
        cfg.applyProfile();
        cfg.j2c.enabled = true;
        cfg.j2c.methods.clear();
        cfg.j2c.methods.add("j2c.Sample#add");
        cfg.j2c.methods.add("j2c.Sample#div");
        cfg.j2c.methods.add("j2c.Sample#rem");
        cfg.j2c.methods.add("j2c.Sample#mul");
        cfg.j2c.methods.add("j2c.Sample#shift");
        cfg.verify.enabled = false;
        cfg.input = input;
        cfg.output = output;
        cfg.mappingFile = work.resolve("fortress-mapping.txt");
        cfg.canaryFile = work.resolve("fortress-canary.txt");
        System.setProperty(CipherKit.ENV_PROPERTY, secret);
        try {
            AegisJ.obfuscate(cfg.input, cfg.output, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        } catch (RuntimeException failure) {
            return new AegisException(String.valueOf(failure), failure);
        } finally {
            System.clearProperty(CipherKit.ENV_PROPERTY);
        }
    }

    private static String runJarWithSecret(Path jar, String secret) {
        try {
            ProcessBuilder pb = new ProcessBuilder("java",
                    "-D" + CipherKit.ENV_PROPERTY + "=" + secret,
                    "-jar", jar.toString());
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

    private static MethodNode method(ClassNode cn, String desc) {
        if (cn == null) return null;
        for (MethodNode mn : cn.methods) {
            if (desc.equals(mn.desc)) return mn;
        }
        return null;
    }

    private static byte[] entry(Path jar, String name) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            return entry == null ? null : file.getInputStream(entry).readAllBytes();
        }
    }

    private static void tamperLibrary(Path source, Path target) throws IOException {
        try (JarFile in = new JarFile(source.toFile());
             JarOutputStream out = new JarOutputStream(Files.newOutputStream(target))) {
            var entries = in.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                byte[] bytes;
                if (entry.getName().endsWith("aegisj-j2c.dll")) {
                    bytes = new byte[]{1, 2, 3, 4};
                } else {
                    try (var stream = in.getInputStream(entry)) {
                        bytes = stream.readAllBytes();
                    }
                }
                out.putNextEntry(new JarEntry(entry.getName()));
                out.write(bytes);
                out.closeEntry();
            }
        }
    }

    private static List<String> entries(Path jar) throws IOException {
        List<String> out = new ArrayList<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) out.add(entries.nextElement().getName());
        }
        return out;
    }

    private static ClassNode readClass(Path jar, String internalName) throws IOException {
        byte[] bytes = entry(jar, internalName + ".class");
        if (bytes == null) return null;
        ClassNode node = new ClassNode(Opcodes.ASM9);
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
                                        boolean enabled, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DEAA55DD77\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - j2c.Sample\n"
                    + "j2c:\n"
                    + "  enabled: " + enabled + "\n"
                    + "  methods:\n"
                    + "    - j2c.Sample#add\n"
                    + "    - j2c.Sample#div\n"
                    + "    - j2c.Sample#rem\n"
                    + "    - j2c.Sample#mul\n"
                    + "    - j2c.Sample#shift\n"
                    + "keyedCff:\n"
                    + "  enabled: false\n"
                    + "keyDispatch:\n"
                    + "  enabled: false\n"
                    + "extraction:\n"
                    + "  enabled: false\n"
                    + "decompilerTraps:\n"
                    + "  enabled: false\n"
                    + "controlFlow:\n"
                    + "  timeWasters: false\n"
                    + "bait:\n"
                    + "  enabled: false\n"
                    + "  lureCount: 0\n"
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
        cfg.j2c.enabled = enabled;
        cfg.j2c.methods.clear();
        cfg.j2c.methods.add("j2c.Sample#add");
        cfg.j2c.methods.add("j2c.Sample#div");
        cfg.j2c.methods.add("j2c.Sample#rem");
        cfg.j2c.methods.add("j2c.Sample#mul");
        cfg.j2c.methods.add("j2c.Sample#shift");
        cfg.keyedCff.enabled = false;
        cfg.keyDispatch.enabled = false;
        cfg.extraction.enabled = false;
        cfg.decompilerTraps.enabled = false;
        cfg.controlFlow.timeWasters = false;
        cfg.bait.enabled = false;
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
        Path sourceDir = Files.createDirectories(work.resolve("src/j2c"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Sample.java");
        Path jar = work.resolve("j2c.jar");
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
        System.out.println("[j2c-test] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[j2c-test] FAIL");
            System.exit(1);
        }
        System.out.println("[j2c-test] PASS");
    }
}
