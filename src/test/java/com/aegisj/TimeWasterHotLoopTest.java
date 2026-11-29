package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.JumpInsnNode;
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
import java.util.IdentityHashMap;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * The hot-loop performance guard.
 *
 * <p>{@code TimeWasterPass} injects a real two-iteration loop into substantial methods. In a
 * method that already loops, that makes every call execute a second loop before the original
 * body. The pass now keeps the cheap constructs but skips the injected loop when a backward
 * branch already exists, unless {@code controlFlow.timeWasterLoopOnLoopedMethods} asks for
 * maximum noise. This suite builds both variants and counts the back-edges in the emitted
 * bytecode.</p>
 */
public final class TimeWasterHotLoopTest {

    private static final String SOURCE = """
            package hot;

            public final class Hot {
                public static long work(int n) {
                    long a = 1L;
                    long b = 2L;
                    long c = 3L;
                    for (int i = 0; i < n; i++) {
                        a += i;
                        b ^= a;
                        c += b;
                    }
                    return a + b + c;
                }

                public static void main(String[] args) {
                    System.out.println(work(1000));
                }
            }
            """;

    private static int checks;
    private static int failures;

    private TimeWasterHotLoopTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-hotloop-");
        Path input = fixtureJar(work);
        String plain = run(input, "hot.Hot");
        check("the plaintext fixture runs", plain != null && !plain.isBlank(),
                "output=" + plain);

        Path off = work.resolve("loop-off.jar");
        AegisException offFailure = build(work, input, off, false, "off");
        check("the loop-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure != null) {
            summary();
            return;
        }
        String offMain = mappedClass(work.resolve("off-mapping.txt"), "hot/Hot");
        MethodNode offWork = findLongLoop(off, offMain);
        check("the loop-off class has the hot method", offWork != null, "");
        if (offWork == null) {
            summary();
            return;
        }
        check("the loop-off hot method keeps exactly its original back-edge",
                backwardBranches(offWork) == 1,
                "back-edges=" + backwardBranches(offWork));
        check("the cheap time-wasters still run in the hot method",
                hasEnvironmentPredicate(offWork), "");

        Path on = work.resolve("loop-on.jar");
        AegisException onFailure = build(work, input, on, true, "on");
        check("the loop-on build succeeds", onFailure == null,
                onFailure == null ? "" : describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }
        String onMain = mappedClass(work.resolve("on-mapping.txt"), "hot/Hot");
        MethodNode onWork = findLongLoop(on, onMain);
        check("the loop-on class has the hot method", onWork != null, "");
        if (onWork == null) {
            summary();
            return;
        }
        check("the opt-in adds the injected back-edge",
                backwardBranches(onWork) >= 2,
                "back-edges=" + backwardBranches(onWork));

        String shielded = run(on, onMain);
        check("both variants compute the same result",
                plain != null && plain.equals(shielded), "output=" + shielded);

        summary();
    }

    private static MethodNode findLongLoop(Path jar, String owner) throws IOException {
        byte[] bytes = readEntry(jar, owner + ".class");
        if (bytes == null) return null;
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
        for (MethodNode method : node.methods) {
            if ("(I)J".equals(method.desc) && method.instructions != null
                    && backwardBranches(method) > 0) return method;
        }
        return null;
    }

    private static int backwardBranches(MethodNode method) {
        IdentityHashMap<AbstractInsnNode, Integer> index = new IdentityHashMap<>();
        int ordinal = 0;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            index.put(insn, ordinal++);
        }
        int count = 0;
        for (AbstractInsnNode insn = method.instructions.getFirst(); insn != null;
             insn = insn.getNext()) {
            int at = index.get(insn);
            if (insn instanceof JumpInsnNode jump && index.get(jump.label) <= at) count++;
            if (insn instanceof TableSwitchInsnNode table) {
                if (index.get(table.dflt) <= at) count++;
                for (var label : table.labels) if (index.get(label) <= at) count++;
            }
            if (insn instanceof LookupSwitchInsnNode lookup) {
                if (index.get(lookup.dflt) <= at) count++;
                for (var label : lookup.labels) if (index.get(label) <= at) count++;
            }
        }
        return count;
    }

    private static boolean hasEnvironmentPredicate(MethodNode method) {
        AbstractInsnNode insn = method.instructions.getFirst();
        while (insn != null) {
            if (insn.getOpcode() == Opcodes.LAND) {
                AbstractInsnNode plusOne = insn.getNext();
                AbstractInsnNode plusTwo = plusOne == null ? null : plusOne.getNext();
                if (plusTwo != null && plusTwo.getOpcode() == Opcodes.LCMP) return true;
            }
            insn = insn.getNext();
        }
        return false;
    }

    private static byte[] readEntry(Path jar, String name) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            return entry == null ? null : file.getInputStream(entry).readAllBytes();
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
                                        boolean loopOnLoops, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DE55119922\n"
                    + "verbose: false\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - hot.Hot\n"
                    + "constants:\n"
                    + "  keyFromEnvironment: false\n"
                    + "  statefulDecoders: false\n"
                    + "controlFlow:\n"
                    + "  timeWasters: true\n"
                    + "  timeWasterLoopOnLoopedMethods: " + loopOnLoops + "\n"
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
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.controlFlow.timeWasters = true;
        cfg.controlFlow.timeWasterLoopOnLoopedMethods = loopOnLoops;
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
        Path sourceDir = Files.createDirectories(work.resolve("src/hot"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = sourceDir.resolve("Hot.java");
        Path jar = work.resolve("hot.jar");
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
            System.out.println("[hotloop] run failed: " + e);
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
        System.out.println("[hotloop] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[hotloop] FAIL");
            System.exit(1);
        }
        System.out.println("[hotloop] PASS");
    }
}
