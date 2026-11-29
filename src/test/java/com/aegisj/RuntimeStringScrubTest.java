package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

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
 * Proof that readable injected-runtime strings are replaced by seed-keyed tokens.
 *
 * <p>The control build keeps {@code "deployment secret missing"} as a raw UTF-8 literal in
 * {@code CipherKit}; the scrubbed build must not contain it and must carry a call to
 * {@code RuntimeStrings.d}. Both artifacts are executed.</p>
 */
public final class RuntimeStringScrubTest {

    private static int checks;
    private static int failures;

    private RuntimeStringScrubTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-runtime-strings-");
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        String plain = run(input, "sample.Sample");
        check("the plaintext fixture runs", plain != null && !plain.isBlank(),
                "output=" + plain);

        Path off = work.resolve("off.jar");
        AegisException offFailure = build(work, input, off, false, "off");
        check("the scrub-off build succeeds", offFailure == null,
                offFailure == null ? "" : describe(offFailure));
        if (offFailure != null) {
            summary();
            return;
        }
        byte[] offBytes = entry(off, "com/aegisj/rt/CipherKit.class");
        check("the control build really contains the readable message",
                offBytes != null && contains(offBytes, "deployment secret missing"),
                "bytes=" + (offBytes == null ? "null" : offBytes.length));

        Path on = work.resolve("on.jar");
        AegisException onFailure = build(work, input, on, true, "on");
        check("the scrub-on build succeeds", onFailure == null,
                onFailure == null ? "" : describe(onFailure));
        if (onFailure != null) {
            summary();
            return;
        }
        byte[] onBytes = entry(on, "com/aegisj/rt/CipherKit.class");
        check("the scrubbed CipherKit no longer contains the message",
                onBytes != null && !contains(onBytes, "deployment secret missing"),
                "bytes=" + (onBytes == null ? "null" : onBytes.length));
        check("the runtime string decoder is present", entry(on,
                "com/aegisj/rt/RuntimeStrings.class") != null, "");
        ClassNode cipher = readClass(on, "com/aegisj/rt/CipherKit");
        check("CipherKit calls the decoder", cipher != null && callsDecoder(cipher),
                "class=" + (cipher == null ? "null" : cipher.name));

        String protectedOut = run(on, mappedClass(work.resolve("on-mapping.txt"), "sample/Sample"));
        check("the scrubbed artifact computes the same result",
                plain != null && plain.equals(protectedOut), "output=" + protectedOut);

        summary();
    }

    private static boolean callsDecoder(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null;
                 insn = insn.getNext()) {
                if (insn instanceof MethodInsnNode call
                        && call.owner.equals("com/aegisj/rt/RuntimeStrings")
                        && call.name.equals("d")) return true;
            }
        }
        return false;
    }

    private static boolean contains(byte[] haystack, String needle) {
        byte[] target = needle.getBytes(StandardCharsets.UTF_8);
        outer:
        for (int i = 0; i + target.length <= haystack.length; i++) {
            for (int j = 0; j < target.length; j++) {
                if (haystack[i + j] != target[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static byte[] entry(Path jar, String name) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            return entry == null ? null : file.getInputStream(entry).readAllBytes();
        }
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
                                        boolean scrub, String label) {
        Path yaml = work.resolve("config-" + label + ".yml");
        try {
            Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                    + "seed: 0x51E7C0DEBB11CC77\n"
                    + "verbose: false\n"
                    + "runtimeStringScrub: " + scrub + "\n"
                    + "analysis:\n"
                    + "  backend: LEGACY\n"
                    + "entryPoints:\n"
                    + "  - sample.Sample\n"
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
        cfg.runtimeStringScrub = scrub;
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
        System.out.println("[runtime-strings] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[runtime-strings] FAIL");
            System.exit(1);
        }
        System.out.println("[runtime-strings] PASS");
    }
}
