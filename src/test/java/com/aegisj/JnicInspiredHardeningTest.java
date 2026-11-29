package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.AegisRuntime;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof for the JNIC-inspired hardening: the encrypted call-site selector, the
 * annotation-driven protection scope and the instrumentation gate.
 *
 * <p>Plain Java (no JUnit).</p>
 */
public final class JnicInspiredHardeningTest {

    private static int checks;
    private static int failures;

    private JnicInspiredHardeningTest() {
    }

    public static void main(String[] args) throws Exception {
        selectorTest();
        scopeTest();
        artifactTest();
        gateTest();

        System.out.println("[jnic] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[jnic] FAIL");
            System.exit(1);
        }
        System.out.println("[jnic] PASS");
    }

    // -----------------------------------------------------------------
    // (1) the selector cipher
    // -----------------------------------------------------------------

    private static void selectorTest() {
        long seed = 0x51A7C0DEL;
        String plain = "com/aegisj/rt/AegisTraps::aegisj$idInt";
        String encrypted = CipherKit.aegisj$protectSelector(plain, seed);
        check("the encrypted selector does not contain the readable separator",
                !encrypted.contains("::"), "value=" + encrypted);
        check("the encrypted selector does not contain the owner name",
                !encrypted.contains("AegisTraps"), "value=" + encrypted);
        check("the encrypted selector carries the marker",
                encrypted.startsWith(CipherKit.SELECTOR_MARKER), "value=" + encrypted);
        check("the encrypted selector round trips",
                plain.equals(CipherKit.aegisj$unprotectSelector(encrypted, seed)));
        check("a wrong seed does not decrypt the selector",
                !plain.equals(CipherKit.aegisj$unprotectSelector(encrypted, seed ^ 0x5A5AL)));
        check("two seeds produce two different selectors",
                !encrypted.equals(CipherKit.aegisj$protectSelector(plain, seed ^ 0x5A5AL)));
        check("an unencrypted token is rejected",
                "".equals(CipherKit.aegisj$unprotectSelector("owner::method", seed)));
        check("the encrypted selector is a legal invokedynamic name",
                isLegalName(encrypted), "value=" + encrypted);
    }

    private static boolean isLegalName(String name) {
        if (name == null || name.isEmpty()) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '.' || c == ';' || c == '[' || c == '/') return false;
        }
        return true;
    }

    // -----------------------------------------------------------------
    // (2) the annotation-driven scope
    // -----------------------------------------------------------------

    private static void scopeTest() {
        Config cfg = new Config();
        cfg.protect.excludeAnnotation = "demo.Keep";
        var workspace = new com.aegisj.ingest.Workspace();
        ClassNode marked = new ClassNode(Opcodes.ASM9);
        marked.name = "demo/Marked";
        marked.superName = "java/lang/Object";
        marked.visibleAnnotations = List.of(new org.objectweb.asm.tree.AnnotationNode(
                "Ldemo/Keep;"));
        ClassNode plain = new ClassNode(Opcodes.ASM9);
        plain.name = "demo/Plain";
        plain.superName = "java/lang/Object";
        workspace.classes.put(marked.name, marked);
        workspace.classes.put(plain.name, plain);

        int touched = com.aegisj.core.ProtectionScope.apply(workspace, cfg);
        check("the scope scan reported one exclusion", touched == 1, "touched=" + touched);
        check("the annotated class is excluded",
                cfg.excludedClasses.contains("demo/Marked"), "list=" + cfg.excludedClasses);
        check("the unannotated class is not excluded",
                !cfg.excludedClasses.contains("demo/Plain"));
        check("the exclude list is honoured by isClassExcluded",
                cfg.isClassExcluded("demo/Marked"));
    }

    // -----------------------------------------------------------------
    // (3) the artifact carries no readable selector
    // -----------------------------------------------------------------

    private static void artifactTest() throws Exception {
        Path work = Files.createTempDirectory("aegisj-jnic-");
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        Path out = work.resolve("jnic.jar");
        Path yaml = work.resolve("config.yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x0BADF00D12345678\n"
                + "protectionSeed: 0x1234567890ABCDEF\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = 0x0BADF00D12345678L;
        cfg.protectionSeed = 0x1234567890ABCDEFL;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = false;
        cfg.input = input;
        cfg.output = out;
        cfg.mappingFile = work.resolve("mapping.txt");
        cfg.canaryFile = work.resolve("canary.txt");
        AegisJ.obfuscate(cfg.input, out, cfg);

        int indySites = 0;
        int readableSelectors = 0;
        List<String> readable = new ArrayList<>();
        try (JarFile file = new JarFile(out.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode cn = new ClassNode(Opcodes.ASM9);
                new ClassReader(bytes).accept(cn, 0);
                for (MethodNode mn : cn.methods) {
                    for (AbstractInsnNode insn : mn.instructions.toArray()) {
                        if (!(insn instanceof InvokeDynamicInsnNode indy)) continue;
                        indySites++;
                        for (Object argument : indy.bsmArgs) {
                            if (argument instanceof String value && value.contains("::")) {
                                readableSelectors++;
                                readable.add(value);
                            }
                        }
                        if (indy.name != null && indy.name.contains("::")) {
                            readableSelectors++;
                            readable.add(indy.name);
                        }
                    }
                }
            }
        }
        check("the artifact really contains invokedynamic sites", indySites > 0,
                "count=" + indySites);
        check("no invokedynamic site carries a readable owner::name selector",
                readableSelectors == 0, "readable=" + readable);
    }

    // -----------------------------------------------------------------
    // (4) the instrumentation gate
    // -----------------------------------------------------------------

    private static void gateTest() {
        check("a clean JVM is not reported as instrumented",
                !AegisRuntime.instrumentedJvm());
        check("the key derivation uses at least 512 rounds",
                AegisClassLoader.KDF_ROUNDS >= 512,
                "rounds=" + AegisClassLoader.KDF_ROUNDS);
        check("the payload secret binding is off by default",
                !CipherKit.isPayloadSecretBinding());
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[jnic] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
