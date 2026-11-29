package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof that the T3 attack from {@code challenge/BLIND_DEOBFUSCATION_LOG.md} now fails.
 *
 * <p>The attack loaded the shipped decryptors from {@code challenge/protected.jar} in a fresh
 * JVM and called them reflectively with ciphertexts copied from CFR output. This test rebuilds
 * a protected JAR with the patched obfuscator, replays the same reflective/sequence shapes in a
 * genuinely separate JVM against that JAR, and asserts both return poison. It then launches the
 * same JAR with {@code java -jar} and asserts the real application path still prints the secret.
 * Finally it inspects the emitted {@code AegisRuntime} with ASM to show the public
 * {@code BUILD_SEED} field retains the build seed and the independent protection seed is
 * assembled from obfuscated fragments.</p>
 *
 * <p>Prints PASS/FAIL per check and exits nonzero on any failure. Run directly with
 * {@code java -cp <test-classes;classes;asm-jars> com.aegisj.OfflineDecryptDefenseTest}.</p>
 */
public final class OfflineDecryptDefenseTest {

    private static final String SECRET = "AEGISJ_SECRET_LITERAL_7f3a91";
    private static final long BUILD_SEED = 0xC0FFEE1234L;
    private static final long PROTECTION_SEED = 0x1357_9BDF_2468_ACE0L;
    private static final String RUNTIME = "com/aegisj/rt/AegisRuntime.class";
    private static final String POISON_MARKER = "<NUL>aegisj<NUL>";

    /** Ciphertexts captured in BLIND_DEOBFUSCATION_LOG.md (T3 output). */
    private static final String REFLECTIVE_CT =
            "QUoBAywUuRfGM0eb86AC56YNWe2j-aSJ_rn0wKjI6crG4dV7S1aK-c2nTtllf-lxvw";
    private static final String SEQUENCE_CT =
            "QUoBA-hZ_tI7QdlcFdUO_186jDcLZJLUb_7kRh4qlCID1o5oJb2lT6zh2BNMXXIWZImwsjBG66NGi4UY";
    private static final long JC_CT = 3663150220311853073L;

    /** Replays OfflineDecrypt.java in a process with no protected-JAR bootstrap frame. */
    private static final String DRIVER = """
            import java.lang.reflect.Method;
            import java.net.URLClassLoader;
            import java.nio.file.Path;

            public final class OfflineDecryptDriver {
                static Object call(ClassLoader cl, String cls, String method,
                                   Class<?>[] types, Object... args) throws Exception {
                    Class<?> c = Class.forName(cls, true, cl);
                    Method m = c.getMethod(method, types);
                    return m.invoke(null, args);
                }
                static String show(Object value) {
                    if (value == null) return "<null>";
                    return String.valueOf(value).replace("\\u0000", "<NUL>");
                }
                public static void main(String[] a) throws Exception {
                    String jar = a[0];
                    URLClassLoader cl = new URLClassLoader(
                            new java.net.URL[]{Path.of(jar).toUri().toURL()}, null);
                    String owner = "sample.Sample";
                    String reflectiveCt = "%s";
                    String seqCt = "%s";
                    System.out.println("reflective=" + show(call(cl,
                            "com.aegisj.rt.PolymorphicDecoder", "reflective",
                            new Class<?>[]{String.class, String.class, int.class, String.class},
                            owner, reflectiveCt, 0, "decodeR0")));
                    System.out.println("sequence=" + show(call(cl,
                            "com.aegisj.rt.PolymorphicDecoder", "sequence",
                            new Class<?>[]{String.class, String.class, int.class},
                            owner, seqCt, 0)));
                    Object lookup = call(cl, "java.lang.invoke.MethodHandles", "lookup",
                            new Class<?>[]{});
                    Object lookupClass = lookup.getClass().getMethod("lookupClass").invoke(lookup);
                    System.out.println("jc=" + show(call(cl, "com.aegisj.rt.AegisRuntime", "jc",
                            new Class<?>[]{long.class, String.class, String.class, Object.class},
                            %dL, "sample/Sample", "sample.Sample", lookupClass)));
                }
            }
            """.formatted(REFLECTIVE_CT, SEQUENCE_CT, JC_CT);

    private static int checks;
    private static int failures;

    private OfflineDecryptDefenseTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-t3-defense-");
        Path fixture = TestFixtures.sampleJar(work);
        Path protectedJar = work.resolve("protected.jar");
        System.out.println("[t3] fixture  = " + fixture);
        System.out.println("[t3] protected = " + protectedJar);

        // The FORTRESS profile binds the artifact to an out-of-band deployment secret:
        // the build fails closed without it and the artifact refuses to start without
        // it. The build side gets the secret; the attacker side (the fresh JVM below)
        // deliberately does not.
        TestFixtures.installDeploymentSecret();

        Config cfg = new Config();
        cfg.profile = Profile.FORTRESS;
        cfg.seed = BUILD_SEED;
        cfg.protectionSeed = PROTECTION_SEED;
        cfg.verbose = false;
        cfg.emitMapping = false;
        cfg.input = fixture;
        cfg.output = protectedJar;
        cfg.mappingFile = null;
        cfg.canaryFile = work.resolve("canary.txt");
        cfg.verify.enabled = false;
        // Keep the original com/aegisj/rt names from BLIND_DEOBFUSCATION_LOG.md so the replay
        // targets exactly the helpers the real attack called.
        cfg.packager.hideStructure = false;
        // hideBuildSeed defaults to true; keep the default so the emitted seed is hidden.
        cfg.applyProfile();
        AegisJ.obfuscate(fixture, protectedJar, cfg);
        check("patched obfuscator produced a protected JAR",
                Files.isRegularFile(protectedJar) && Files.size(protectedJar) > 0);

        checkHiddenSeedBytecode(protectedJar);

        // --- 1. replay the T3 attack in a FRESH JVM -------------------------
        Path driverDir = Files.createDirectories(work.resolve("driver"));
        Path driverSource = driverDir.resolve("OfflineDecryptDriver.java");
        Files.writeString(driverSource, DRIVER, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        check("JDK compiler available for offline harness", compiler != null);
        int compiled = compiler == null ? -1 : compiler.run(null, null, null,
                "--release", "21", "-d", driverDir.toString(), driverSource.toString());
        check("offline harness compiled", compiled == 0);

        String attackOutput = run("java", "-cp", driverDir.toString(),
                "OfflineDecryptDriver", protectedJar.toString());
        System.out.println("[t3] offline harness output:");
        for (String line : attackOutput.split("\\R")) System.out.println("     " + line);
        check("offline reflective shape returns POISON (no plaintext)",
                line(attackOutput, "reflective").contains(POISON_MARKER)
                        && !line(attackOutput, "reflective").contains("AEGISJ-LICENSE-OK"));
        check("offline sequence shape returns POISON (no plaintext)",
                line(attackOutput, "sequence").contains(POISON_MARKER)
                        && !line(attackOutput, "sequence").contains(SECRET));
        // 0x0BADF00DDEADBEEF == 841592647749320431 (the value the log mistook for success).
        check("offline jc shape returns poison long",
                line(attackOutput, "jc").contains("841592647749320431"));

        // --- 2. the real protected JAR still works --------------------------
        // The deployment side knows the secret; the attacker side above did not.
        String realOutput = run(TestFixtures.javaJarCommand(protectedJar).toArray(new String[0]));
        System.out.println("[t3] java -jar output: "
                + realOutput.trim().replace('\n', '|').replace("\u0000", "<NUL>"));
        check("real protected JAR still prints the secret", realOutput.contains(SECRET));
        check("real protected JAR still runs to completion", realOutput.contains("reflective-payload"));

        finish();
    }

    /** Assert BUILD_SEED retains the build seed and the protection seed is assembled in <clinit>. */
    private static void checkHiddenSeedBytecode(Path jar) {
        try {
            byte[] bytes;
            try (JarFile file = new JarFile(jar.toFile())) {
                JarEntry entry = file.getJarEntry(RUNTIME);
                if (entry == null) {
                    check("emitted AegisRuntime.class present", false);
                    return;
                }
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
            }
            ClassNode cn = new ClassNode();
            new ClassReader(bytes).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            boolean publicBuildSeed = false;
            boolean wholeProtectionSeed = false;
            int fragments = 0;
            boolean assembler = false;
            boolean assembledInClinit = false;
            for (FieldNode fn : cn.fields) {
                if ("BUILD_SEED".equals(fn.name)) {
                    publicBuildSeed = (fn.access & Opcodes.ACC_PUBLIC) != 0
                            && Long.valueOf(BUILD_SEED).equals(fn.value);
                }
                if (fn.name != null && fn.name.startsWith("aegisj$sf")) fragments++;
                if (fn.value instanceof Long v && v.longValue() == PROTECTION_SEED) {
                    wholeProtectionSeed = true;
                }
            }
            for (MethodNode mn : cn.methods) {
                if ("aegisj$seed".equals(mn.name)) assembler = true;
                if ("<clinit>".equals(mn.name)) {
                    for (AbstractInsnNode insn = mn.instructions.getFirst();
                         insn != null; insn = insn.getNext()) {
                        if (insn instanceof FieldInsnNode f
                                && f.getOpcode() == Opcodes.PUTSTATIC
                                && f.name != null && f.name.startsWith("aegisj$sf")) {
                            assembledInClinit = true;
                        }
                    }
                }
            }
            check("emitted runtime retains public BUILD_SEED with the configured build seed",
                    publicBuildSeed);
            check("emitted runtime splits the protection seed into >=4 obfuscated fields",
                    fragments >= 4);
            check("emitted runtime has an arithmetic protection-seed assembler", assembler);
            check("protection-seed fragments are assembled in <clinit>", assembledInClinit);

            // The public build seed is expected, but no field or long LDC may carry the whole
            // independent protection seed.
            for (MethodNode mn : cn.methods) {
                for (AbstractInsnNode insn = mn.instructions.getFirst();
                     insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Long v
                            && v.longValue() == PROTECTION_SEED) wholeProtectionSeed = true;
                }
            }
            check("no whole protection-seed long constant in emitted runtime", !wholeProtectionSeed);
        } catch (Throwable t) {
            check("emitted runtime bytecode inspection", false);
            System.out.println("        caused by: " + t);
        }
    }

    private static String line(String output, String key) {
        for (String l : output.split("\\R")) {
            if (l.startsWith(key + "=")) return l;
        }
        return "";
    }

    private static String run(String... command) {
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            process.waitFor();
            return out;
        } catch (Throwable t) {
            return "PROCESS_ERROR: " + t;
        }
    }

    private static void check(String description, boolean passed) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }

    private static void finish() {
        System.out.printf("%n[t3] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }
}
