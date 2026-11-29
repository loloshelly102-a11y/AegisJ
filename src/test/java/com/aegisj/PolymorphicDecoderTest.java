package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Handle;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.OutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;

/**
 * Plain-Java proof for the anti-AI constant-decryption hardening.
 *
 * <p>Builds a fixture with five small literals and one oversized literal, obfuscates it twice
 * (polymorphic decryptors on and off), and asserts with ASM that:</p>
 * <ul>
 *   <li>the on-output uses only opaque no-argument invokedynamic decryptor sites;</li>
 *   <li>no plaintext literal survives as a raw LDC;</li>
 *   <li>decoy plaintexts are present in unreachable fake-decryptor blocks;</li>
 *   <li>flipping the flag changes the fixture's bytecode;</li>
 *   <li>the on-output still loads on a real JVM and returns every literal unchanged.</li>
 * </ul>
 *
 * <p>Prints PASS/FAIL per check and exits nonzero on any failure. Run directly with
 * {@code java -cp <test-classes;classes;asm-jars> com.aegisj.PolymorphicDecoderTest}.</p>
 */
public final class PolymorphicDecoderTest {

    private static final String APP_INTERNAL = "polyfixture/PolySample";
    private static final String APP_BINARY = "polyfixture.PolySample";
    private static final String POLY = "com/aegisj/rt/PolymorphicDecoder";
    private static final String[] LITERALS = {
            "aegisj-poly-alpha-7f3a91",
            "aegisj-poly-bravo-2c18d4",
            "aegisj-poly-charlie-90fe22",
            "aegisj-poly-delta-4b7e13",
            "aegisj-poly-echo-d81a66",
            "aegisj-poly-large-" + "x".repeat(37_000)
    };
    private static final String[] METHODS = {"a", "b", "c", "d", "e", "f"};
    private static final List<String> DECOYS = List.of(
            "license accepted", "debug mode", "admin", "feature unlocked",
            "root granted", "trial active");

    private static int checks;
    private static int failures;

    private PolymorphicDecoderTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-poly-proof-");
        Path fixture = buildFixture(work);
        System.out.println("[poly] fixture = " + fixture);

        Path onJar = work.resolve("polymorphic-on.jar");
        Path offJar = work.resolve("polymorphic-off.jar");
        AegisJ.obfuscate(fixture, onJar, config(onJar, true));
        AegisJ.obfuscate(fixture, offJar, config(offJar, false));

        byte[] onClass = readClass(onJar, APP_INTERNAL + ".class");
        byte[] offClass = readClass(offJar, APP_INTERNAL + ".class");
        check("both outputs contain the fixture class", onClass != null && offClass != null);
        check("the opaque decoder's nested envelope type is packaged",
                readClass(onJar, POLY + "$SiteEnvelope.class") != null);
        check("the opaque decoder's nested caller-binding type is packaged",
                readClass(onJar, POLY + "$SiteBinding.class") != null);
        if (onClass == null || offClass == null) {
            finish();
            return;
        }

        ClassNode on = parse(onClass);
        Set<String> shapes = collectShapes(on);
        System.out.println("[poly] shapes = " + shapes);
        check("all decryptor calls use the single opaque site family", shapes.equals(Set.of("site")),
                "shapes=" + shapes);
        check("small literals use opaque sites and the oversized literal falls back safely",
                opaqueSiteCount(on) == LITERALS.length - 1, "sites=" + opaqueSiteCount(on));

        List<String> ldcStrings = collectLdcStrings(on);
        boolean raw = false;
        for (String literal : LITERALS) {
            for (String s : ldcStrings) {
                if (s.contains(literal)) raw = true;
            }
        }
        check("no raw plaintext literal remains as an LDC", !raw);

        long decoysFound = ldcStrings.stream().filter(DECOYS::contains).count();
        System.out.println("[poly] decoy strings = " + decoysFound);
        check("decoy plaintexts are present (found " + decoysFound + ")", decoysFound >= 1);

        check("flipping constants.polymorphicDecryptors changes the bytecode",
                !Arrays.equals(onClass, offClass));

        checkRuntime(onJar);

        finish();
    }

    /** Load the obfuscated fixture on a real JVM and verify every literal decrypts exactly. */
    private static void checkRuntime(Path jar) {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, null)) {
            Class<?> sample = loader.loadClass(APP_BINARY);
            for (int i = 0; i < LITERALS.length; i++) {
                String actual = (String) sample.getMethod(METHODS[i]).invoke(null);
                check("runtime decrypts " + METHODS[i] + "() exactly",
                        LITERALS[i].equals(actual),
                        "expected=" + LITERALS[i] + " actual=" + actual);
            }
        } catch (Throwable t) {
            fail("runtime execution", t);
        }
    }

    /** Classify one decryptor invocation into a structural shape family. */
    private static Set<String> collectShapes(ClassNode cn) {
        Set<String> out = new LinkedHashSet<>();
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn = mn.instructions.getFirst();
                 insn != null; insn = insn.getNext()) {
                if (insn instanceof MethodInsnNode call) {
                    if (POLY.equals(call.owner)) {
                        switch (call.name) {
                            case "direct" -> out.add("direct");
                            case "reflective" -> out.add("reflective");
                            case "sequence" -> out.add("sequence");
                            case "helper" -> out.add("helper");
                            default -> { }
                        }
                    } else if (call.name.startsWith("aegisj$ph$")) {
                        out.add("helper");
                    }
                } else if (insn instanceof InvokeDynamicInsnNode indy) {
                    Handle bsm = indy.bsm;
                    if (bsm != null && POLY.equals(bsm.getOwner())) {
                        out.add("siteBootstrap".equals(bsm.getName()) ? "site" : "indy");
                    }
                }
            }
        }
        return out;
    }

    private static int opaqueSiteCount(ClassNode cn) {
        int count = 0;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn : mn.instructions.toArray()) {
                if (!(insn instanceof InvokeDynamicInsnNode indy)) continue;
                Handle bsm = indy.bsm;
                if (bsm == null || !POLY.equals(bsm.getOwner())
                        || !"siteBootstrap".equals(bsm.getName())) continue;
                if (!"()Ljava/lang/String;".equals(indy.desc)
                        || indy.bsmArgs.length != 1
                        || !(indy.bsmArgs[0] instanceof String)) return -1;
                count++;
            }
        }
        return count;
    }

    private static List<String> collectLdcStrings(ClassNode cn) {
        List<String> out = new ArrayList<>();
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn = mn.instructions.getFirst();
                 insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s) out.add(s);
            }
        }
        return out;
    }

    private static ClassNode parse(byte[] bytes) {
        ClassNode cn = new ClassNode();
        new ClassReader(bytes).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return cn;
    }

    private static byte[] readClass(Path jar, String entryName) {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(entryName);
            if (entry == null) return null;
            try (var in = file.getInputStream(entry)) {
                return in.readAllBytes();
            }
        } catch (Exception e) {
            return null;
        }
    }

    // --- fixture + config --------------------------------------------------

    private static Path buildFixture(Path work) throws Exception {
        Path srcDir = Files.createDirectories(work.resolve("src/polyfixture"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = srcDir.resolve("PolySample.java");
        StringBuilder sb = new StringBuilder();
        sb.append("package polyfixture;\npublic final class PolySample {\n");
        for (int i = 0; i < LITERALS.length; i++) {
            sb.append("  public static String ").append(METHODS[i]).append("() { return \"")
                    .append(LITERALS[i]).append("\"; }\n");
        }
        sb.append("}\n");
        Files.writeString(source, sb.toString(), StandardCharsets.UTF_8);

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("A JDK is required");
        int rc = compiler.run(null, null, null, "--release", "21",
                "-d", classesDir.toString(), source.toString());
        if (rc != 0) throw new IllegalStateException("fixture compilation failed: " + rc);

        Path jar = work.resolve("fixture.jar");
        try (OutputStream fileOut = Files.newOutputStream(jar);
             JarOutputStream out = new JarOutputStream(fileOut)) {
            out.putNextEntry(new JarEntry(APP_INTERNAL + ".class"));
            out.write(Files.readAllBytes(classesDir.resolve("polyfixture/PolySample.class")));
            out.closeEntry();
        }
        return jar;
    }

    private static Config config(Path output, boolean polymorphic) {
        Config c = new Config();
        c.profile = Profile.HARD;
        c.seed = 987654321L;
        c.verbose = false;
        c.emitMapping = false;
        c.input = Path.of("unused");
        c.output = output;
        c.mappingFile = null;
        c.canaryFile = null;

        c.constants.enabled = true;
        c.constants.encryptStrings = true;
        c.constants.polymorphicDecryptors = polymorphic;
        c.constants.decoyConstants = true;
        c.constants.statefulDecoders = false;
        c.constants.constantDynamic = false;
        c.constants.encryptedStatics = false;
        c.constants.integerLongMbaBlending = false;
        c.constants.writeFieldsTwice = false;

        // Keep every non-constant pass out of the way so the emitted call shapes are the
        // exact bytes under test (the full pipeline is covered by TestMain/verify.ps1).
        c.renamer.enabled = false;
        c.trimmer.enabled = false;
        c.reflection.enabled = false;
        c.controlFlow.enabled = false;
        c.virtualizer.enabled = false;
        c.integrity.enabled = false;
        c.bait.enabled = false;
        c.packager.enabled = false;
        c.analysis.backend = Config.AnalysisBackend.LEGACY;
        c.verify.enabled = false;
        return c;
    }

    // --- harness -----------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (!passed && detail != null) System.out.println("[poly] detail: " + detail);
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private static void fail(String description, Throwable t) {
        check(description, false, String.valueOf(t));
        t.printStackTrace(System.out);
    }

    private static void finish() {
        System.out.printf("%n[poly] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }
}
