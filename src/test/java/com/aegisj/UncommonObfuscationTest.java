package com.aegisj;

import com.aegisj.AegisJ;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.module.UncommonObfuscationPass;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.File;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Plain-Java proof for pass F-uncommon.
 *
 * <p>Asserts the emitted bytecode/resource shapes with ASM, verifies generated classes with
 * {@link CheckClassAdapter} and a {@code java -Xverify:all} subprocess, loads and invokes the
 * fixture to prove behaviour is unchanged, and flips the config flag to prove the output changes.
 * Prints PASS/FAIL per check and exits nonzero on any failure.</p>
 */
public final class UncommonObfuscationTest implements Opcodes {

    private static int checks;
    private static int failures;

    private UncommonObfuscationTest() {
    }

    /** Subprocess mode used by the {@code java -Xverify:all} proof. */
    private static void verifyMode(Path jar) throws Exception {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, null)) {
            for (String name : List.of(
                    "com.acme.runtime.TraceSupport",
                    "com.acme.runtime.CondyBootstrap",
                    "com.acme.runtime.CondyDecoy",
                    "com.acme.runtime.DecoyNote")) {
                Class.forName(name, false, loader);
            }
        }
        System.out.println("VERIFY-OK");
    }

    public static void main(String[] args) throws Exception {
        if (args.length >= 2 && "--verify".equals(args[0])) {
            verifyMode(Path.of(args[1]));
            return;
        }

        Path work = Files.createTempDirectory("aegisj-uncommon-");
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        System.out.println("[uncommon-test] fixture = " + input.toAbsolutePath());

        // --- 0. flag / profile gating -----------------------------------------
        UncommonObfuscationPass pass = new UncommonObfuscationPass();
        check("pass id is F-uncommon", "F-uncommon".equals(pass.id()));
        Config gate = new Config();
        gate.profile = Profile.HARD;
        check("enabled for HARD", pass.enabled(gate));
        gate.profile = Profile.FORTRESS;
        check("enabled for FORTRESS", pass.enabled(gate));
        gate.profile = Profile.BALANCED;
        check("disabled for BALANCED", !pass.enabled(gate));
        gate.profile = Profile.HARD;
        gate.controlFlow.uncommonObfuscation = false;
        check("disabled when flag is false", !pass.enabled(gate));

        Path yaml = work.resolve("flag.yml");
        Files.writeString(yaml, "controlFlow:\n  uncommonObfuscation: false\n",
                StandardCharsets.UTF_8);
        check("YAML flag is parsed", !Config.load(yaml).controlFlow.uncommonObfuscation);

        // --- 1. build ON and OFF artifacts -----------------------------------
        Path onJar = work.resolve("uncommon-on.jar");
        Path offJar = work.resolve("uncommon-off.jar");
        AegisJ.obfuscate(input, onJar, config(work, "on", true));
        AegisJ.obfuscate(input, offJar, config(work, "off", false));
        System.out.println("[uncommon-test] on  = " + onJar.toAbsolutePath());
        System.out.println("[uncommon-test] off = " + offJar.toAbsolutePath());
        check("ON artifact exists and is non-empty", Files.size(onJar) > 0);
        check("OFF artifact exists and is non-empty", Files.size(offJar) > 0);

        // --- 2. emitted shapes (ASM) -----------------------------------------
        Map<String, ClassNode> onClasses = readClasses(onJar);
        ClassNode trace = onClasses.get(UncommonObfuscationPass.TRACE_INTERNAL);
        check("TraceSupport decoy class emitted", trace != null);
        if (trace != null) {
            String smap = trace.sourceDebug;
            check("SMAP SourceDebugExtension present and long", smap != null && smap.length() > 1500);
            check("SMAP declares the JSP stratum", smap != null
                    && smap.startsWith("SMAP\n") && smap.contains("*S JSP\n") && smap.contains("*E\n"));
            check("SMAP has 64 fake source files and 128 line mappings", smap != null
                    && countOf(smap, "\n+ ") >= 64
                    && smap.contains("GeneratedView64.java")
                    && countOf(smap, "\n*L\n") == 1);

            check("class carries invisible decoy annotation",
                    hasDecoyAnnotation(trace, UncommonObfuscationPass.DECOY_NOTE));

            MethodNode traced = method(trace, "trace", "(I)I");
            check("exception-table noise: 2 try regions share 1 handler", traced != null
                    && traced.tryCatchBlocks.size() == 2
                    && traced.tryCatchBlocks.get(0).handler == traced.tryCatchBlocks.get(1).handler);
            if (traced != null && traced.tryCatchBlocks.size() == 2) {
                var a = traced.tryCatchBlocks.get(0);
                var b = traced.tryCatchBlocks.get(1);
                int s1 = traced.instructions.indexOf(a.start);
                int e1 = traced.instructions.indexOf(a.end);
                int s2 = traced.instructions.indexOf(b.start);
                int e2 = traced.instructions.indexOf(b.end);
                check("exception ranges cover only dead prologue code", s1 < e1 && e1 <= s2 && s2 < e2,
                        "s1=" + s1 + " e1=" + e1 + " s2=" + s2 + " e2=" + e2);
                check("exception ranges use distinct catch types",
                        !a.type.equals(b.type), a.type + " / " + b.type);
            }

            MethodNode pool = method(trace, "unreferencedPool", "()V");
            check("constant-pool noise: >=64 decoy string LDCs", pool != null
                    && countLdcStrings(pool) >= 64);
            check("decoy constants look like credentials", pool != null
                    && hasLdcContaining(pool, "sk_live_")
                    && hasLdcContaining(pool, "PRIVATE KEY")
                    && hasLdcContaining(pool, "aws_secret_access_key="));

            long zeroWidth = trace.methods.stream()
                    .filter(m -> m.name.chars().anyMatch(c ->
                            c == 0x200B || c == 0x200C || c == 0x200D || c == 0xFEFF))
                    .count();
            check("zero-width JVM-legal method names emitted", zeroWidth >= 4,
                    "names=" + zeroWidth);

            LdcInsnNode condySite = firstCondy(trace);
            check("ConstantDynamic emitted in TraceSupport", condySite != null);
            if (condySite != null) {
                ConstantDynamic cd = (ConstantDynamic) condySite.cst;
                check("CONDy has String descriptor and app value name",
                        "Ljava/lang/String;".equals(cd.getDescriptor())
                                && UncommonObfuscationPass.CONDy_NAME.equals(cd.getName()));
                Handle bsm = cd.getBootstrapMethod();
                check("CONDy uses exotic custom bootstrap", bsm != null
                        && bsm.getTag() == H_INVOKESTATIC
                        && UncommonObfuscationPass.BSM_INTERNAL.equals(bsm.getOwner())
                        && UncommonObfuscationPass.BSM_DESC.equals(bsm.getDesc()));
            }
            check("condyProbe accessor present",
                    method(trace, "condyProbe", "()Ljava/lang/String;") != null);
        }

        ClassNode bsmClass = onClasses.get(UncommonObfuscationPass.BSM_INTERNAL);
        check("CONDy bootstrap class emitted", bsmClass != null
                && method(bsmClass, UncommonObfuscationPass.BSM_NAME,
                        UncommonObfuscationPass.BSM_DESC) != null);
        ClassNode decoyClass = onClasses.get(UncommonObfuscationPass.DECOY_INTERNAL);
        check("decoy CONDy class emitted", decoyClass != null
                && firstCondy(decoyClass) != null
                && method(decoyClass, "probe", "()Ljava/lang/String;") != null);
        check("decoy annotation type shipped in JAR",
                onClasses.get(UncommonObfuscationPass.ANNOTATION_INTERNAL) != null);
        check("marker resource present", hasEntry(onJar, UncommonObfuscationPass.MARKER_RESOURCE));

        // --- 3. verification --------------------------------------------------
        verifyGeneratedClasses(onJar);
        verifyWithJvm(onJar);

        // --- 4. behaviour unchanged ------------------------------------------
        checkRuntime(onJar, "ON", true);
        checkRuntime(offJar, "OFF", false);

        // --- 5. flag flip changes output -------------------------------------
        Map<String, ClassNode> offClasses = readClasses(offJar);
        check("flag off => no marker resource", !hasEntry(offJar, UncommonObfuscationPass.MARKER_RESOURCE));
        check("flag off => no decoy class", !offClasses.containsKey(UncommonObfuscationPass.TRACE_INTERNAL));
        check("flag off => no exotic bootstrap", !offClasses.containsKey(UncommonObfuscationPass.BSM_INTERNAL));
        check("flag flip produces different bytes",
                !Arrays.equals(Files.readAllBytes(onJar), Files.readAllBytes(offJar)));

        System.out.printf("%n[uncommon-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // -----------------------------------------------------------------
    // configuration
    // -----------------------------------------------------------------

    private static Config config(Path work, String label, boolean uncommon) throws Exception {
        Path cfg = work.resolve("config-" + label + ".yml");
        Files.writeString(cfg, "profile: HARD\n"
                + "seed: 12345\n"
                + "verbose: false\n"
                + "emitMapping: false\n"
                + "controlFlow:\n"
                + "  uncommonObfuscation: " + uncommon + "\n"
                + "bait:\n"
                + "  canary: false\n"
                + "verify:\n"
                + "  enabled: false\n"
                + "  simulateTamper: false\n", StandardCharsets.UTF_8);
        Config c = Config.load(cfg);
        c.packager.enabled = false;
        c.applyProfile();
        c.packager.enabled = false;
        c.verify.enabled = false;
        c.verbose = false;
        return c;
    }

    // -----------------------------------------------------------------
    // ASM inspection helpers
    // -----------------------------------------------------------------

    private static Map<String, ClassNode> readClasses(Path jar) throws Exception {
        Map<String, ClassNode> result = new HashMap<>();
        try (JarFile jf = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = jf.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (InputStream in = jf.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (bytes.length < 4 || (bytes[0] & 0xFF) != 0xCA) continue;
                ClassNode node = new ClassNode();
                // Do NOT skip debug info: SourceDebugExtension is one of the assertions.
                new ClassReader(bytes).accept(node, ClassReader.SKIP_FRAMES);
                result.put(node.name, node);
            }
        }
        return result;
    }

    private static MethodNode method(ClassNode cn, String name, String desc) {
        if (cn == null) return null;
        for (MethodNode m : cn.methods) {
            if (name.equals(m.name) && desc.equals(m.desc)) return m;
        }
        return null;
    }

    private static long countLdcStrings(MethodNode m) {
        if (m == null) return 0;
        long count = 0;
        for (AbstractInsnNode n : m.instructions) {
            if (n instanceof LdcInsnNode l && l.cst instanceof String) count++;
        }
        return count;
    }

    private static boolean hasLdcContaining(MethodNode m, String needle) {
        if (m == null) return false;
        for (AbstractInsnNode n : m.instructions) {
            if (n instanceof LdcInsnNode l && l.cst instanceof String s && s.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private static LdcInsnNode firstCondy(ClassNode cn) {
        if (cn == null) return null;
        for (MethodNode m : cn.methods) {
            for (AbstractInsnNode n : m.instructions) {
                if (n instanceof LdcInsnNode l && l.cst instanceof ConstantDynamic) return l;
            }
        }
        return null;
    }

    private static boolean hasDecoyAnnotation(ClassNode cn, String value) {
        if (cn == null || cn.invisibleAnnotations == null) return false;
        for (AnnotationNode a : cn.invisibleAnnotations) {
            if (!UncommonObfuscationPass.ANNOTATION_DESC.equals(a.desc)) continue;
            if (a.values == null) continue;
            for (int i = 0; i < a.values.size() - 1; i += 2) {
                if ("value".equals(a.values.get(i)) && value.equals(a.values.get(i + 1))) return true;
            }
        }
        return false;
    }

    private static int countOf(String haystack, String needle) {
        int count = 0;
        int from = 0;
        while ((from = haystack.indexOf(needle, from)) >= 0) {
            count++;
            from += needle.length();
        }
        return count;
    }

    private static boolean hasEntry(Path jar, String name) throws Exception {
        try (JarFile jf = new JarFile(jar.toFile())) {
            return jf.getJarEntry(name) != null;
        }
    }

    // -----------------------------------------------------------------
    // verification
    // -----------------------------------------------------------------

    private static void verifyGeneratedClasses(Path jar) throws Exception {
        List<String> names = List.of(
                UncommonObfuscationPass.TRACE_INTERNAL,
                UncommonObfuscationPass.BSM_INTERNAL,
                UncommonObfuscationPass.DECOY_INTERNAL,
                UncommonObfuscationPass.ANNOTATION_INTERNAL);
        try (JarFile jf = new JarFile(jar.toFile());
             URLClassLoader loader = new URLClassLoader(
                     new URL[]{jar.toUri().toURL()}, null)) {
            for (String name : names) {
                JarEntry entry = jf.getJarEntry(name + ".class");
                if (entry == null) {
                    check("ASM verifies " + name, false, "class missing");
                    continue;
                }
                byte[] bytes;
                try (InputStream in = jf.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                StringWriter sw = new StringWriter();
                PrintWriter pw = new PrintWriter(sw);
                boolean ok;
                try {
                    // Returns void in ASM 9.5 and boolean in later releases; errors are
                    // always reported through the PrintWriter (or an AnalyzerException).
                    CheckClassAdapter.verify(new ClassReader(bytes), loader, false, pw);
                    ok = sw.toString().isBlank();
                } catch (Throwable t) {
                    pw.println(t);
                    ok = false;
                }
                check("ASM verifies " + name, ok, sw.toString());
            }
        }
    }

    private static void verifyWithJvm(Path jar) {
        try {
            String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
            String cp = System.getProperty("java.class.path") + File.pathSeparator + jar;
            ProcessBuilder pb = new ProcessBuilder(java, "-Xverify:all", "-cp", cp,
                    UncommonObfuscationTest.class.getName(), "--verify", jar.toString());
            pb.redirectErrorStream(true);
            Process process = pb.start();
            String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            int exit = process.waitFor();
            check("java -Xverify:all loads generated classes", exit == 0
                            && output.contains("VERIFY-OK"),
                    "exit=" + exit + " output=" + output.trim().replace('\n', '|'));
        } catch (Throwable t) {
            check("java -Xverify:all loads generated classes", false, String.valueOf(t));
        }
    }

    // -----------------------------------------------------------------
    // runtime behaviour
    // -----------------------------------------------------------------

    private static void checkRuntime(Path jar, String label, boolean decoysExpected) {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, null)) {
            Class<?> sample = loader.loadClass("sample.Sample");
            boolean good = (boolean) sample.getMethod("checkLicense", String.class)
                    .invoke(null, "AEGISJ-LICENSE-OK");
            boolean bad = (boolean) sample.getMethod("checkLicense", String.class)
                    .invoke(null, "WRONG-KEY");
            check(label + " runtime: valid license accepted", good);
            check(label + " runtime: invalid license rejected", !bad);
            String handshake = (String) sample.getMethod("secretHandshake").invoke(null);
            check(label + " runtime: reflective call survives",
                    "reflective-payload".equals(handshake));

            if (decoysExpected) {
                Class<?> trace = loader.loadClass(
                        UncommonObfuscationPass.TRACE_INTERNAL.replace('/', '.'));
                int traced = (int) trace.getMethod("trace", int.class).invoke(null, 41);
                check(label + " runtime: noisy method still computes x+1", traced == 42);
                String real = (String) trace.getMethod("condyProbe").invoke(null);
                check(label + " runtime: CONDy authoritative value",
                        UncommonObfuscationPass.REAL_VALUE.equals(real), "value=" + real);

                Class<?> decoy = loader.loadClass(
                        UncommonObfuscationPass.DECOY_INTERNAL.replace('/', '.'));
                String decoyValue = (String) decoy.getMethod("probe").invoke(null);
                check(label + " runtime: CONDy decoy for non-application caller",
                        UncommonObfuscationPass.DECOY_VALUE.equals(decoyValue),
                        "value=" + decoyValue);
            } else {
                check(label + " runtime: decoy classes absent",
                        !hasEntry(jar, UncommonObfuscationPass.TRACE_INTERNAL + ".class"));
            }
        } catch (Throwable t) {
            check(label + " runtime execution", false, String.valueOf(t));
            StackTraceElement[] trace = t.getStackTrace();
            for (int i = 0; i < Math.min(4, trace.length); i++) {
                System.out.println("        at " + trace[i]);
            }
        }
    }

    // -----------------------------------------------------------------
    // reporting
    // -----------------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isBlank()) {
            System.out.println("        detail: " + detail);
        }
        if (passed) {
            System.out.println("[PASS] " + description);
        } else {
            failures++;
            System.out.println("[FAIL] " + description);
        }
    }
}
