package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.GIntegrityInjector;
import com.aegisj.module.StatefulDecoderPass;
import com.aegisj.rt.AegisIntegrity;
import com.aegisj.rt.AegisRuntime;
import com.aegisj.rt.StatefulDecoder;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;

/**
 * Plain-Java proof of the five new anti-tamper mechanisms added in this hardening round:
 * timing anti-emulation, load-order attestation, stack-frame shape attestation, strict
 * three-layer cross-checks and a native-root decision with a pure-Java fallback.
 *
 * <p>Prints PASS/FAIL per check and exits nonzero on any failure. Run with
 * {@code java -cp build/test-classes;build/classes com.aegisj.AntiTamperHardeningTest}.</p>
 */
public final class AntiTamperHardeningTest implements Opcodes {

    private static final long SEED = 0x4A1E2F3CL;
    private static final String ROOT = "aegisj-order-" + Long.toHexString(SEED);
    private static final List<String> OWNERS = List.of("hard/A", "hard/B", "hard/C");
    private static final String RAW_RESOURCE = "META-INF/aegisj-raw.sha256";
    private static final String POISON = StatefulDecoder.POISON;

    private static int checks;
    private static int failures;
    private static Path work;
    private static Path protectedJar;
    private static Workspace workspace;

    private AntiTamperHardeningTest() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0) {
            runChildMode(args[0]);
            return;
        }

        work = Files.createTempDirectory("aegisj-hardening-");
        System.out.println("[hardening] work = " + work.toAbsolutePath());
        try {
            buildProtectedArtifact();

            section("(a) unmodified protected JAR passes every attestation");
            resetRuntime();
            replayAll(workspace);
            AegisRuntime.configureStackShape((String) null);
            installJarDigest(protectedJar);
            AegisIntegrity.configureItemH(0, 0, 1);
            attestationHappyPath();

            section("(b) stripping one <clinit> guard causes detection");
            resetRuntime();
            replayOwners(workspace, "hard/A", "hard/B");
            AegisRuntime.configureStackShape((String) null);
            AegisIntegrity.configureTiming(true);
            strippedGuardDetection();

            section("(c) fresh-JVM / agent contexts yield poison");
            freshJvmPoison();

            section("(d) repackaging and missing entries are detected");
            resetRuntime();
            replayAll(workspace);
            AegisRuntime.configureStackShape((String) null);
            installJarDigest(protectedJar);
            AegisIntegrity.configureItemH(0, 0, 1);
            repackagingDetection();

            section("(e) response policies differ (safe subprocess for CRASH)");
            inProcessResponses();
            responsePolicySubprocesses();
        } finally {
            resetRuntime();
            AegisRuntime.started = true;
        }

        System.out.printf("%n[hardening] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // -----------------------------------------------------------------
    // (a) unmodified artifact
    // -----------------------------------------------------------------

    private static void attestationHappyPath() throws Exception {
        check("G order chain verifies with all three <clinit> guards",
                AegisIntegrity.verifyOrder("G", 3));
        check("I order chain verifies with all three <clinit> guards",
                AegisIntegrity.verifyOrder("I", 3));
        check("order status reports a complete chain",
                AegisIntegrity.orderStatus().startsWith("complete:"),
                AegisIntegrity.orderStatus());
        check("hardened decode guard accepts the unmodified runtime context",
                AegisIntegrity.hardenedDecodeGuard("I", "hard/A", 0));
        check("every owner's ordinal is attested",
                AegisIntegrity.requireOrder("I", "hard/B", 1)
                        && AegisIntegrity.requireOrder("I", "hard/C", 2)
                        && AegisIntegrity.requireOrder("G", "hard/C", 2));

        AegisIntegrity.configureTiming(true);
        check("timing attestation passes on a real JVM", AegisIntegrity.attestTiming());
        check("timing status is 'real' on a real JVM",
                "real".equals(AegisIntegrity.timingStatus()));
        check("timing fingerprint is non-zero on a real JVM",
                AegisIntegrity.timingFingerprint(AegisRuntime.wallClock()) != 0L);

        int real = 0;
        for (int i = 0; i < 100; i++) {
            if (AegisIntegrity.timingLooksReal(AegisRuntime.wallClock())) real++;
        }
        check("100 consecutive timing samples pass with no false positives", real == 100,
                "real=" + real + "/100");

        check("frozen emulator clock is detected as non-real",
                !AegisIntegrity.timingLooksReal(() -> 4242L));
        check("frozen clock fingerprint is deterministic",
                AegisIntegrity.timingFingerprint(() -> 4242L)
                        == AegisIntegrity.timingFingerprint(() -> 4242L));

        check("native root decision passes on this JVM", AegisIntegrity.nativeRootOk());
        check("native root status reflects the actual backend",
                AegisIntegrity.nativeRootStatus().startsWith(
                        AegisRuntime.nativeAvailable() ? "native:" : "java-fallback"),
                AegisIntegrity.nativeRootStatus());
        check("native and Java-fallback root digests differ",
                !AegisIntegrity.nativeRootDigest(true).equals(
                        AegisIntegrity.nativeRootDigest(false)));
        check("attestNativeRoot returns a 64-character digest",
                AegisIntegrity.attestNativeRoot().length() == 64);

        check("strict cross-layer attestation passes on the unmodified JAR",
                "ok".equals(AegisIntegrity.attestCrossLayer(protectedJar)),
                AegisIntegrity.crossLayerStatus());
        check("whole-JAR digest verifies on the unmodified JAR",
                StatefulDecoder.verifyJarDigest(protectedJar));
        List<String> diagnostics = reportDiagnostics();
        check("diagnostics expose all five new mechanisms",
                List.of("timing=", "order=", "stack=", "crossLayer=", "nativeRoot=")
                        .stream().allMatch(prefix -> diagnostics.stream()
                                .anyMatch(line -> line.startsWith(prefix))),
                diagnostics.toString());

        ChildResult nativeFallback = runChild("native-status", "-Daegisj.native.disabled=true");
        check("pure-Java fallback is used when the native library is disabled",
                nativeFallback.exitCode() == 0
                        && nativeFallback.output().contains("STATUS=java-fallback"),
                nativeFallback.output());
    }

    // -----------------------------------------------------------------
    // (b) stripped <clinit> guard
    // -----------------------------------------------------------------

    private static void strippedGuardDetection() throws Exception {
        StatefulDecoder.ClassByteSource source = name -> {
            ClassNode cn = workspace.classes.get(name);
            return cn == null ? null : serialize(cn);
        };
        check("stripping one guard registers only 2 of 3 G order links",
                AegisIntegrity.orderCount("G") == 2);
        check("stripping one guard registers only 2 of 3 I order links",
                AegisIntegrity.orderCount("I") == 2);
        check("incomplete G order chain fails verification",
                !AegisIntegrity.verifyOrder("G", 3));
        check("incomplete I order chain fails verification",
                !AegisIntegrity.verifyOrder("I", 3));
        check("the stripped owner's ordinal is not attested",
                !AegisIntegrity.requireOrder("I", "hard/C", 2));
        check("present lower ordinals are attested while the stripped one is not",
                AegisIntegrity.requireOrder("I", "hard/B", 1)
                        && !AegisIntegrity.requireOrder("I", "hard/C", 2));
        check("hardened decode guard poisons the stripped owner",
                !AegisIntegrity.hardenedDecodeGuard("I", "hard/C", 2));
        check("the cross-class chain also sees the missing <clinit> guard",
                !StatefulDecoder.verifyChain(source),
                "links=" + StatefulDecoder.chainSize());
        check("remaining guards cannot rebuild the order registry on their own",
                !AegisIntegrity.verifyOrder("G", 3)
                        && !AegisIntegrity.verifyOrder("I", 3));

        resetRuntime();
        AegisIntegrity.configureOrderRoot(ROOT);
        replayOwners(workspace, "hard/B", "hard/C");
        AegisRuntime.configureStackShape((String) null);
        AegisIntegrity.configureTiming(true);
        check("stripping the first guard leaves a detectable gap at ordinal zero",
                !AegisIntegrity.requireOrder("I", "hard/B", 1)
                        && !AegisIntegrity.verifyOrder("I", 3));
    }

    // -----------------------------------------------------------------
    // (c) fresh JVM / agent contexts
    // -----------------------------------------------------------------

    private static void freshJvmPoison() throws Exception {
        ChildResult offline = runChild("offline-guard");
        check("fresh JVM offline decode guard fails",
                !offline.timedOut() && offline.exitCode() == 0
                        && offline.output().contains("GUARD=false"), offline.output());
        check("fresh JVM caller chain lacks the trusted root",
                offline.output().contains("STACK=false"), offline.output());

        ChildResult online = runChild("stack-online");
        check("trusted bootstrap-shaped caller passes stack attestation",
                !online.timedOut() && online.exitCode() == 0
                        && online.output().contains("STACK_ONLINE=true"), online.output());

        ChildResult direct = runChild("stack-offline");
        check("same JVM direct call with no trusted frame fails stack attestation",
                !direct.timedOut() && direct.exitCode() == 0
                        && direct.output().contains("STACK_OFFLINE=false"), direct.output());

        String onlineShape = value(online.output(), "CHAIN=");
        String offlineShape = value(direct.output(), "CHAIN=");
        check("caller-chain digests differ between trusted and offline shapes",
                !onlineShape.isBlank() && !offlineShape.isBlank()
                        && !onlineShape.equals(offlineShape),
                "online=" + onlineShape + " offline=" + offlineShape);
    }

    // -----------------------------------------------------------------
    // (d) repackaging / missing layers
    // -----------------------------------------------------------------

    private static void repackagingDetection() throws Exception {
        Path repacked = work.resolve("repacked.jar");
        repackage(protectedJar, repacked, "META-INF/injected-after-seal.txt", "tamper");
        check("repackaging changes the whole-JAR digest",
                !StatefulDecoder.computeJarDigest(protectedJar).equals(
                        StatefulDecoder.computeJarDigest(repacked)));
        check("repackaged JAR fails whole-JAR verification",
                !StatefulDecoder.verifyJarDigest(repacked));
        check("strict cross-layer attestation reports the repackaged JAR",
                AegisIntegrity.attestCrossLayer(repacked).contains("jar-digest-mismatch"),
                AegisIntegrity.crossLayerStatus());

        Path noRaw = work.resolve("no-raw.jar");
        copyWithout(protectedJar, noRaw, RAW_RESOURCE);
        check("removing the raw-byte registry is reported, not silently skipped",
                AegisIntegrity.attestCrossLayer(noRaw).contains("no-raw-registry"),
                AegisIntegrity.crossLayerStatus());

        Path changedRaw = work.resolve("changed-raw.jar");
        Map<String, byte[]> changed = new LinkedHashMap<>();
        try (JarFile jar = new JarFile(protectedJar.toFile())) {
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                byte[] bytes = jar.getInputStream(entry).readAllBytes();
                changed.put(entry.getName(), bytes);
            }
        }
        byte[] klass = changed.get("hard/B.class");
        klass[klass.length - 1] ^= 0x01;
        writeJarEntries(changedRaw, changed);
        check("a changed raw-listed entry is reported as a mismatch",
                AegisIntegrity.attestCrossLayer(changedRaw).contains("raw-mismatch"),
                AegisIntegrity.crossLayerStatus());

        removeRegistryKey("hard/A#name");
        check("a missing #name companion is reported, not silently skipped",
                AegisIntegrity.attestCrossLayer(protectedJar)
                        .contains("missing-name-hash:hard/A"),
                AegisIntegrity.crossLayerStatus());
        resetRuntime();
        replayAll(workspace);
        AegisRuntime.configureStackShape((String) null);
        installJarDigest(protectedJar);
        AegisIntegrity.configureItemH(0, 0, 1);
    }

    // -----------------------------------------------------------------
    // (e) response policies
    // -----------------------------------------------------------------

    private static void inProcessResponses() throws Exception {
        resetRuntime();
        AegisIntegrity.setPolicy(0);
        boolean returned = true;
        try {
            AegisIntegrity.respond("silent");
        } catch (Throwable t) {
            returned = false;
        }
        check("SILENT_WRONG response returns normally", returned);
        check("SILENT_WRONG still records tampering", AegisIntegrity.isTampered());

        resetRuntime();
        AegisIntegrity.setPolicy(1);
        boolean corrupted = false;
        try {
            AegisIntegrity.respond("corrupt");
        } catch (IllegalStateException expected) {
            corrupted = expected.getMessage().contains("state-corruption");
        }
        check("CORRUPT_STATE response throws a state-corruption error", corrupted);
    }

    private static void responsePolicySubprocesses() throws Exception {
        ChildResult delayed = runChild("response-delayed");
        check("DELAYED response fires on a later thread",
                !delayed.timedOut() && delayed.output().contains("DELAYED_OK"),
                delayed.output());
        check("DELAYED response does not fire synchronously",
                delayed.output().indexOf("DELAYED_OK")
                        > delayed.output().indexOf("DELAYED_EARLY=false"));

        ChildResult crash = runChild("response-crash");
        check("CRASH response halts the JVM with exit code 7",
                crash.exitCode() == 7, crash.output());

        ChildResult silent = runChild("response-silent");
        check("SILENT_WRONG child exits normally after responding",
                !silent.timedOut() && silent.exitCode() == 0
                        && silent.output().contains("SILENT_OK"), silent.output());
    }

    // -----------------------------------------------------------------
    // child modes
    // -----------------------------------------------------------------

    private static void runChildMode(String mode) throws Exception {
        switch (mode) {
            case "offline-guard" -> {
                AegisIntegrity.configureOrderRoot(ROOT);
                AegisIntegrity.configureTiming(true);
                AegisRuntime.configureStackShape(OnlineRoot.class.getName());
                System.out.println("GUARD=" + AegisIntegrity.hardenedDecodeGuard("I", "hard/A", 0));
                System.out.println("STACK=" + AegisRuntime.stackContains(OnlineRoot.class.getName()));
            }
            case "stack-online" -> System.out.println(OnlineRoot.probe());
            case "stack-offline" -> {
                AegisRuntime.configureStackShape(OnlineRoot.class.getName());
                System.out.println("STACK_OFFLINE=" + AegisIntegrity.stackShapeOk()
                        + "\nCHAIN=" + AegisIntegrity.callerChainShape());
            }
            case "native-status" -> {
                String digest = AegisIntegrity.attestNativeRoot();
                System.out.println("STATUS=" + AegisIntegrity.nativeRootStatus()
                        + "\nAVAILABLE=" + AegisRuntime.nativeAvailable()
                        + "\nDIGEST=" + digest);
            }
            case "response-silent" -> {
                AegisIntegrity.setPolicy(0);
                AegisIntegrity.respond("child-silent");
                System.out.println("SILENT_OK");
            }
            case "response-corrupt" -> {
                AegisIntegrity.setPolicy(1);
                try {
                    AegisIntegrity.respond("child-corrupt");
                } catch (IllegalStateException expected) {
                    System.out.println("CORRUPT_OK=" + expected.getMessage());
                }
            }
            case "response-delayed" -> {
                Thread.setDefaultUncaughtExceptionHandler((thread, error) ->
                        System.out.println("DELAYED_OK=" + error.getMessage()));
                AegisIntegrity.setPolicy(2);
                AegisIntegrity.respond("child-delayed");
                System.out.println("DELAYED_EARLY=false");
                Thread.sleep(2600);
            }
            case "response-crash" -> {
                AegisIntegrity.setPolicy(3);
                AegisIntegrity.respond("child-crash");
                System.out.println("CRASH_NOT_REACHED");
            }
            default -> throw new IllegalArgumentException("Unknown child mode: " + mode);
        }
    }

    /** Trusted frame used by the stack shape proof; its name is the configured root. */
    public static final class OnlineRoot {
        private OnlineRoot() {
        }

        public static String probe() {
            AegisRuntime.configureStackShape(OnlineRoot.class.getName());
            return "STACK_ONLINE=" + AegisIntegrity.stackShapeOk()
                    + "\nCHAIN=" + AegisIntegrity.callerChainShape();
        }
    }

    // -----------------------------------------------------------------
    // artifact construction / replay helpers
    // -----------------------------------------------------------------

    private static void buildProtectedArtifact() throws Exception {
        Workspace ws = new Workspace();
        for (String name : OWNERS) ws.classes.put(name, fixtureClass(name));

        Config cfg = new Config();
        cfg.seed = SEED;
        cfg.protectionSeed = 0x0FEEDFACECAFEBABEL;
        cfg.verbose = false;
        cfg.integrity.enabled = true;
        cfg.integrity.nullCallerGuard = true;
        cfg.integrity.agentDebugDetection = true;
        cfg.integrity.rawByteChecksums = true;
        cfg.integrity.multiHashRegistry = true;
        cfg.integrity.watchdogSampling = true;

        PassContext ctx = new PassContext(ws, cfg, new RandomSource(SEED));
        new StatefulDecoderPass().apply(ctx);
        new GIntegrityInjector().apply(ctx);
        StatefulDecoderPass.seal(ws);
        GIntegrityInjector.seal(ws);
        workspace = ws;

        protectedJar = work.resolve("protected.jar");
        Map<String, byte[]> entries = new LinkedHashMap<>();
        StringBuilder raw = new StringBuilder();
        for (String name : OWNERS) {
            byte[] bytes = serialize(ws.classes.get(name));
            entries.put(name + ".class", bytes);
            raw.append(hex(sha256(bytes))).append(' ').append(name).append(".class\n");
        }
        entries.put(RAW_RESOURCE, raw.toString().getBytes(StandardCharsets.UTF_8));
        writeJarEntries(protectedJar, entries);
        StatefulDecoderPass.sealJar(protectedJar);
        check("protected artifact carries the whole-JAR digest resource",
                hasEntry(protectedJar, StatefulDecoder.JAR_DIGEST_RESOURCE));
        check("protected artifact carries the raw-byte digest resource",
                hasEntry(protectedJar, RAW_RESOURCE));
        check("every target class carries G and I order guards",
                orderGuardsPresent(ws));
    }

    private static boolean orderGuardsPresent(Workspace ws) {
        int g = 0;
        int i = 0;
        for (String name : OWNERS) {
            for (MethodNode m : ws.classes.get(name).methods) {
                if (!"<clinit>".equals(m.name)) continue;
                for (AbstractInsnNode insn : m.instructions.toArray()) {
                    if (!(insn instanceof MethodInsnNode call)) continue;
                    if (!"com/aegisj/rt/AegisIntegrity".equals(call.owner)) continue;
                    if ("registerOrder".equals(call.name)) {
                        if (precededBy(call, "G")) g++;
                        if (precededBy(call, "I")) i++;
                    }
                }
            }
        }
        return g == 3 && i == 3;
    }

    private static boolean precededBy(MethodInsnNode call, String literal) {
        AbstractInsnNode p = call.getPrevious();
        for (int i = 0; i < 6 && p != null; i++, p = p.getPrevious()) {
            if (p instanceof LdcInsnNode ldc && literal.equals(ldc.cst)) return true;
        }
        return false;
    }

    /** Replay every planted <clinit> call as the JVM would during class initialization. */
    private static void replayAll(Workspace ws) throws Exception {
        for (String name : OWNERS) replayClinit(ws.classes.get(name));
    }

    private static void replayOwners(Workspace ws, String... owners) throws Exception {
        for (String name : owners) replayClinit(ws.classes.get(name));
    }

    private static void replayClinit(ClassNode cn) {
        for (MethodNode m : cn.methods) {
            if (!"<clinit>".equals(m.name)) continue;
            for (AbstractInsnNode insn : m.instructions.toArray()) {
                if (!(insn instanceof MethodInsnNode call)) continue;
                List<Object> args = ldcArgs(call);
                String key = call.owner + "." + call.name;
                switch (key) {
                    case "com/aegisj/rt/AegisIntegrity.register" -> AegisIntegrity.register(
                            (String) args.get(0), (String) args.get(1));
                    case "com/aegisj/rt/AegisIntegrity.registerOrder" -> AegisIntegrity.registerOrder(
                            (String) args.get(0), (String) args.get(1),
                            (Integer) args.get(2), (String) args.get(3));
                    case "com/aegisj/rt/AegisIntegrity.configureOrderRoot" ->
                            AegisIntegrity.configureOrderRoot((String) args.get(0));
                    case "com/aegisj/rt/AegisIntegrity.configureTiming" ->
                            AegisIntegrity.configureTiming(Boolean.TRUE.equals(args.get(0)));
                    case "com/aegisj/rt/AegisIntegrity.attestNativeRoot" ->
                            AegisIntegrity.attestNativeRoot();
                    case "com/aegisj/rt/AegisRuntime.configureStackShape" -> {
                        if (!args.isEmpty() && args.get(0) instanceof Type t) {
                            AegisRuntime.configureStackShape(t.getClassName());
                        }
                    }
                    case "com/aegisj/rt/StatefulDecoder.chain" -> StatefulDecoder.chain(
                            (String) args.get(0), (String) args.get(1));
                    default -> {
                        // Other planted calls do not contribute to these attestations.
                    }
                }
            }
        }
    }

    /** Collect the LDC/ICONST operands immediately preceding a call, in source order. */
    private static List<Object> ldcArgs(AbstractInsnNode call) {
        List<Object> args = new ArrayList<>();
        AbstractInsnNode p = call.getPrevious();
        while (p != null && args.size() < 4) {
            if (p.getOpcode() < 0) {
                p = p.getPrevious(); // labels, line numbers and frames are not operands
                continue;
            }
            if (p instanceof LdcInsnNode ldc) args.add(0, ldc.cst);
            else if (p.getOpcode() == ICONST_1) args.add(0, Integer.valueOf(1));
            else if (p.getOpcode() == ICONST_0) args.add(0, Integer.valueOf(0));
            else break;
            p = p.getPrevious();
        }
        return args;
    }

    private static void installJarDigest(Path jar) throws Exception {
        byte[] installer;
        try (JarFile jf = new JarFile(jar.toFile())) {
            JarEntry entry = jf.getJarEntry(StatefulDecoder.JAR_DIGEST_CLASS + ".class");
            if (entry == null) throw new IllegalStateException("missing digest installer");
            installer = jf.getInputStream(entry).readAllBytes();
        }
        Map<String, byte[]> defs = Map.of(StatefulDecoder.JAR_DIGEST_CLASS, installer);
        ClassLoader loader = new ByteLoader(defs);
        Class<?> cls = Class.forName(StatefulDecoder.JAR_DIGEST_CLASS.replace('/', '.'), true, loader);
        check("digest installer reports the embedded whole-JAR digest",
                cls.getMethod("expected").invoke(null).equals(
                        StatefulDecoder.computeJarDigest(jar)));
    }

    private static ClassNode fixtureClass(String internalName) {
        ClassNode cn = new ClassNode(ASM9);
        cn.visit(V1_8, ACC_PUBLIC | ACC_SUPER, internalName, null, "java/lang/Object", null);
        MethodVisitor ctor = cn.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.visitCode();
        ctor.visitVarInsn(ALOAD, 0);
        ctor.visitMethodInsn(INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        ctor.visitInsn(RETURN);
        ctor.visitMaxs(0, 0);
        ctor.visitEnd();
        MethodVisitor clinit = cn.visitMethod(ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.visitCode();
        clinit.visitInsn(RETURN);
        clinit.visitMaxs(0, 0);
        clinit.visitEnd();
        return cn;
    }

    private static byte[] serialize(ClassNode cn) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static void writeJarEntries(Path jar, Map<String, byte[]> entries) throws Exception {
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar))) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                JarEntry entry = new JarEntry(e.getKey());
                entry.setTime(315532800000L);
                entry.setMethod(ZipEntry.DEFLATED);
                out.putNextEntry(entry);
                out.write(e.getValue());
                out.closeEntry();
            }
        }
    }

    private static void repackage(Path src, Path dst, String name, String content) throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        try (JarFile jar = new JarFile(src.toFile())) {
            Enumeration<JarEntry> en = jar.entries();
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                if (!e.isDirectory()) entries.put(e.getName(), jar.getInputStream(e).readAllBytes());
            }
        }
        entries.put(name, content.getBytes(StandardCharsets.UTF_8));
        writeJarEntries(dst, entries);
    }

    private static void copyWithout(Path src, Path dst, String excluded) throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        try (JarFile jar = new JarFile(src.toFile())) {
            Enumeration<JarEntry> en = jar.entries();
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                if (e.isDirectory() || excluded.equals(e.getName())) continue;
                entries.put(e.getName(), jar.getInputStream(e).readAllBytes());
            }
        }
        writeJarEntries(dst, entries);
    }

    private static boolean hasEntry(Path jar, String name) throws Exception {
        try (JarFile jf = new JarFile(jar.toFile())) {
            return jf.getJarEntry(name) != null;
        }
    }

    private static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static List<String> reportDiagnostics() throws Exception {
        return AegisIntegrity.diagnostics();
    }

    private static String value(String output, String key) {
        for (String line : output.split("\\R")) {
            if (line.startsWith(key)) return line.substring(key.length()).trim();
        }
        return "";
    }

    // -----------------------------------------------------------------
    // state isolation
    // -----------------------------------------------------------------

    private static void resetRuntime() throws Exception {
        AegisIntegrity.configureEnforcement(false);
        AegisIntegrity.setPolicy(0);
        AegisIntegrity.configureWatchdog(0);
        AegisIntegrity.configureItemH(0, 0, 0);
        AegisIntegrity.configureTiming(false);
        AegisIntegrity.configureOrderRoot(null);
        AegisRuntime.configureStackShape((String) null);
        System.clearProperty("aegisj.integrity.requireNativeRoot");
        clearField("REGISTRY");
        clearField("ORDER_INDEX");
        clearField("ORDER_TOKENS");
        setField("timingStatus", "not-configured");
        setField("orderRoot", null);
        setField("stackStatus", "not-configured");
        setField("crossLayerStatus", "not-configured");
        setField("nativeRootStatus", "not-configured");
        setField("tampered", Boolean.FALSE);
        Field lock = StatefulDecoder.class.getDeclaredField("SEQUENCE_LOCK");
        lock.setAccessible(true);
        synchronized (lock.get(null)) {
            clearDecoderField("CHAIN");
            clearDecoderField("PENDING_OWNERS");
            Field armed = StatefulDecoder.class.getDeclaredField("armed");
            armed.setAccessible(true);
            armed.setBoolean(null, false);
        }
        AegisRuntime.started = true;
    }

    @SuppressWarnings("unchecked")
    private static void clearField(String name) throws Exception {
        Field field = AegisIntegrity.class.getDeclaredField(name);
        field.setAccessible(true);
        ((Map<Object, Object>) field.get(null)).clear();
    }

    @SuppressWarnings("unchecked")
    private static void removeRegistryKey(String key) throws Exception {
        Field field = AegisIntegrity.class.getDeclaredField("REGISTRY");
        field.setAccessible(true);
        ((Map<Object, Object>) field.get(null)).remove(key);
    }

    @SuppressWarnings("unchecked")
    private static void clearDecoderField(String name) throws Exception {
        Field field = StatefulDecoder.class.getDeclaredField(name);
        field.setAccessible(true);
        Object value = field.get(null);
        if (value instanceof Map<?, ?> map) ((Map<Object, Object>) map).clear();
        else if (value instanceof java.util.Collection<?> c) c.clear();
    }

    private static void setField(String name, Object value) throws Exception {
        Field field = AegisIntegrity.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(null, value);
    }

    // -----------------------------------------------------------------
    // process / reporting helpers
    // -----------------------------------------------------------------

    private static ChildResult runChild(String mode) throws Exception {
        return runChild(mode, new String[0]);
    }

    private static ChildResult runChild(String mode, String... jvmArgs) throws Exception {
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        if (Files.notExists(java)) java = Path.of(System.getProperty("java.home"), "bin", "java.exe");
        List<String> command = new ArrayList<>();
        command.add(java.toString());
        command.addAll(List.of(jvmArgs));
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(AntiTamperHardeningTest.class.getName());
        command.add(mode);
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        boolean exited = process.waitFor(12, TimeUnit.SECONDS);
        if (!exited) {
            process.destroyForcibly();
            process.waitFor(5, TimeUnit.SECONDS);
        }
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ChildResult(process.exitValue(), output, !exited);
    }

    private static void section(String title) {
        System.out.println("\n--- " + title + " ---");
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isBlank()) System.out.println("[hardening]   detail: " + detail);
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private record ChildResult(int exitCode, String output, boolean timedOut) {
    }

    private static final class ByteLoader extends ClassLoader {
        private final Map<String, byte[]> definitions;

        ByteLoader(Map<String, byte[]> definitions) {
            super(AntiTamperHardeningTest.class.getClassLoader());
            this.definitions = definitions;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            byte[] bytes = definitions.get(name.replace('.', '/'));
            if (bytes == null) throw new ClassNotFoundException(name);
            return defineClass(name, bytes, 0, bytes.length);
        }
    }
}
