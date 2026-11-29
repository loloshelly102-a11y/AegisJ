package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.RandomSource;
import com.aegisj.module.ARenamer;
import com.aegisj.module.AiHardeningPass;
import com.aegisj.module.BTrimmer;
import com.aegisj.module.DReflectionRewriter;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Plain-Java (no JUnit) proof for the eight previously-unwired config flags:
 * {@code renamer.overloads}, {@code renamer.stackTraceTranslator},
 * {@code trimmer.keepDecoys}, {@code bait.honeypots}, {@code bait.fakeDecryptors},
 * {@code reflection.hideAccess}, {@code reflection.specialCallerMismatch} and
 * {@code reflection.customBsmDescriptor}.
 *
 * <p>Each flag is flipped between two builds and the emitted mapping/bytecode/resources are
 * compared. The generated JARs are also executed to prove that decryption still returns the
 * right values in both configurations. Prints PASS/FAIL per assertion and exits nonzero on any
 * failure.</p>
 */
public final class ConfigFlagsNamingTest {

    private static final long SEED = 12345L;
    private static final String BSM_OWNER = "com/aegisj/rt/AegisBSM";
    private static int checks;
    private static int failures;

    private ConfigFlagsNamingTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-flags-check-");
        try {
            run(work);
        } finally {
            if (!Boolean.getBoolean("aegisj.flags.keepWork")) deleteTree(work);
        }
        summary();
    }

    private static void run(Path work) throws Exception {
        System.out.println("[flags-test] work = " + work);

        checkOverloadsFlag();
        checkStackTraceTranslatorFlag(work);
        checkKeepDecoysFlag();
        checkYamlParsing(work);

        Path fixture = TestFixtures.sampleJar(work.resolve("fixture"));
        Flags onFlags = new Flags();
        Flags allOff = new Flags();
        allOff.setAll(false);
        Flags honeypotsOff = new Flags();
        honeypotsOff.honeypots = false;
        Flags decryptorsOff = new Flags();
        decryptorsOff.fakeDecryptors = false;
        Flags hideFlags = new Flags();
        hideFlags.hideAccess = false;
        Flags bsmFlags = new Flags();
        bsmFlags.customBsmDescriptor = false;
        Flags mismatchFlags = new Flags();
        mismatchFlags.specialCallerMismatch = false;

        Built on = build(fixture, work, "on", onFlags);
        Built off = build(fixture, work, "all-off", allOff);
        Built honOff = build(fixture, work, "honeypots-off", honeypotsOff);
        Built decOff = build(fixture, work, "decryptors-off", decryptorsOff);
        Built hideOff = build(fixture, work, "hide-off", hideFlags);
        Built bsmOff = build(fixture, work, "bsm-off", bsmFlags);
        Built mismatchOff = build(fixture, work, "mismatch-off", mismatchFlags);
        check("seven full-pipeline builds complete", true);
        check("ON/OFF JARs contain classes", on.entries.size() > 0 && off.entries.size() > 0);

        checkHoneypotsFlag(on.entries, honOff.entries);
        checkFakeDecryptorsFlag(on.entries, decOff.entries);
        checkHideAccessFlag(on.entries, hideOff.entries, on.report, hideOff.report);
        checkCustomBsmDescriptorFlag(on.entries, bsmOff.entries, bsmOff.cryptoSeed);
        checkSpecialCallerMismatchFlag(on.entries, mismatchOff.entries);
        checkRuntime(on.jar, off.jar, bsmOff.jar, mismatchOff.jar);
        check("ON JAR: every class passes ASM CheckClassAdapter", verifyAll(on.entries, "ON"));
        check("OFF JAR: every class passes ASM CheckClassAdapter", verifyAll(off.entries, "OFF"));
        check("BSM-off JAR: every class passes ASM CheckClassAdapter",
                verifyAll(bsmOff.entries, "BSM-OFF"));
    }

    private static final class Flags {
        boolean overloads = true;
        boolean stackTraceTranslator = true;
        boolean keepDecoys = true;
        boolean honeypots = true;
        boolean fakeDecryptors = true;
        boolean hideAccess = true;
        boolean specialCallerMismatch = true;
        boolean customBsmDescriptor = true;

        void setAll(boolean value) {
            overloads = stackTraceTranslator = keepDecoys = honeypots = fakeDecryptors =
                    hideAccess = specialCallerMismatch = customBsmDescriptor = value;
        }
    }

    private static final class Built {
        final Path jar;
        final AegisJ.Report report;
        final Map<String, byte[]> entries;
        final long cryptoSeed;

        Built(Path jar, AegisJ.Report report, long cryptoSeed) throws IOException {
            this.jar = jar;
            this.report = report;
            this.entries = readJar(jar);
            this.cryptoSeed = cryptoSeed;
        }
    }

    private static Built build(Path fixture, Path work, String label, Flags flags) throws Exception {
        Path jar = work.resolve("flags-" + label + ".jar");
        Config cfg = config(work, label, flags);
        AegisJ.Report report = AegisJ.obfuscate(fixture, jar, cfg);
        return new Built(jar, report, cfg.cryptographicSeed());
    }

    // ---------------------------------------------------------------------
    // 1. renamer.overloads
    // ---------------------------------------------------------------------

    private static final class RenameResult {
        final Map<String, String> bySignature = new LinkedHashMap<>();
        final Map<String, String> mapping = new LinkedHashMap<>();
    }

    private static void checkOverloadsFlag() throws Exception {
        RenameResult collapsed = renameOverloads(true);
        RenameResult distinct = renameOverloads(false);

        check("overloads=true: both foo declarations collapse onto one bytecode name",
                collapsed.bySignature.get("foo()V") != null
                        && collapsed.bySignature.get("foo()V").equals(
                                collapsed.bySignature.get("foo(I)V")));
        check("overloads=true: name-level mapping key is emitted",
                collapsed.mapping.containsKey("p/C#foo")
                        && collapsed.mapping.containsKey("p/C#bar"));
        check("overloads=true: no per-declaration mapping keys are emitted",
                !collapsed.mapping.containsKey("p/C#foo()V")
                        && !collapsed.mapping.containsKey("p/C#foo(I)V"));
        check("overloads=false: foo()V / foo(I)V / bar()V get three distinct bytecode names",
                distinct.bySignature.size() == 3
                        && distinct.bySignature.get("foo()V") != null
                        && !distinct.bySignature.get("foo()V").equals(distinct.bySignature.get("foo(I)V"))
                        && !distinct.bySignature.get("foo()V").equals(distinct.bySignature.get("bar()V"))
                        && !distinct.bySignature.get("foo(I)V").equals(distinct.bySignature.get("bar()V")));
        check("overloads=false: per-declaration mapping keys are published",
                distinct.mapping.containsKey("p/C#foo()V")
                        && distinct.mapping.containsKey("p/C#foo(I)V")
                        && distinct.mapping.containsKey("p/C#bar()V"));
    }

    /** Runs only module A over a synthetic class with two overloads. */
    private static RenameResult renameOverloads(boolean overloads) throws Exception {
        Config cfg = new Config();
        cfg.seed = SEED;
        cfg.profile = com.aegisj.core.Profile.HARD;
        cfg.controlFlow.antiLlmPatterns = false;
        cfg.emitMapping = false;
        cfg.renamer.overloads = overloads;
        cfg.renamer.stackTraceTranslator = false;
        cfg.renamer.embedStackTraceMapping = false;

        List<String> originals = List.of("foo()V", "foo(I)V", "bar()V");
        ClassNode cn = classNode("p/C");
        cn.methods.add(method(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "foo", "()V"));
        cn.methods.add(method(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "foo", "(I)V"));
        cn.methods.add(method(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "bar", "()V"));

        com.aegisj.ingest.Workspace ws = new com.aegisj.ingest.Workspace();
        ws.putClass(cn);
        PassContext ctx = new PassContext(ws, cfg, new RandomSource(SEED));
        new ARenamer().apply(ctx);

        RenameResult result = new RenameResult();
        // Module A renames the class itself, so look it up among the rewritten values.
        ClassNode mapped = ws.classes.values().stream().findFirst().orElse(null);
        if (mapped != null) {
            for (int i = 0; i < Math.min(originals.size(), mapped.methods.size()); i++) {
                result.bySignature.put(originals.get(i), mapped.methods.get(i).name);
            }
        }
        result.mapping.putAll(ctx.methodMapping);
        return result;
    }

    // ---------------------------------------------------------------------
    // 2. renamer.stackTraceTranslator
    // ---------------------------------------------------------------------

    private static void checkStackTraceTranslatorFlag(Path work) throws Exception {
        check("stackTraceTranslator=true + embedStackTraceMapping=true embeds the resource",
                renameResource(true, work.resolve("st-on")));
        check("stackTraceTranslator=false + embedStackTraceMapping=true suppresses the resource",
                !renameResource(false, work.resolve("st-off")));

        // The external mapping file is independent of both flags.
        Path external = work.resolve("external-mapping.txt");
        Config cfg = new Config();
        cfg.seed = SEED;
        cfg.profile = com.aegisj.core.Profile.BALANCED;
        cfg.emitMapping = true;
        cfg.mappingFile = external;
        cfg.renamer.stackTraceTranslator = false;
        cfg.renamer.embedStackTraceMapping = true;
        com.aegisj.ingest.Workspace ws = new com.aegisj.ingest.Workspace();
        ClassNode cn = classNode("p/Mapped");
        cn.methods.add(method(Opcodes.ACC_PUBLIC, "run", "()V"));
        ws.putClass(cn);
        new ARenamer().apply(new PassContext(ws, cfg, new RandomSource(SEED)));
        check("stackTraceTranslator=false: external mapping.txt is still written",
                Files.exists(external)
                        && Files.readString(external).startsWith("# AegisJ symbol mapping"));
    }

    private static boolean renameResource(boolean translator, Path dir) throws Exception {
        Files.createDirectories(dir);
        Config cfg = new Config();
        cfg.seed = SEED;
        cfg.profile = com.aegisj.core.Profile.BALANCED;
        cfg.emitMapping = false;
        cfg.renamer.stackTraceTranslator = translator;
        cfg.renamer.embedStackTraceMapping = true;
        com.aegisj.ingest.Workspace ws = new com.aegisj.ingest.Workspace();
        ClassNode cn = classNode("p/Mapped");
        cn.methods.add(method(Opcodes.ACC_PUBLIC, "run", "()V"));
        ws.putClass(cn);
        new ARenamer().apply(new PassContext(ws, cfg, new RandomSource(SEED)));
        return ws.resources.containsKey("aegisj-mapping.txt");
    }

    // ---------------------------------------------------------------------
    // 3. trimmer.keepDecoys
    // ---------------------------------------------------------------------

    private static void checkKeepDecoysFlag() throws Exception {
        check("keepDecoys=true: decoy-looking private method is preserved",
                findMethod(trim(true), "decryptSecret", "()V") != null);
        check("keepDecoys=false: decoy-looking private method is trimmed",
                findMethod(trim(false), "decryptSecret", "()V") == null);
        check("keepDecoys=false: ordinary private method is trimmed in both modes",
                findMethod(trim(true), "unusedHelper", "()V") == null
                        && findMethod(trim(false), "unusedHelper", "()V") == null);
    }

    private static ClassNode trim(boolean keepDecoys) throws Exception {
        Config cfg = new Config();
        cfg.seed = SEED;
        cfg.trimmer.keepDecoys = keepDecoys;
        ClassNode cn = classNode("p/PlainHolder");
        cn.methods.add(method(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "decryptSecret", "()V"));
        cn.methods.add(method(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC, "unusedHelper", "()V"));
        cn.methods.add(method(Opcodes.ACC_PUBLIC, "keep", "()V"));
        com.aegisj.ingest.Workspace ws = new com.aegisj.ingest.Workspace();
        ws.putClass(cn);
        new BTrimmer().apply(new PassContext(ws, cfg, new RandomSource(SEED)));
        return ws.getClass("p/PlainHolder");
    }

    // ---------------------------------------------------------------------
    // 4. bait.honeypots
    // ---------------------------------------------------------------------

    private static void checkHoneypotsFlag(Map<String, byte[]> on, Map<String, byte[]> off) {
        int onCount = credentialFields(on);
        int offCount = credentialFields(off);
        check("honeypots=true: fake PASSWORD/API_KEY constants are emitted", onCount >= 2);
        check("honeypots=false: no fake PASSWORD/API_KEY constants remain", offCount == 0);
    }

    private static int credentialFields(Map<String, byte[]> jar) {
        int count = 0;
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            ClassNode cn = parse(entry.getValue());
            if (cn == null || !decoyClass(cn.name)) continue;
            for (FieldNode f : cn.fields) {
                if ("PASSWORD".equals(f.name) || "API_KEY".equals(f.name)) count++;
            }
        }
        return count;
    }

    // ---------------------------------------------------------------------
    // 5. bait.fakeDecryptors
    // ---------------------------------------------------------------------

    private static void checkFakeDecryptorsFlag(Map<String, byte[]> on, Map<String, byte[]> off) {
        int onCount = decryptMethods(on);
        int offCount = decryptMethods(off);
        check("fakeDecryptors=true: fake decrypt methods are present in decoy classes", onCount >= 2);
        check("fakeDecryptors=false: no fake decrypt methods remain in decoy classes", offCount == 0);
    }

    private static int decryptMethods(Map<String, byte[]> jar) {
        int count = 0;
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            ClassNode cn = parse(entry.getValue());
            if (cn == null || !decoyClass(cn.name)) continue;
            for (MethodNode m : cn.methods) {
                if (m.name != null && m.name.toLowerCase(Locale.ROOT).contains("decrypt")) count++;
            }
        }
        return count;
    }

    private static boolean decoyClass(String name) {
        // Module H / anti-LLM decoys use the seed-derived neutral namespace. Other passes
        // emit their own patches with fake decryptors and are outside this flag's scope.
        String namespace = "p/s" + Long.toUnsignedString(SEED ^ Long.MIN_VALUE, 16) + "/";
        return name != null && (name.startsWith(namespace)
                || AiHardeningPass.DECOY_CLASS.equals(name));
    }

    // ---------------------------------------------------------------------
    // 6. reflection.hideAccess
    // ---------------------------------------------------------------------

    private static void checkHideAccessFlag(Map<String, byte[]> on, Map<String, byte[]> off,
                                            AegisJ.Report onReport, AegisJ.Report offReport) {
        int onSites = indySites(on);
        int offSites = indySites(off);
        check("hideAccess=true: direct calls are rewritten to AegisBSM indy sites", onSites > 0);
        check("hideAccess=false: no AegisBSM indy sites remain", offSites == 0);
        check("hideAccess=true: reflection.indySites metric is recorded",
                onReport.metrics().getOrDefault("reflection.indySites", 0L) > 0);
        check("hideAccess=false: reflection.hideAccessSkipped metric is recorded",
                offReport.metrics().getOrDefault("reflection.hideAccessSkipped", 0L) > 0);
    }

    private static int indySites(Map<String, byte[]> jar) {
        int count = 0;
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            ClassNode cn = parse(entry.getValue());
            if (cn == null) continue;
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof InvokeDynamicInsnNode indy && indy.bsm != null
                            && BSM_OWNER.equals(indy.bsm.getOwner())
                            && "bootstrap".equals(indy.bsm.getName())) {
                        count++;
                    }
                }
            }
        }
        return count;
    }

    // ---------------------------------------------------------------------
    // 7. reflection.customBsmDescriptor
    // ---------------------------------------------------------------------

    private static void checkCustomBsmDescriptorFlag(Map<String, byte[]> on, Map<String, byte[]> off,
                                                     long cryptoSeed) {
        InvokeDynamicInsnNode custom = firstIndy(on);
        InvokeDynamicInsnNode standard = firstIndy(off);
        String extended = DReflectionRewriter.bsmDescriptor(5, true);
        String plain = DReflectionRewriter.bsmDescriptor(5, false);
        check("customBsmDescriptor=true: indy carries the non-standard BSM descriptor",
                custom != null && extended.equals(custom.bsm.getDesc())
                        && custom.bsmArgs.length > 0);
        check("customBsmDescriptor=false: indy carries the standard 3-arg BSM descriptor",
                standard != null && plain.equals(standard.bsm.getDesc()));
        // The spec travels in the invokedynamic name. It is encrypted (P17), so the name
        // carries the "$s$" marker and no cleartext separator; decrypting it with the
        // build's cryptographic seed yields the "owner::name" spec again.
        String decrypted = standard == null ? ""
                : com.aegisj.rt.CipherKit.aegisj$unprotectSelector(standard.name, cryptoSeed);
        check("customBsmDescriptor=false: no static BSM args and the spec is encoded in the name",
                standard != null && standard.bsmArgs.length == 0
                        && standard.name.startsWith(com.aegisj.rt.CipherKit.SELECTOR_MARKER)
                        && !standard.name.contains("::")
                        && decrypted.contains("::"));
    }

    private static InvokeDynamicInsnNode firstIndy(Map<String, byte[]> jar) {
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            ClassNode cn = parse(entry.getValue());
            if (cn == null) continue;
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof InvokeDynamicInsnNode indy && indy.bsm != null
                            && BSM_OWNER.equals(indy.bsm.getOwner())
                            && "bootstrap".equals(indy.bsm.getName())) {
                        return indy;
                    }
                }
            }
        }
        return null;
    }

    // ---------------------------------------------------------------------
    // 8. reflection.specialCallerMismatch
    // ---------------------------------------------------------------------

    private static void checkSpecialCallerMismatchFlag(Map<String, byte[]> on, Map<String, byte[]> off) {
        int onMismatch = mismatchLdcCount(on);
        int offExact = exactCallerLdcCount(off);
        check("specialCallerMismatch=true: call site advertises a suffixed (wrong) caller name",
                onMismatch > 0);
        check("specialCallerMismatch=false: call site uses the exact caller name",
                offExact > 0 && mismatchLdcCount(off) == 0);
        check("specialCallerMismatch=true: guard helper normalises the suffix before callerIs",
                normalisingGuard(on));
        check("specialCallerMismatch=false: guard helper calls callerIs directly",
                !normalisingGuard(off));
    }

    private static int mismatchLdcCount(Map<String, byte[]> jar) {
        int count = 0;
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            ClassNode cn = parse(entry.getValue());
            if (cn == null) continue;
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && s.endsWith(DReflectionRewriter.CALLER_SUFFIX)) {
                        count++;
                    }
                }
            }
        }
        return count;
    }

    private static int exactCallerLdcCount(Map<String, byte[]> jar) {
        int count = 0;
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            ClassNode cn = parse(entry.getValue());
            if (cn == null) continue;
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc && "sample.Sample".equals(ldc.cst)) count++;
                }
            }
        }
        return count;
    }

    /**
     * True when the class that carries the caller guard also normalises the caller name.
     *
     * <p>The check is scoped to the guard's own class rather than to the whole artifact: a
     * legitimate `String.replace` in an unrelated injected helper (the round-5 class-file
     * reader normalises text) must not be mistaken for the normalising guard.</p>
     */
    private static boolean normalisingGuard(Map<String, byte[]> jar) {
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            ClassNode cn = parse(entry.getValue());
            if (cn == null) continue;
            boolean callsCallerIs = false;
            boolean normalises = false;
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode insn = m.instructions.getFirst(); insn != null;
                     insn = insn.getNext()) {
                    if (!(insn instanceof MethodInsnNode call)) continue;
                    if ("callerIs".equals(call.name)) callsCallerIs = true;
                    if ("java/lang/String".equals(call.owner)
                            && "replace".equals(call.name)
                            && "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)"
                                    .concat("Ljava/lang/String;").equals(call.desc)) {
                        normalises = true;
                    }
                }
            }
            if (callsCallerIs && normalises) return true;
        }
        return false;
    }

    // ---------------------------------------------------------------------
    // Runtime + YAML + helpers
    // ---------------------------------------------------------------------

    private static void checkRuntime(Path... jars) {
        checkRuntimeJar(jars[0], "ON");
        checkRuntimeJar(jars[1], "ALL-OFF");
        checkRuntimeJar(jars[2], "BSM-OFF");
        checkRuntimeJar(jars[3], "MISMATCH-OFF");
    }

    private static void checkRuntimeJar(Path jar, String label) {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, null)) {
            Class<?> sample = loader.loadClass("sample.Sample");
            boolean good = (Boolean) sample.getMethod("checkLicense", String.class)
                    .invoke(null, "AEGISJ-LICENSE-OK");
            boolean bad = (Boolean) sample.getMethod("checkLicense", String.class)
                    .invoke(null, "WRONG-KEY");
            String handshake = (String) sample.getMethod("secretHandshake").invoke(null);
            check(label + ": encrypted literal still decrypts to the valid licence key", good);
            check(label + ": wrong licence key is still rejected", !bad);
            check(label + ": reflective payload decrypts correctly",
                    "reflective-payload".equals(handshake));
        } catch (Throwable t) {
            fail(label + ": runtime decryption", t);
        }
    }

    private static void checkYamlParsing(Path work) throws Exception {
        Path yaml = work.resolve("all-flags.yml");
        String template = "profile: HARD\n"
                + "renamer:\n  overloads: %1$b\n  stackTraceTranslator: %1$b\n"
                + "trimmer:\n  keepDecoys: %1$b\n"
                + "bait:\n  honeypots: %1$b\n  fakeDecryptors: %1$b\n"
                + "reflection:\n  hideAccess: %1$b\n  specialCallerMismatch: %1$b\n"
                + "  customBsmDescriptor: %1$b\n";
        Files.writeString(yaml, String.format(template, true), StandardCharsets.UTF_8);
        Config allOn = Config.load(yaml);
        Files.writeString(yaml, String.format(template, false), StandardCharsets.UTF_8);
        Config allOff = Config.load(yaml);
        check("YAML: all eight flags parse as true",
                allOn.renamer.overloads && allOn.renamer.stackTraceTranslator
                        && allOn.trimmer.keepDecoys && allOn.bait.honeypots
                        && allOn.bait.fakeDecryptors && allOn.reflection.hideAccess
                        && allOn.reflection.specialCallerMismatch
                        && allOn.reflection.customBsmDescriptor);
        check("YAML: all eight flags parse as false",
                !allOff.renamer.overloads && !allOff.renamer.stackTraceTranslator
                        && !allOff.trimmer.keepDecoys && !allOff.bait.honeypots
                        && !allOff.bait.fakeDecryptors && !allOff.reflection.hideAccess
                        && !allOff.reflection.specialCallerMismatch
                        && !allOff.reflection.customBsmDescriptor);
    }

    private static Config config(Path work, String suffix, Flags f) throws Exception {
        Path yaml = work.resolve("flags-" + suffix + ".yml");
        Files.writeString(yaml,
                "profile: HARD\n"
                        + "seed: 12345\n"
                        + "verbose: false\n"
                        + "emitMapping: false\n"
                        + "analysis:\n  backend: LEGACY\n"
                        + "renamer:\n"
                        + "  enabled: false\n"   // keep stable names for runtime invocation
                        + "  overloads: " + f.overloads + "\n"
                        + "  stackTraceTranslator: " + f.stackTraceTranslator + "\n"
                        + "  embedStackTraceMapping: true\n"
                        + "trimmer:\n  keepDecoys: " + f.keepDecoys + "\n"
                        + "bait:\n"
                        + "  enabled: true\n"
                        + "  honeypots: " + f.honeypots + "\n"
                        + "  fakeDecryptors: " + f.fakeDecryptors + "\n"
                        + "  semanticBait: false\n"
                        + "  lureCount: 10\n"
                        + "reflection:\n"
                        + "  enabled: true\n"
                        + "  twoHopIndy: false\n" // make D active for sc/ic sites
                        + "  hideAccess: " + f.hideAccess + "\n"
                        + "  specialCallerMismatch: " + f.specialCallerMismatch + "\n"
                        + "  customBsmDescriptor: " + f.customBsmDescriptor + "\n"
                        + "constants:\n"
                        + "  callerCheck: true\n"
                        + "  callerDerivedKey: true\n"

                        + "verify:\n  enabled: false\n  simulateTamper: false\n"
                        + "packager:\n  enabled: false\n",
                StandardCharsets.UTF_8);
        return Config.load(yaml);
    }

    private static ClassNode classNode(String name) {
        ClassNode cn = new ClassNode(Opcodes.ASM9);
        cn.version = Opcodes.V17;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = name;
        cn.superName = "java/lang/Object";
        return cn;
    }

    private static MethodNode method(int access, String name, String desc) {
        MethodNode mn = new MethodNode(Opcodes.ASM9, access, name, desc, null, null);
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        mn.maxStack = 0;
        mn.maxLocals = 2;
        return mn;
    }

    private static MethodNode findMethod(ClassNode cn, String name, String desc) {
        if (cn == null) return null;
        for (MethodNode m : cn.methods) {
            if (m.name.equals(name) && m.desc.equals(desc)) return m;
        }
        return null;
    }

    private static Map<String, byte[]> readJar(Path jar) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                try (var in = file.getInputStream(entry)) {
                    out.put(entry.getName(), in.readAllBytes());
                }
            }
        }
        return out;
    }

    private static ClassNode parse(byte[] bytes) {
        if (bytes == null || bytes.length < 4) return null;
        if (bytes[0] != (byte) 0xCA || bytes[1] != (byte) 0xFE) return null;
        try {
            ClassNode cn = new ClassNode(Opcodes.ASM9);
            new ClassReader(bytes).accept(cn, ClassReader.SKIP_FRAMES);
            return cn;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static boolean verifyAll(Map<String, byte[]> jar, String label) {
        int verified = 0;
        for (Map.Entry<String, byte[]> entry : jar.entrySet()) {
            if (!entry.getKey().endsWith(".class")) continue;
            StringWriter out = new StringWriter();
            PrintWriter pw = new PrintWriter(out);
            try {
                CheckClassAdapter.verify(new ClassReader(entry.getValue()), false, pw);
            } catch (Throwable t) {
                System.out.println("[flags-test] detail: " + label + " " + entry.getKey() + " -> " + t);
                return false;
            }
            pw.flush();
            if (!out.toString().isBlank()) {
                System.out.println("[flags-test] detail: " + label + " " + entry.getKey()
                        + " -> " + out.toString().trim().replace('\n', '|'));
                return false;
            }
            verified++;
        }
        return verified > 0;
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

    private static void fail(String description, Throwable t) {
        check(description, false);
        t.printStackTrace(System.out);
        Throwable current = t;
        while (current != null) {
            System.out.println("[flags-test] error: " + description + " -> " + current);
            for (StackTraceElement frame : current.getStackTrace()) {
                System.out.println("        at " + frame);
            }
            current = current.getCause();
        }
    }

    private static void deleteTree(Path root) throws IOException {
        try (var paths = Files.walk(root)) {
            for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static void summary() {
        System.out.printf("%n[flags-test] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }
}
