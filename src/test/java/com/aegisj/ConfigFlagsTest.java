package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.AegisVM;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.stream.Stream;

/**
 * Plain-Java proof that the six previously-unwired config flags now change real build or
 * runtime behaviour. Every check flips exactly one flag and prints [PASS]/[FAIL]; the process
 * exits nonzero on any failure.
 *
 * <pre>
 * javac --release 21 -cp build/test-classes;build/classes -d build/test-classes src/test/java/com/aegisj/ConfigFlagsTest.java
 * java -cp build/test-classes;build/classes com.aegisj.ConfigFlagsTest
 * </pre>
 */
public final class ConfigFlagsTest implements Opcodes {
    private static final String APP_INTERNAL = "cfgsample/Sample";
    private static final String APP_BINARY = "cfgsample.Sample";
    private static final String SECRET = "CONFIG_FLAG_SECRET_7f3a91";
    private static final long SEED = 12345L;
    private static final long PROTECTION_SEED = 0x123456789ABCDEFL;
    private static final int VM_KEY = ((int) PROTECTION_SEED) & 0x7F;

    private static int checks;
    private static int failures;
    private static Path work;

    private ConfigFlagsTest() {
    }

    public static void main(String[] args) throws Exception {
        work = Files.createTempDirectory("aegisj-flags-");
        System.out.println("[flags] work = " + work.toAbsolutePath());
        Path fixture = buildFixture(work.resolve("fixture"));
        Path out = Files.createDirectories(work.resolve("out"));

        environmentBinding(fixture, out);
        derivedIv();
        algorithmStrings(fixture, out);
        archiveEncryption(fixture, out);
        encryptedOperands(fixture, out);
        statefulDecode(fixture, out);

        System.out.printf("%n[flags] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // ---------------------------------------------------------------------
    // 1. constants.keyFromEnvironment
    // ---------------------------------------------------------------------

    private static void environmentBinding(Path fixture, Path out) throws Exception {
        System.out.println("\n--- keyFromEnvironment ---");
        Path jarAlpha = out.resolve("env-alpha.jar");
        Path jarBeta = out.resolve("env-beta.jar");
        Path jarNone = out.resolve("env-none.jar");

        Config cfgAlpha = config(fixture, jarAlpha);
        cfgAlpha.constants.keyFromEnvironment = true;
        System.setProperty(CipherKit.ENV_PROPERTY, "alpha-value");
        AegisJ.obfuscate(fixture, jarAlpha, cfgAlpha);

        Config cfgBeta = config(fixture, jarBeta);
        cfgBeta.constants.keyFromEnvironment = true;
        System.setProperty(CipherKit.ENV_PROPERTY, "beta-value");
        AegisJ.obfuscate(fixture, jarBeta, cfgBeta);

        Config cfgNone = config(fixture, jarNone);
        cfgNone.constants.keyFromEnvironment = true;
        System.clearProperty(CipherKit.ENV_PROPERTY);
        AegisJ.obfuscate(fixture, jarNone, cfgNone);

        Site alpha = decryptorSite(jarAlpha, "secret");
        Site beta = decryptorSite(jarBeta, "secret");
        Site none = decryptorSite(jarNone, "secret");
        check("keyFromEnvironment changes the emitted constant token",
                alpha != null && beta != null && none != null
                        && !alpha.token().equals(beta.token())
                        && !alpha.token().equals(none.token()),
                alpha + " / " + beta);

        CipherKit.configureBuildModes(true, true, true, true);
        System.setProperty(CipherKit.ENV_PROPERTY, "alpha-value");
        check("matching environment decrypts the alpha JAR constant",
                SECRET.equals(CipherKit.decryptString(alpha.token(), PROTECTION_SEED,
                        alpha.owner(), CipherKit.TIER_STRONG)));

        System.setProperty(CipherKit.ENV_PROPERTY, "beta-value");
        check("a different environment cannot decrypt the alpha JAR constant",
                CipherKit.POISON_STRING.equals(CipherKit.decryptString(alpha.token(),
                        PROTECTION_SEED, alpha.owner(), CipherKit.TIER_STRONG)));
        check("the beta JAR decrypts under the beta environment",
                SECRET.equals(CipherKit.decryptString(beta.token(), PROTECTION_SEED,
                        beta.owner(), CipherKit.TIER_STRONG)));

        System.clearProperty(CipherKit.ENV_PROPERTY);
        check("an unbound build stays functional without environment material",
                SECRET.equals(CipherKit.decryptString(none.token(), PROTECTION_SEED,
                        none.owner(), CipherKit.TIER_STRONG)));
        CipherKit.configureBuildModes(false, true, true, true);
    }

    // ---------------------------------------------------------------------
    // 2. constants.nonzeroDerivedIv
    // ---------------------------------------------------------------------

    private static void derivedIv() {
        System.out.println("\n--- nonzeroDerivedIv ---");
        String owner = "iv-check";
        CipherKit.configureBuildModes(false, true, true, true);
        String derived = CipherKit.encryptString(SECRET, PROTECTION_SEED, owner, CipherKit.TIER_STRONG);
        byte[] derivedBlob = Base64.getUrlDecoder().decode(derived);
        byte[] derivedIv = Arrays.copyOfRange(derivedBlob, 4, 16);

        CipherKit.configureBuildModes(false, false, true, true);
        String zero = CipherKit.encryptString(SECRET, PROTECTION_SEED, owner, CipherKit.TIER_STRONG);
        byte[] zeroBlob = Base64.getUrlDecoder().decode(zero);
        byte[] zeroIv = Arrays.copyOfRange(zeroBlob, 4, 16);

        boolean allZero = true;
        for (byte b : zeroIv) allZero &= b == 0;
        boolean derivedNonzero = false;
        for (byte b : derivedIv) derivedNonzero |= b != 0;

        check("nonzeroDerivedIv=false emits an all-zero GCM IV", allZero);
        check("nonzeroDerivedIv=true emits a nonzero key-derived IV", derivedNonzero);
        check("flipping nonzeroDerivedIv changes the ciphertext bytes",
                !derived.equals(zero) && !Arrays.equals(derivedBlob, zeroBlob));
        check("zero-IV token still decrypts when the flag is off",
                SECRET.equals(CipherKit.decryptString(zero, PROTECTION_SEED, owner,
                        CipherKit.TIER_STRONG)));
        CipherKit.configureBuildModes(false, true, true, true);
        check("derived-IV token still decrypts in its own mode",
                SECRET.equals(CipherKit.decryptString(derived, PROTECTION_SEED,
                        owner, CipherKit.TIER_STRONG)));
        // Swapping only the IV bytes into the derived token must break authentication.
        byte[] swapped = derivedBlob.clone();
        System.arraycopy(zeroIv, 0, swapped, 4, 12);
        String swappedToken = Base64.getUrlEncoder().withoutPadding().encodeToString(swapped);
        check("the IV is authenticated, not a decorative field",
                CipherKit.POISON_STRING.equals(CipherKit.decryptString(swappedToken,
                        PROTECTION_SEED, owner, CipherKit.TIER_STRONG)));
    }

    // ---------------------------------------------------------------------
    // 3. constants.runtimeAlgorithmStrings
    // ---------------------------------------------------------------------

    private static void algorithmStrings(Path fixture, Path out) throws Exception {
        System.out.println("\n--- runtimeAlgorithmStrings ---");
        Path onJar = out.resolve("algo-runtime.jar");
        Path offJar = out.resolve("algo-folded.jar");
        Config on = config(fixture, onJar);
        on.constants.runtimeAlgorithmStrings = true;
        Config off = config(fixture, offJar);
        off.constants.runtimeAlgorithmStrings = false;
        AegisJ.obfuscate(fixture, onJar, on);
        AegisJ.obfuscate(fixture, offJar, off);

        byte[] cipherOn = entry(onJar, "com/aegisj/rt/CipherKit.class");
        byte[] cipherOff = entry(offJar, "com/aegisj/rt/CipherKit.class");
        check("flipping runtimeAlgorithmStrings changes injected CipherKit bytecode",
                cipherOn != null && cipherOff != null && !Arrays.equals(cipherOn, cipherOff));

        // Both branches are compiled into CipherKit; the flag selects which one runs and also
        // selects a different key domain, so the emitted token bytes change.
        CipherKit.configureBuildModes(false, true, true, true);
        String runtimeToken = CipherKit.encryptString(SECRET, PROTECTION_SEED,
                "algo-check", CipherKit.TIER_STRONG);
        CipherKit.configureBuildModes(false, true, false, true);
        String foldedToken = CipherKit.encryptString(SECRET, PROTECTION_SEED,
                "algo-check", CipherKit.TIER_STRONG);
        check("flipping runtimeAlgorithmStrings changes ciphertext bytes",
                !runtimeToken.equals(foldedToken));
        CipherKit.configureBuildModes(false, true, true, true);
        check("runtime assembly mode decrypts its own token",
                SECRET.equals(CipherKit.decryptString(runtimeToken, PROTECTION_SEED,
                        "algo-check", CipherKit.TIER_STRONG)));
        CipherKit.configureBuildModes(false, true, false, true);
        check("folded literal mode decrypts its own token",
                SECRET.equals(CipherKit.decryptString(foldedToken, PROTECTION_SEED,
                        "algo-check", CipherKit.TIER_STRONG)));
    }

    // ---------------------------------------------------------------------
    // 4. packager.archiveEncryption
    // ---------------------------------------------------------------------

    private static void archiveEncryption(Path fixture, Path out) throws Exception {
        System.out.println("\n--- archiveEncryption ---");
        Path onJar = out.resolve("archive-on.jar");
        Path offJar = out.resolve("archive-off.jar");
        Config on = config(fixture, onJar);
        on.packager.enabled = true;
        on.constants.runtimeAlgorithmStrings = true;
        Config off = config(fixture, offJar);
        off.packager.enabled = true;
        off.packager.archiveEncryption = false;
        AegisJ.obfuscate(fixture, onJar, on);
        AegisJ.obfuscate(fixture, offJar, off);

        // The payload resource names are content-addressed (P13).
        String path = AegisClassLoader.payloadResourceName(APP_INTERNAL);
        byte[] tokenOn = entry(onJar, path);
        byte[] tokenOff = entry(offJar, path);
        byte[] rawOn = tokenOn == null ? null
                : Base64.getUrlDecoder().decode(new String(tokenOn, StandardCharsets.UTF_8).trim());
        byte[] rawOff = tokenOff == null ? null
                : Base64.getUrlDecoder().decode(new String(tokenOff, StandardCharsets.UTF_8).trim());
        check("archiveEncryption=true writes an AES-GCM payload token",
                rawOn != null && rawOn.length >= 28 && rawOn[0] != (byte) 0xCA);
        check("archiveEncryption=false writes plain class bytes in the payload",
                isClassBytes(rawOff));
        check("flipping archiveEncryption changes the payload bytes",
                rawOn != null && rawOff != null && !Arrays.equals(rawOn, rawOff));
        check("customClassLoader removes the cleartext class in both modes",
                entry(onJar, APP_INTERNAL + ".class") == null
                        && entry(offJar, APP_INTERNAL + ".class") == null);

        CipherKit.configureBuildModes(false, true, true, true);
        byte[] plainOn = tokenOn == null ? null
                : AegisClassLoader.decryptToken(tokenOn, PROTECTION_SEED, "app");
        check("encrypted payload decrypts in the matching mode", isClassBytes(plainOn));
        CipherKit.configureBuildModes(false, true, true, false);
        byte[] plainOff = tokenOff == null ? null
                : AegisClassLoader.decryptToken(tokenOff, PROTECTION_SEED, "app");
        check("plain payload is read verbatim by the loader", isClassBytes(plainOff));
        CipherKit.configureBuildModes(false, true, true, true);

        ProcessResult launch = launchJar(offJar);
        check("archiveEncryption=false JAR still runs via java -jar",
                launch.exit() == 0 && launch.output().contains(SECRET),
                launch.output().replace('\n', '|'));
    }

    // ---------------------------------------------------------------------
    // 5. virtualizer.encryptedOperands
    // ---------------------------------------------------------------------

    private static void encryptedOperands(Path fixture, Path out) throws Exception {
        System.out.println("\n--- encryptedOperands ---");
        Path onJar = out.resolve("ops-on.jar");
        Path offJar = out.resolve("ops-off.jar");
        Config on = vmConfig(fixture, onJar, true, false);
        on.virtualizer.encryptedOperands = true;
        Config off = vmConfig(fixture, offJar, true, false);
        off.virtualizer.encryptedOperands = false;
        AegisJ.obfuscate(fixture, onJar, on);
        AegisJ.obfuscate(fixture, offJar, off);

        byte[] programOn = inlineProgram(onJar, "compute");
        byte[] programOff = inlineProgram(offJar, "compute");
        check("encrypted VM program carries the operand-encryption flag",
                programOn != null
                        && (programOn[3] & AegisVM.FLAG_ENCRYPTED_OPERANDS) != 0);
        check("plain VM program clears the operand-encryption flag",
                programOff != null
                        && (programOff[3] & AegisVM.FLAG_ENCRYPTED_OPERANDS) == 0);
        check("flipping encryptedOperands changes the emitted program bytes",
                programOn != null && programOff != null && !Arrays.equals(programOn, programOff));

        CipherKit.configureBuildModes(false, true, true, true);
        AegisVM.Builder enc = new AegisVM.Builder(37, 999L, 64, true);
        enc.op(AegisVM.PUSH_INT).i32(42).op(AegisVM.IRETURN);
        AegisVM.Builder plain = new AegisVM.Builder(37, 999L, 64, false);
        plain.op(AegisVM.PUSH_INT).i32(42).op(AegisVM.IRETURN);
        check("both operand modes execute with the same result",
                Integer.valueOf(42).equals(AegisVM.run(enc.build(), new Object[0]))
                        && Integer.valueOf(42).equals(AegisVM.run(plain.build(), new Object[0])));

        String owner = "vm@" + Integer.toHexString(37);
        AegisVM.Builder encStr = new AegisVM.Builder(37, 999L, 128, true);
        encStr.str(CipherKit.encryptString("hello", 999L, owner, CipherKit.TIER_STRONG))
                .op(AegisVM.ARETURN);
        AegisVM.Builder plainStr = new AegisVM.Builder(37, 999L, 128, false);
        plainStr.str("hello").op(AegisVM.ARETURN);
        check("plain string operands are literals, encrypted tokens still decrypt",
                "hello".equals(AegisVM.run(plainStr.build(), new Object[0]))
                        && "hello".equals(AegisVM.run(encStr.build(), new Object[0])),
                "plain=" + AegisVM.run(plainStr.build(), new Object[0])
                        + " enc=" + AegisVM.run(encStr.build(), new Object[0]));
    }

    // ---------------------------------------------------------------------
    // 6. virtualizer.statefulDecode
    // ---------------------------------------------------------------------

    private static void statefulDecode(Path fixture, Path out) throws Exception {
        System.out.println("\n--- statefulDecode ---");
        Path onJar = out.resolve("stateful-on.jar");
        Path offJar = out.resolve("stateful-off.jar");
        AegisJ.obfuscate(fixture, onJar, vmConfig(fixture, onJar, false, true));
        AegisJ.obfuscate(fixture, offJar, vmConfig(fixture, offJar, false, false));

        ClassNode onNode = parse(entry(onJar, APP_INTERNAL + ".class"));
        ClassNode offNode = parse(entry(offJar, APP_INTERNAL + ".class"));
        check("statefulDecode=true emits the call-order VM probe method",
                hasMethod(onNode, "aegisjVmSeq", "(I)I"));
        check("statefulDecode=false emits no probe and stays stateless",
                !hasMethod(offNode, "aegisjVmSeq", "(I)I"));

        try (java.net.URLClassLoader loader = new java.net.URLClassLoader(
                new java.net.URL[]{onJar.toUri().toURL()},
                ConfigFlagsTest.class.getClassLoader())) {
            Class<?> cls = loader.loadClass(APP_BINARY);
            // The probe is package private: a protector-generated member must not enlarge
            // the public API surface of a real application class.
            Method probe = cls.getDeclaredMethod("aegisjVmSeq", int.class);
            probe.setAccessible(true);
            resetVmOrdinals();
            int a = ((Number) probe.invoke(null, 0)).intValue();
            int b = ((Number) probe.invoke(null, 1)).intValue();
            int c = ((Number) probe.invoke(null, 2)).intValue();
            check("in-order VM decode calls return 100/101/102",
                    a == 100 && b == 101 && c == 102, a + "/" + b + "/" + c);

            resetVmOrdinals();
            int outOfOrder = ((Number) probe.invoke(null, 2)).intValue();
            int poison = 0xAE615 ^ VM_KEY;
            check("out-of-order VM decode returns the poison value",
                    outOfOrder == poison, "got=" + outOfOrder + " expected=" + poison);
            int afterReject = ((Number) probe.invoke(null, 0)).intValue();
            check("a rejected out-of-order call does not advance the ordinal",
                    afterReject == 100, "got=" + afterReject);
        }

        try (java.net.URLClassLoader loader = new java.net.URLClassLoader(
                new java.net.URL[]{offJar.toUri().toURL()},
                ConfigFlagsTest.class.getClassLoader())) {
            Class<?> cls = loader.loadClass(APP_BINARY);
            Method compute = cls.getMethod("compute", int.class, int.class);
            check("stateless VM still runs the lifted method correctly",
                    Integer.valueOf(16).equals(compute.invoke(null, 7, 9)));
        }
    }

    // ---------------------------------------------------------------------
    // fixture / helpers
    // ---------------------------------------------------------------------

    private static Config config(Path fixture, Path out) {
        Config cfg = new Config();
        cfg.profile = Profile.HARD;
        cfg.seed = SEED;
        cfg.protectionSeed = PROTECTION_SEED;
        cfg.input = fixture;
        cfg.output = out;
        cfg.verbose = false;
        cfg.emitMapping = false;
        cfg.mappingFile = null;
        cfg.canaryFile = null;
        cfg.verify.enabled = false;
        cfg.constants.tier = Config.ConstantTier.STRONG;
        cfg.constants.polymorphicDecryptors = false;
        cfg.constants.callerCheck = false;
        cfg.constants.callerDerivedKey = false;
        cfg.constants.decoyConstants = false;
        cfg.constants.encryptedStatics = false;
        cfg.constants.constantDynamic = false;
        cfg.constants.integerLongMbaBlending = false;
        cfg.constants.writeFieldsTwice = false;
        cfg.constants.statefulDecoders = false;
        cfg.constants.hideBuildSeed = false;
        cfg.renamer.enabled = false;
        cfg.trimmer.enabled = false;
        cfg.reflection.enabled = false;
        cfg.controlFlow.enabled = false;
        cfg.integrity.enabled = false;
        cfg.bait.enabled = false;
        cfg.packager.enabled = false;
        cfg.packager.hideStructure = false;
        cfg.virtualizer.enabled = false;
        cfg.analysis.backend = Config.AnalysisBackend.LEGACY;
        return cfg;
    }

    /** Unpacked configuration for virtualizer checks, with constants left as plain literals. */
    private static Config vmConfig(Path fixture, Path out, boolean encryptedOperands,
                                   boolean statefulDecode) {
        Config cfg = config(fixture, out);
        cfg.constants.enabled = false;
        cfg.virtualizer.enabled = true;
        cfg.virtualizer.methods.add(APP_INTERNAL + "#compute");
        cfg.virtualizer.randomizedIsaPerBuild = false;
        cfg.virtualizer.superinstructions = false;
        cfg.virtualizer.encryptedOperands = encryptedOperands;
        cfg.virtualizer.statefulDecode = statefulDecode;
        return cfg;
    }

    private static Path buildFixture(Path work) throws Exception {
        Path srcDir = Files.createDirectories(work.resolve("src/cfgsample"));
        Path classesDir = Files.createDirectories(work.resolve("classes"));
        Path source = srcDir.resolve("Sample.java");
        Files.writeString(source, """
                package cfgsample;
                public final class Sample {
                    public static final String SECRET = "CONFIG_FLAG_SECRET_7f3a91";
                    public static int compute(int a, int b) { return a + b; }
                    public static String secret() { return SECRET; }
                    public static void main(String[] args) { System.out.println("value=" + secret()); }
                }
                """, StandardCharsets.UTF_8);
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("JDK required for ConfigFlagsTest");
        int rc = compiler.run(null, null, null, "--release", "21",
                "-d", classesDir.toString(), source.toString());
        if (rc != 0) throw new IllegalStateException("fixture compilation failed: " + rc);

        Path jar = work.resolve("fixture.jar");
        try (OutputStream fileOut = Files.newOutputStream(jar);
             JarOutputStream out = new JarOutputStream(fileOut)) {
            out.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            out.write(("Manifest-Version: 1.0\r\nMain-Class: " + APP_BINARY + "\r\n\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            out.closeEntry();
            try (Stream<Path> paths = Files.walk(classesDir)) {
                for (Path cls : paths.filter(Files::isRegularFile)
                        .filter(p -> p.getFileName().toString().endsWith(".class"))
                        .sorted(Comparator.comparing(Path::toString)).toList()) {
                    String name = classesDir.relativize(cls).toString().replace('\\', '/');
                    out.putNextEntry(new JarEntry(name));
                    out.write(Files.readAllBytes(cls));
                    out.closeEntry();
                }
            }
        }
        return jar;
    }

    private record Site(String token, String owner) {
    }

    /** Locate LDC token + LDC owner preceding an AegisRuntime.s call. */
    private static Site decryptorSite(Path jar, String methodName) throws Exception {
        ClassNode cn = parse(entry(jar, APP_INTERNAL + ".class"));
        if (cn == null) return null;
        for (MethodNode mn : cn.methods) {
            if (!methodName.equals(mn.name)) continue;
            AbstractInsnNode[] insns = mn.instructions.toArray();
            for (int i = 0; i < insns.length; i++) {
                if (!(insns[i] instanceof MethodInsnNode call)) continue;
                if (!"com/aegisj/rt/AegisRuntime".equals(call.owner)
                        || !"s".equals(call.name)) continue;
                String token = previousString(insns, i, 2);
                String owner = previousString(insns, i, 1);
                return token == null || owner == null ? null : new Site(token, owner);
            }
        }
        return null;
    }

    private static String previousString(AbstractInsnNode[] insns, int index, int back) {
        int seen = 0;
        for (int i = index - 1; i >= 0; i--) {
            if (insns[i] instanceof LdcInsnNode ldc && ldc.cst instanceof String s) {
                if (++seen == back) return s;
            }
        }
        return null;
    }

    /** Reconstruct the inline byte[] emitted by AegisVM.Builder in a lifted method. */
    private static byte[] inlineProgram(Path jar, String methodName) throws Exception {
        ClassNode cn = parse(entry(jar, APP_INTERNAL + ".class"));
        if (cn == null) return null;
        for (MethodNode mn : cn.methods) {
            if (!methodName.equals(mn.name)) continue;
            AbstractInsnNode[] insns = mn.instructions.toArray();
            int start = -1;
            for (int i = 0; i < insns.length; i++) {
                if (insns[i] instanceof IntInsnNode array
                        && array.getOpcode() == NEWARRAY && array.operand == T_BYTE) {
                    start = i;
                    break;
                }
            }
            if (start < 0) return null;
            List<Byte> out = new ArrayList<>();
            for (int i = start + 1; i < insns.length; i++) {
                if (!(insns[i] instanceof InsnNode store) || store.getOpcode() != BASTORE) continue;
                AbstractInsnNode value = previousReal(insns, i);
                int v = intValue(value);
                if (v == Integer.MIN_VALUE) return null;
                out.add((byte) v);
            }
            byte[] bytes = new byte[out.size()];
            for (int i = 0; i < bytes.length; i++) bytes[i] = out.get(i);
            return bytes.length >= 16 ? bytes : null;
        }
        return null;
    }

    private static AbstractInsnNode previousReal(AbstractInsnNode[] insns, int index) {
        for (int i = index - 1; i >= 0; i--) {
            if (insns[i].getOpcode() >= 0) return insns[i];
        }
        return null;
    }

    private static int intValue(AbstractInsnNode insn) {
        if (insn == null) return Integer.MIN_VALUE;
        int op = insn.getOpcode();
        if (op >= ICONST_M1 && op <= ICONST_5) return op - ICONST_0;
        if (insn instanceof IntInsnNode i && (i.getOpcode() == BIPUSH || i.getOpcode() == SIPUSH)) {
            return i.operand;
        }
        if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof Integer v) return v.intValue();
        return Integer.MIN_VALUE;
    }

    private static void resetVmOrdinals() throws Exception {
        Field field = AegisVM.class.getDeclaredField("CALL_ORDINAL");
        field.setAccessible(true);
        ((Map<?, ?>) field.get(null)).clear();
    }

    private static boolean isClassBytes(byte[] bytes) {
        return bytes != null && bytes.length >= 4
                && (bytes[0] & 0xFF) == 0xCA && (bytes[1] & 0xFF) == 0xFE
                && (bytes[2] & 0xFF) == 0xBA && (bytes[3] & 0xFF) == 0xBE;
    }

    private static String ascii(byte[] bytes) {
        return new String(bytes, StandardCharsets.ISO_8859_1);
    }

    private static ClassNode parse(byte[] bytes) {
        if (bytes == null) return null;
        ClassNode cn = new ClassNode();
        new ClassReader(bytes).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return cn;
    }

    private static boolean hasMethod(ClassNode cn, String name, String desc) {
        if (cn == null) return false;
        for (MethodNode mn : cn.methods) {
            if (name.equals(mn.name) && desc.equals(mn.desc)) return true;
        }
        return false;
    }

    private static byte[] entry(Path jar, String name) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry entry = file.getJarEntry(name);
            if (entry == null) return null;
            try (var in = file.getInputStream(entry)) {
                return in.readAllBytes();
            }
        }
    }

    private static ProcessResult launchJar(Path jar) throws Exception {
        String java = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").toLowerCase().contains("win") ? "java.exe" : "java")
                .toString();
        Process process = new ProcessBuilder(java, "-jar", jar.toString())
                .redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), output);
    }

    private record ProcessResult(int exit, String output) {
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) {
            failures++;
            if (detail != null) System.out.println("       " + detail);
        }
    }
}
