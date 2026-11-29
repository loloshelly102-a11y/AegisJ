package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.governor.ControlFlowGovernor;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;

/**
 * ITEM H — plain-Java proof harness (no JUnit).
 *
 * <p>Every check prints [PASS]/[FAIL] and the process exits nonzero if any check fails.
 * It exercises the real speed governor, every flag that used to be a no-op, multi-release
 * hardening and a signed-JAR signature check.</p>
 */
public final class GovernorTest {

    private static final long BUILD_SEED = 12345L;
    private static final long PROTECTION_SEED = 0x0BADC0DE12345678L;
    private static final String GOV_BYTES = "META-INF/aegisj/governor-workload.bin";
    private static final String GOV_TEXT = "META-INF/aegisj/governor.txt";
    private static final String RAW_DIGESTS = "META-INF/aegisj-raw.sha256";
    private static final String VERSIONED_ENTRY = "META-INF/versions/9/sample/Versioned.class";

    private static int checks;
    private static int failures;

    private GovernorTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-itemh-");
        System.out.println("[item-h] work = " + work);

        // The FORTRESS build below is bound to an out-of-band deployment secret:
        // the build fails closed without it and the artifact refuses to start without
        // it. The test acts like a deployment pipeline and hands the secret over.
        TestFixtures.installDeploymentSecret();

        directGovernorChecks();

        Path input = versionedFixture(work);
        Path outDir = Files.createDirectories(work.resolve("out"));

        // --- budget flip on the full pipeline -------------------------------
        Path zeroJar = outDir.resolve("budget0.jar");
        Path hundredJar = outDir.resolve("budget100.jar");
        Config zero = baseConfig(input, zeroJar);
        zero.controlFlow.maxSpeedOverheadPercent = 0;
        Config hundred = baseConfig(input, hundredJar);
        hundred.controlFlow.maxSpeedOverheadPercent = 100;
        boolean built = true;
        try {
            AegisJ.obfuscate(input, zeroJar, zero);
            AegisJ.obfuscate(input, hundredJar, hundred);
        } catch (Throwable t) {
            built = false;
            detail("budget-flip builds", t);
        }
        check("budget=0 and budget=100 builds complete", built);
        if (built) {
            byte[] w0 = entry(zeroJar, GOV_BYTES);
            byte[] w100 = entry(hundredJar, GOV_BYTES);
            check("governor workload bytes are present in both JARs", w0 != null && w100 != null);
            check("flipping maxSpeedOverheadPercent changes output bytes",
                    w0 != null && w100 != null && !Arrays.equals(w0, w100));
            String t0 = text(zeroJar, GOV_TEXT);
            String t100 = text(hundredJar, GOV_TEXT);
            check("budget=0 reports REJECT/ROLLBACK", t0 != null && t0.contains("decision=REJECT/ROLLBACK"));
            check("budget=100 reports ACCEPT", t100 != null && t100.contains("decision=ACCEPT"));
            check("both protected JARs keep the fixture license behaviour",
                    licenseOk(zeroJar) && licenseOk(hundredJar));
        }

        // strict build-failure path, end to end through JarWriter
        Path strictJar = outDir.resolve("strict.jar");
        Config strictCfg = baseConfig(input, strictJar);
        strictCfg.controlFlow.maxSpeedOverheadPercent = 0;
        System.setProperty("aegisj.governor.strict", "true");
        String strictBuildMessage = "";
        try {
            AegisJ.obfuscate(input, strictJar, strictCfg);
        } catch (Throwable t) {
            strictBuildMessage = String.valueOf(t.getMessage());
        } finally {
            System.clearProperty("aegisj.governor.strict");
        }
        check("strict governor fails the real build with a precise error",
                strictBuildMessage.contains("controlFlow.maxSpeedOverheadPercent=0"),
                strictBuildMessage);

        // --- integrity flag wiring ------------------------------------------
        Path flagsOn = outDir.resolve("flags-on.jar");
        Path flagsOff = outDir.resolve("flags-off.jar");
        Config on = baseConfig(input, flagsOn);
        on.integrity.jarSignatureChecks = true;
        on.integrity.jarSealing = true;
        on.integrity.rawByteChecksums = true;
        on.integrity.watchdogSampling = true;
        Config off = baseConfig(input, flagsOff);
        off.integrity.jarSignatureChecks = false;
        off.integrity.jarSealing = false;
        off.integrity.rawByteChecksums = false;
        off.integrity.watchdogSampling = false;
        boolean flagBuilds = true;
        try {
            AegisJ.obfuscate(input, flagsOn, on);
            AegisJ.obfuscate(input, flagsOff, off);
        } catch (Throwable t) {
            flagBuilds = false;
            detail("flag builds", t);
        }
        check("flag on/off builds complete", flagBuilds);
        if (flagBuilds) {
            flagChecks(flagsOn, flagsOff, input);
            signedJarCheck(work, flagsOn);
        }

        // --- decryptor names -------------------------------------------------
        Path nameA = outDir.resolve("names-a.jar");
        Path nameB = outDir.resolve("names-b.jar");
        Config cfgA = baseConfig(input, nameA);
        cfgA.constants.decryptorNames.addAll(List.of(
                "alphaS", "alphaSC", "alphaI", "alphaIC", "alphaJ", "alphaJC"));
        Config cfgB = baseConfig(input, nameB);
        cfgB.constants.decryptorNames.addAll(List.of(
                "betaS", "betaSC", "betaI", "betaIC", "betaJ", "betaJC"));
        boolean nameBuilds = true;
        try {
            AegisJ.obfuscate(input, nameA, cfgA);
            AegisJ.obfuscate(input, nameB, cfgB);
        } catch (Throwable t) {
            nameBuilds = false;
            detail("decryptor-name builds", t);
        }
        check("decryptor-name builds complete", nameBuilds);
        if (nameBuilds) decryptorNameChecks(nameA, nameB);

        // --- multi-release hardening ----------------------------------------
        Path mrInput = work.resolve("mr-input.jar");
        Files.copy(input, mrInput); // versionedFixture already contains META-INF/versions/9
        Path mrOut = outDir.resolve("mr-out.jar");
        Config mrCfg = baseConfig(mrInput, mrOut);
        mrCfg.packager.multiReleaseHardening = true;
        boolean mrBuilt = true;
        try {
            AegisJ.obfuscate(mrInput, mrOut, mrCfg);
        } catch (Throwable t) {
            mrBuilt = false;
            detail("multi-release build", t);
        }
        check("multi-release build completes", mrBuilt);
        if (mrBuilt) multiReleaseChecks(mrInput, mrOut);

        // --- packed (FORTRESS) multi-release payload -------------------------
        Path packedOut = outDir.resolve("mr-fortress.jar");
        Config packedCfg = baseConfig(mrInput, packedOut);
        packedCfg.profile = Profile.FORTRESS;
        packedCfg.applyProfile();
        packedCfg.constants.keyFromEnvironment = false;
        packedCfg.verify.enabled = false;
        packedCfg.verbose = false;
        boolean packedBuilt = true;
        try {
            AegisJ.obfuscate(mrInput, packedOut, packedCfg);
        } catch (Throwable t) {
            packedBuilt = false;
            detail("packed multi-release build", t);
        }
        check("FORTRESS packed multi-release build completes", packedBuilt);
        if (packedBuilt) packedMultiReleaseChecks(mrInput, packedOut);

        System.out.printf("%n[item-h] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // ---------------------------------------------------------------------
    // 1. governor
    // ---------------------------------------------------------------------

    private static void directGovernorChecks() throws Exception {
        ControlFlowGovernor.GovernanceResult zero = ControlFlowGovernor.evaluate(0);
        ControlFlowGovernor.GovernanceResult hundred = ControlFlowGovernor.evaluate(100);
        System.out.println("[item-h] governor budget=0   : " + zero);
        System.out.println("[item-h] governor budget=100 : " + hundred);

        check("governor captures baseline and governed timings",
                zero.baselineNs() > 0 && zero.governedNs() > 0
                        && hundred.baselineNs() > 0 && hundred.governedNs() > 0);
        check("governor measures a positive overhead", zero.overheadPercent() > 0);
        check("governor workload result is unchanged by CFO transforms",
                zero.workloadResult() == hundred.workloadResult());
        check("budget=0 rejects and rolls back to baseline bytes",
                !zero.accepted() && Arrays.equals(zero.selectedBytes(), zero.baselineBytes()));
        check("budget=100 accepts the CFO-transformed bytes",
                hundred.accepted() && Arrays.equals(hundred.selectedBytes(), hundred.governedBytes())
                        && !Arrays.equals(hundred.baselineBytes(), hundred.governedBytes()));

        boolean strictThrew = false;
        String strictMessage = "";
        try {
            ControlFlowGovernor.evaluate(0, true);
        } catch (AegisException e) {
            strictThrew = true;
            strictMessage = e.getMessage();
        }
        check("strict governor fails the build with a precise error",
                strictThrew && strictMessage.contains("maxSpeedOverheadPercent=0"));
    }

    // ---------------------------------------------------------------------
    // 2. integrity flags
    // ---------------------------------------------------------------------

    private static void flagChecks(Path onJar, Path offJar, Path input) throws Exception {
        Class<?> onI = integrity(onJar);
        Class<?> offI = integrity(offJar);
        check("jarSignatureChecks records signer/digest status",
                call(onI, "lastSignatureStatus").toString().startsWith("unsigned")
                        && call(onI, "lastSignatureStatus").toString().contains("digests=ok"));
        check("jarSignatureChecks=false records disabled",
                "disabled".equals(call(offI, "lastSignatureStatus")));
        check("verifyJarSignatures() returns a recorded result",
                call(onI, "verifyJarSignatures").toString().contains("unsigned"));

        String section = sealedSection(onJar);
        check("jarSealing writes Sealed: true in the package manifest section",
                section != null && section.toLowerCase().contains("sealed: true"),
                "section=" + section);
        check("jarSealing=false writes no sealing section",
                sealedSection(offJar) == null);
        check("jarSealing is enforced at runtime (Package.isSealed)",
                "sealed".equals(call(onI, "lastSealingStatus")));
        check("jarSealing=false is observable at runtime",
                "unsealed".equals(call(offI, "lastSealingStatus")));

        check("rawByteChecksums stores raw entry digests", entry(onJar, RAW_DIGESTS) != null
                && text(onJar, RAW_DIGESTS).contains("META-INF/MANIFEST.MF"));
        check("rawByteChecksums verifies the unmodified JAR",
                Boolean.TRUE.equals(call(onI, "verifyRawBytes")));
        check("rawByteChecksums=false stores no digest registry",
                entry(offJar, RAW_DIGESTS) == null);
        check("rawByteChecksums=false is observable at runtime",
                "disabled".equals(call(offI, "lastRawByteStatus")));

        Path tampered = onJar.getParent().resolve("tampered.jar");
        byte[] bad = tamperEntry(onJar, "aegisj-canary.txt");
        if (bad != null) {
            Files.write(tampered, bad);
            try {
                Class<?> tI = integrity(tampered);
                check("rawByteChecksums detects a changed JAR entry",
                        Boolean.FALSE.equals(call(tI, "verifyRawBytes")));
            } catch (Throwable t) {
                detail("tampered raw-byte verification", t);
                check("rawByteChecksums detects a changed JAR entry", false);
            }
        } else {
            check("rawByteChecksums detects a changed JAR entry", false);
        }

        check("watchdogSampling injects the 1-in-32 interval",
                Integer.valueOf(32).equals(call(onI, "watchdogInterval")));
        check("watchdogSampling=false injects interval 0",
                Integer.valueOf(0).equals(call(offI, "watchdogInterval")));
        Method onWatchdog = onI.getMethod("watchdog");
        Method offWatchdog = offI.getMethod("watchdog");
        for (int i = 0; i < 64; i++) {
            onWatchdog.invoke(null);
            offWatchdog.invoke(null);
        }
        long onChecks = ((Number) call(onI, "watchdogChecks")).longValue();
        long offChecks = ((Number) call(offI, "watchdogChecks")).longValue();
        check("changing the injected interval changes runtime behaviour",
                onChecks == 3 && offChecks == 0,
                "on=" + onChecks + " off=" + offChecks);
    }

    private static void signedJarCheck(Path work, Path jar) throws Exception {
        Path ks = work.resolve("itemh.p12");
        Path signed = work.resolve("signed.jar");
        Files.copy(jar, signed);
        String bin = Path.of(System.getProperty("java.home"), "bin").toString();
        String password = "changeit";
        Process keytool = new ProcessBuilder(
                bin + "\\keytool.exe", "-genkeypair", "-alias", "itemh", "-keyalg", "RSA",
                "-keysize", "2048", "-validity", "365",
                "-dname", "CN=AegisJ ITEM H, O=Test", "-keystore", ks.toString(),
                "-storetype", "PKCS12", "-storepass", password, "-keypass", password,
                "-noprompt")
                .redirectErrorStream(true).start();
        String keytoolOut = new String(keytool.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int keytoolExit = keytool.waitFor();
        if (keytoolExit != 0) {
            detail("keytool -genkeypair", new IllegalStateException(keytoolOut));
            check("jarSignatureChecks sees a real signed JAR", false);
            return;
        }
        Process jarsigner = new ProcessBuilder(
                bin + "\\jarsigner.exe", "-keystore", ks.toString(), "-storepass", password,
                signed.toString(), "itemh")
                .redirectErrorStream(true).start();
        String signerOut = new String(jarsigner.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        int signerExit = jarsigner.waitFor();
        if (signerExit != 0) {
            detail("jarsigner", new IllegalStateException(signerOut));
            check("jarSignatureChecks sees a real signed JAR", false);
            return;
        }
        try {
            Class<?> signedI = integrity(signed);
            String status = call(signedI, "verifyJarSignatures").toString();
            check("jarSignatureChecks sees a real signed JAR", status.startsWith("signed:"),
                    status);
        } catch (Throwable t) {
            detail("signed JAR verification", t);
            check("jarSignatureChecks sees a real signed JAR", false);
        }
    }

    // ---------------------------------------------------------------------
    // 3. decryptor names
    // ---------------------------------------------------------------------

    private static void decryptorNameChecks(Path jarA, Path jarB) throws Exception {
        ClassNode rtA = classEntry(jarA, "com/aegisj/rt/AegisRuntime.class");
        ClassNode rtB = classEntry(jarB, "com/aegisj/rt/AegisRuntime.class");
        check("AegisRuntime carries the configured decryptor aliases (A)",
                hasMethod(rtA, "alphaS", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;")
                        && hasMethod(rtA, "alphaJC",
                                "(JLjava/lang/String;Ljava/lang/String;Ljava/lang/Object;)J"));
        check("AegisRuntime carries the configured decryptor aliases (B)",
                hasMethod(rtB, "betaS", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;")
                        && hasMethod(rtB, "betaJC",
                                "(JLjava/lang/String;Ljava/lang/String;Ljava/lang/Object;)J"));
        check("flipped decryptor names change the runtime bytecode",
                !Arrays.equals(entry(jarA, "com/aegisj/rt/AegisRuntime.class"),
                        entry(jarB, "com/aegisj/rt/AegisRuntime.class")));

        try (java.net.URLClassLoader loader = loader(jarA)) {
            Class<?> runtime = loader.loadClass("com.aegisj.rt.AegisRuntime");
            String token = CipherKit.encryptString("alias-plaintext", PROTECTION_SEED,
                    "sample/Sample", CipherKit.TIER_STRONG);
            Object value = runtime.getMethod("alphaS", String.class, String.class)
                    .invoke(null, token, "sample/Sample");
            check("renamed decryptor still decrypts at runtime", "alias-plaintext".equals(value));
        } catch (Throwable t) {
            detail("renamed decryptor invocation", t);
            check("renamed decryptor still decrypts at runtime", false);
        }
    }

    // ---------------------------------------------------------------------
    // 4. multi-release
    // ---------------------------------------------------------------------

    private static void multiReleaseChecks(Path input, Path output) throws Exception {
        byte[] original = entry(input, VERSIONED_ENTRY);
        // The protected package is neutralized, so the versioned class is found by the
        // version directory and not by its original package name.
        String versionedEntry = uniqueEntry(output, "META-INF/versions/9/");
        byte[] rewritten = versionedEntry == null ? null : entry(output, versionedEntry);
        check("versioned class survives the protected JAR", rewritten != null);
        check("versioned class bytes differ from the input (not copied verbatim)",
                original != null && rewritten != null && !Arrays.equals(original, rewritten));
        if (rewritten == null) return;
        try (java.net.URLClassLoader parent = loader(output)) {
            ClassNode node = new ClassNode();
            new ClassReader(rewritten).accept(node, 0);
            String binaryName = node.name.replace('/', '.');
            String payloadMethod = node.methods.stream()
                    .filter(m -> "()Ljava/lang/String;".equals(m.desc))
                    .map(m -> m.name).findFirst().orElseThrow();
            Class<?> versioned = new ClassLoader(parent) {
                Class<?> define(byte[] bytes) {
                    return defineClass(binaryName, bytes, 0, bytes.length);
                }
            }.define(rewritten);
            Object value = versioned.getMethod(payloadMethod).invoke(null);
            check("hardened versioned class is functional", "versioned-9".equals(value));
        } catch (Throwable t) {
            detail("hardened versioned class execution", t);
            check("hardened versioned class is functional", false);
        }
    }

    // =====================================================================
    // 4b. packed multi-release payload
    // =====================================================================

    private static void packedMultiReleaseChecks(Path input, Path output) throws Exception {
        // The packed payload is content-addressed and lives in the neutral payload
        // namespace: <root>/<word>/mr/9/<2 hex>/<38 hex>.class.
        String packed = uniqueEntry(output, "/mr/9/");
        byte[] token = packed == null ? null : entry(output, packed);
        check("FORTRESS stores an encrypted versioned payload", token != null);
        if (token == null) return;
        byte[] plain = AegisClassLoader.decryptToken(token, PROTECTION_SEED, "app");
        ClassNode cn = new ClassNode();
        new ClassReader(plain).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        String runtimeOwner = findRuntimeClass(output, "realJvm", "()Z");
        boolean hasDecryptorCall = runtimeOwner != null && cn.methods.stream().anyMatch(m ->
                m.instructions.toArray().length > 0
                        && Arrays.stream(m.instructions.toArray())
                                .anyMatch(i -> i instanceof org.objectweb.asm.tree.MethodInsnNode
                                        && runtimeOwner.equals(
                                                ((org.objectweb.asm.tree.MethodInsnNode) i).owner)));
        boolean plainLiteralGone = cn.methods.stream().noneMatch(m ->
                Arrays.stream(m.instructions.toArray())
                        .anyMatch(i -> i instanceof org.objectweb.asm.tree.LdcInsnNode
                                && "versioned-9".equals(
                                        ((org.objectweb.asm.tree.LdcInsnNode) i).cst)));
        check("packed versioned class was parsed and hardened before re-encryption",
                hasDecryptorCall && plainLiteralGone);

        try (java.net.URLClassLoader parent = loader(output)) {
            String loaderName = findRuntimeClass(output, "findClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;");
            if (loaderName == null) throw new IllegalStateException("missing packaged class loader");
            Class<?> loaderType = parent.loadClass(loaderName.replace('/', '.'));
            ClassLoader customLoader = (ClassLoader) loaderType
                    .getConstructor(ClassLoader.class, long.class, String.class)
                    .newInstance(parent, PROTECTION_SEED, "app");
            Class<?> versioned = customLoader.loadClass(cn.name.replace('/', '.'));
            String payloadMethod = cn.methods.stream()
                    .filter(m -> "()Ljava/lang/String;".equals(m.desc))
                    .map(m -> m.name).findFirst().orElseThrow();
            Object value = versioned.getMethod(payloadMethod).invoke(null);
            check("packaged loader selects the hardened Java 9 variant", "versioned-9".equals(value));
        } catch (Throwable t) {
            detail("packaged multi-release class execution", t);
            check("packaged loader selects the hardened Java 9 variant", false);
        }

        try (java.net.URLClassLoader parent = loader(output)) {
            String integrityName = findRuntimeClass(output, "verifyRawBytes", "()Z");
            if (integrityName == null) throw new IllegalStateException("missing integrity runtime");
            Class<?> integrity = parent.loadClass(integrityName.replace('/', '.'));
            check("structure-hidden rawByteChecksums verifies exact JAR entries",
                    Boolean.TRUE.equals(call(integrity, "verifyRawBytes"))
                            && "ok".equals(call(integrity, "lastRawByteStatus")));
        } catch (Throwable t) {
            detail("structure-hidden raw-byte verification", t);
            check("structure-hidden rawByteChecksums verifies exact JAR entries", false);
        }
    }

    // ---------------------------------------------------------------------
    // helpers
    // ---------------------------------------------------------------------

    private static Config baseConfig(Path input, Path output) {
        Config c = new Config();
        c.seed = BUILD_SEED;
        c.protectionSeed = PROTECTION_SEED;
        c.input = input;
        c.output = output;
        c.verbose = false;
        c.mappingFile = output.resolveSibling(output.getFileName() + ".mapping.txt");
        c.canaryFile = output.resolveSibling(output.getFileName() + ".canary.txt");
        c.verify.enabled = false;
        c.bait.lureCount = 0;
        c.integrity.responsePolicy = Config.ResponsePolicy.SILENT_WRONG;
        return c;
    }

    /** Fixture with a base class plus a multi-release versioned copy. */
    private static Path versionedFixture(Path work) throws IOException {
        Path src = Files.createDirectories(work.resolve("fixture-src/sample"));
        Path baseClasses = Files.createDirectories(work.resolve("fixture-base"));
        Path versionClasses = Files.createDirectories(work.resolve("fixture-v9"));
        String baseMain = """
                package sample;
                public final class Main {
                    public static void main(String[] args) {
                        System.out.println("hello " + new Versioned().payload());
                    }
                }
                """;
        String baseVersioned = """
                package sample;
                public class Versioned {
                    public static String payload() { return "base"; }
                    public static boolean checkLicense(String key) {
                        return "AEGISJ-LICENSE-OK".equals(key);
                    }
                }
                """;
        String v9Versioned = """
                package sample;
                public class Versioned {
                    public static String payload() { return "versioned-9"; }
                    public static boolean checkLicense(String key) {
                        return "AEGISJ-LICENSE-OK".equals(key);
                    }
                }
                """;
        Files.writeString(src.resolve("Main.java"), baseMain, StandardCharsets.UTF_8);
        Files.writeString(src.resolve("Versioned.java"), baseVersioned, StandardCharsets.UTF_8);
        compile(baseClasses, src.resolve("Main.java"), src.resolve("Versioned.java"));
        Files.writeString(src.resolve("Versioned.java"), v9Versioned, StandardCharsets.UTF_8);
        compile(versionClasses, src.resolve("Versioned.java"));

        Path jar = work.resolve("fixture/sample.jar");
        Files.createDirectories(jar.getParent());
        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        mf.getMainAttributes().put(Attributes.Name.MAIN_CLASS, "sample.Main");
        mf.getMainAttributes().putValue("Multi-Release", "true");
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar), mf)) {
            writeClass(out, baseClasses.resolve("sample/Main.class"), "sample/Main.class");
            writeClass(out, baseClasses.resolve("sample/Versioned.class"), "sample/Versioned.class");
            writeClass(out, versionClasses.resolve("sample/Versioned.class"), VERSIONED_ENTRY);
        }
        return jar;
    }

    private static void compile(Path out, Path... sources) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IllegalStateException("A JDK is required for GovernorTest");
        Files.createDirectories(out);
        List<String> args = new ArrayList<>(List.of("--release", "21", "-d", out.toString()));
        for (Path s : sources) args.add(s.toString());
        int result = compiler.run(null, null, null, args.toArray(new String[0]));
        if (result != 0) throw new IllegalStateException("fixture compilation failed: " + result);
    }

    private static void writeClass(JarOutputStream out, Path file, String entry) throws IOException {
        out.putNextEntry(new JarEntry(entry));
        out.write(Files.readAllBytes(file));
        out.closeEntry();
    }

    private static java.net.URLClassLoader loader(Path jar) throws Exception {
        return new java.net.URLClassLoader(new java.net.URL[]{jar.toUri().toURL()}, null);
    }

    /** The returned class keeps its URLClassLoader alive for lazily resolved helpers. */
    private static Class<?> integrity(Path jar) throws Exception {
        return loader(jar).loadClass("com.aegisj.rt.AegisIntegrity");
    }

    private static Object call(Class<?> cls, String method) throws Exception {
        return cls.getMethod(method).invoke(null);
    }

    private static boolean licenseOk(Path jar) throws Exception {
        // The protected package is neutralized, so the versioned class is found by the
        // version directory and not by its original package name.
        String versionedEntry = uniqueEntry(jar, "META-INF/versions/9/");
        if (versionedEntry == null) return false;
        byte[] bytes = entry(jar, versionedEntry);
        if (bytes == null) return false;
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, 0);
        String licenseMethod = node.methods.stream()
                .filter(m -> "(Ljava/lang/String;)Z".equals(m.desc))
                .map(m -> m.name).findFirst().orElse(null);
        if (licenseMethod == null) return false;
        try (java.net.URLClassLoader loader = loader(jar)) {
            Class<?> versioned = loader.loadClass(node.name.replace('/', '.'));
            java.lang.reflect.Method method = versioned.getMethod(licenseMethod, String.class);
            return Boolean.TRUE.equals(method.invoke(null, "AEGISJ-LICENSE-OK"))
                    && Boolean.FALSE.equals(method.invoke(null, "WRONG"));
        }
    }

    private static String uniqueEntry(Path jar, String marker) throws IOException {
        String found = null;
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!entry.isDirectory() && name.endsWith(".class") && name.contains(marker)) {
                    if (found != null) return null;
                    found = name;
                }
            }
        }
        return found;
    }

    /**
     * The internal name of the protector runtime class that declares the given method.
     *
     * <p>The protector's class names are neutralized (P13), so a runtime class is found by
     * the method it declares and not by its simple name. The method names used here do not
     * start with {@code aegisj}, so they survive the structure hiding unchanged, and their
     * signatures are unique inside the runtime package.</p>
     *
     * @param methodName the method the class must declare
     * @param desc       the method descriptor, e.g. {@code ()Z}
     * @return the internal name of the class, or {@code null}
     */
    private static String findRuntimeClass(Path jar, String methodName, String desc)
            throws IOException {
        for (Map.Entry<String, ClassNode> e : realClasses(jar).entrySet()) {
            for (MethodNode m : e.getValue().methods) {
                if (m.name.equals(methodName) && m.desc.equals(desc)) return e.getKey();
            }
        }
        return null;
    }

    /** Every real class in the JAR, keyed by its internal name. */
    private static Map<String, ClassNode> realClasses(Path jar) throws IOException {
        Map<String, ClassNode> out = new LinkedHashMap<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                byte[] bytes;
                try (InputStream in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (!isClassFile(bytes)) continue;
                ClassNode node = new ClassNode();
                new ClassReader(bytes).accept(node, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                out.put(node.name, node);
            }
        }
        return out;
    }

    private static boolean isClassFile(byte[] bytes) {
        return bytes.length >= 4
                && (bytes[0] & 0xff) == 0xca
                && (bytes[1] & 0xff) == 0xfe
                && (bytes[2] & 0xff) == 0xba
                && (bytes[3] & 0xff) == 0xbe;
    }

    private static byte[] entry(Path jar, String name) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            JarEntry e = file.getJarEntry(name);
            if (e == null) return null;
            try (InputStream in = file.getInputStream(e)) {
                return in.readAllBytes();
            }
        }
    }

    private static String text(Path jar, String name) throws IOException {
        byte[] bytes = entry(jar, name);
        return bytes == null ? null : new String(bytes, StandardCharsets.UTF_8);
    }

    private static ClassNode classEntry(Path jar, String name) throws IOException {
        byte[] bytes = entry(jar, name);
        if (bytes == null) return null;
        ClassNode cn = new ClassNode();
        new ClassReader(bytes).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return cn;
    }

    private static boolean hasMethod(ClassNode cn, String name, String desc) {
        if (cn == null) return false;
        return cn.methods.stream().anyMatch(m -> name.equals(m.name) && desc.equals(m.desc));
    }

    /**
     * The named manifest section that carries {@code Sealed: true}, rendered as text.
     *
     * <p>The sealing section is named after the protected package, and the protected
     * package is neutralized, so the section is found by its sealing marker and not by
     * its name. Returns {@code null} when the JAR carries no sealing section at all.</p>
     */
    private static String sealedSection(Path jar) throws IOException {
        try (JarFile file = new JarFile(jar.toFile())) {
            Manifest manifest = file.getManifest();
            if (manifest == null) return null;
            for (Map.Entry<String, Attributes> e : manifest.getEntries().entrySet()) {
                if (!"true".equalsIgnoreCase(e.getValue().getValue(Attributes.Name.SEALED))) continue;
                StringBuilder sb = new StringBuilder();
                sb.append(e.getKey()).append('\n');
                e.getValue().forEach((k, v) -> sb.append(k).append(": ").append(v).append('\n'));
                return sb.toString();
            }
        }
        return null;
    }

    /** Rewrite the JAR with one resource byte flipped; the ZIP stays structurally valid. */
    private static byte[] tamperEntry(Path jar, String target) throws IOException {
        Path copy = jar.getParent().resolve("tampered-src.jar");
        boolean found = false;
        try (JarFile in = new JarFile(jar.toFile());
             JarOutputStream out = new JarOutputStream(Files.newOutputStream(copy))) {
            Enumeration<JarEntry> entries = in.entries();
            while (entries.hasMoreElements()) {
                JarEntry source = entries.nextElement();
                byte[] bytes;
                try (InputStream stream = in.getInputStream(source)) {
                    bytes = stream.readAllBytes();
                }
                if (source.getName().equals(target) && bytes.length > 0) {
                    bytes[0] ^= 0x5A;
                    found = true;
                }
                out.putNextEntry(new JarEntry(source.getName()));
                out.write(bytes);
                out.closeEntry();
            }
        }
        return found ? Files.readAllBytes(copy) : null;
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[item-h] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private static void detail(String description, Throwable t) {
        System.out.println("[item-h] caused by: " + description + " -> " + t);
        StackTraceElement[] trace = t.getStackTrace();
        for (int i = 0; i < Math.min(5, trace.length); i++) {
            System.out.println("[item-h]   at " + trace[i]);
        }
    }

    private static void fail(String description, Throwable t) {
        detail(description, t);
        check(description, false);
    }
}
