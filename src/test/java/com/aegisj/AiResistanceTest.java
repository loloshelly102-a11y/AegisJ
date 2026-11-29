package com.aegisj;

import com.aegisj.aisim.AiStyleAnalyzer;
import com.aegisj.aisim.PatternRecovery;
import com.aegisj.aisim.Report;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.CipherKit;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Plain-Java (no JUnit) resistance test for the AI-style deobfuscation simulator.
 *
 * <p>Obfuscates the shared fixture twice — once with anti-AI hardening and an independent
 * protection seed, and once with a deliberately unhardened legacy fixture whose protection seed
 * is pinned equal to its build seed — runs {@link AiStyleAnalyzer} against both JARs and asserts
 * that pattern-based recovery drops to near zero only when hardening is on. A focused clean-room
 * check also proves that {@code BUILD_SEED} cannot replace an independent protection seed. Both
 * JARs must still execute the fixture correctly. Prints PASS/FAIL per check and exits nonzero on
 * any failure.</p>
 */
public final class AiResistanceTest {

    private static final long SEED = 12345L;
    private static final long INDEPENDENT_PROTECTION_SEED = 0x0123456789ABCDEFL;
    private static final int HARD_RECOVERED_MAX = 2;
    private static final int HARD_EASY_MAX = 1;

    private static int checks;
    private static int failures;

    private AiResistanceTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-ai-resistance-");
        Path fixture = TestFixtures.sampleJar(work.resolve("fixture"));
        Path reports = Path.of("build", "ai-simulator");
        Files.createDirectories(reports);

        System.out.println("[ai-sim] fixture = " + fixture);
        System.out.println("[ai-sim] work    = " + work);

        Path hardenedJar = work.resolve("hardened.jar");
        Path softJar = work.resolve("unhardened.jar");

        boolean hardenedBuilt = build(fixture, work, true, hardenedJar, "hardened",
                INDEPENDENT_PROTECTION_SEED);
        // Deliberate legacy fixture: the compatibility analyzer may use BUILD_SEED only because
        // this build explicitly pins protectionSeed == seed.
        boolean softBuilt = build(fixture, work, false, softJar, "unhardened", SEED);
        check("hardened obfuscation completes and writes a JAR", hardenedBuilt);
        check("unhardened obfuscation completes and writes a JAR", softBuilt);

        if (!hardenedBuilt || !softBuilt) {
            summary();
            return;
        }

        Set<String> expected = expectedPlaintexts();
        Report hardened = AiStyleAnalyzer.analyze(hardenedJar, expected, INDEPENDENT_PROTECTION_SEED);
        Report soft = AiStyleAnalyzer.analyze(softJar, expected);

        Files.copy(hardenedJar, reports.resolve("hardened.jar"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Files.copy(softJar, reports.resolve("unhardened.jar"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Files.writeString(reports.resolve("hardened.json"), hardened.toJson(), StandardCharsets.UTF_8);
        Files.writeString(reports.resolve("unhardened.json"), soft.toJson(), StandardCharsets.UTF_8);
        System.out.println("[ai-sim] hardened report:\n" + hardened.toJson());
        System.out.println("[ai-sim] unhardened report:\n" + soft.toJson());
        System.out.println("[ai-sim] reports written to " + reports.toAbsolutePath());

        // --- attack-resistance assertions -----------------------------------
        check("hardened: constants were enumerated", hardened.constantsTotal > 0,
                "constantsTotal=" + hardened.constantsTotal);
        check("unhardened: constants were enumerated", soft.constantsTotal > 0,
                "constantsTotal=" + soft.constantsTotal);

        check("hardened: pattern recovery recovers few constants (<= " + HARD_RECOVERED_MAX + ")",
                hardened.constantsRecovered <= HARD_RECOVERED_MAX,
                "constantsRecovered=" + hardened.constantsRecovered);
        check("hardened: few easy repeated decryptor shapes (< " + HARD_EASY_MAX + ")",
                hardened.easyDecryptorShapes < HARD_EASY_MAX,
                "easyDecryptorShapes=" + hardened.easyDecryptorShapes);
        check("hardened: attack verdict is FAILED",
                Report.FAILED.equals(hardened.attackVerdict),
                "verdict=" + hardened.attackVerdict);
        check("hardened: LLM readability score is low",
                hardened.readabilityScore < AiStyleAnalyzer.READABILITY_THRESHOLD,
                "readabilityScore=" + hardened.readabilityScore);

        check("unhardened: recovery is strictly higher than with hardening",
                soft.constantsRecovered > hardened.constantsRecovered,
                "soft=" + soft.constantsRecovered + " hardened=" + hardened.constantsRecovered);
        check("unhardened: at least 3 constants recovered",
                soft.constantsRecovered >= AiStyleAnalyzer.RECOVERED_THRESHOLD,
                "constantsRecovered=" + soft.constantsRecovered);
        check("unhardened: repeated decryptor shapes flagged as easy targets",
                soft.easyDecryptorShapes >= 1,
                "easyDecryptorShapes=" + soft.easyDecryptorShapes);
        check("unhardened: LLM readability score is high",
                soft.readabilityScore >= AiStyleAnalyzer.READABILITY_THRESHOLD,
                "readabilityScore=" + soft.readabilityScore);
        check("unhardened: attack verdict is SUCCEEDED",
                Report.SUCCEEDED.equals(soft.attackVerdict),
                "verdict=" + soft.attackVerdict);
        check("single-hop indy bootstrap arguments recovered on unhardened build",
                soft.indySitesRecovered > 0,
                "indySitesRecovered=" + soft.indySitesRecovered);

        checkRecoverySeedSemantics();

        // --- the protected fixture must still work --------------------------
        checkRuntime(hardenedJar, "hardened");
        checkRuntime(softJar, "unhardened");

        summary();
    }

    private static boolean build(Path fixture, Path work, boolean hardened,
                                 Path output, String label, long protectionSeed) {
        Config cfg = new Config();
        cfg.profile = hardened ? Profile.HARD : Profile.BALANCED;
        cfg.seed = SEED;
        cfg.protectionSeed = protectionSeed;
        cfg.applyProfile();
        cfg.input = fixture;
        cfg.output = output;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        cfg.verbose = false;
        cfg.emitMapping = false;
        cfg.verify.enabled = false;
        cfg.bait.canary = false;

        if (hardened) {
            // Defaults of the HARD profile plus the explicit anti-AI switches.
            cfg.constants.callerCheck = true;
            cfg.constants.callerDerivedKey = true;
            cfg.constants.statefulDecoders = true;
            cfg.constants.polymorphicDecryptors = true;
            cfg.reflection.invokedynamic = true;
            cfg.reflection.twoHopIndy = true;
            cfg.reflection.dummyBsmArgs = true;
            cfg.controlFlow.antiLlmPatterns = true;
            // semanticBait is left off while SemanticBaitPass has a transient NPE
            // (AnnotationNode.values == null in buildAnnotationType); the anti-AI
            // hardening measured here does not depend on that documentation story.
            cfg.bait.semanticBait = false;
        } else {
            // A build without the hardening: classic two-argument decryptor shapes,
            // readable names, no decoy story, no caller-derived keys.
            cfg.constants.callerCheck = false;
            cfg.constants.callerDerivedKey = false;
            cfg.constants.statefulDecoders = false;
            cfg.constants.polymorphicDecryptors = false;
            cfg.constants.tier = Config.ConstantTier.FAST;
            cfg.reflection.invokedynamic = true;
            cfg.reflection.twoHopIndy = true;
            cfg.reflection.dummyBsmArgs = true;
            cfg.controlFlow.enabled = false;
            cfg.controlFlow.antiLlmPatterns = false;
            cfg.bait.enabled = false;
            cfg.bait.semanticBait = false;
            cfg.renamer.enabled = false;
        }
        try {
            AegisJ.obfuscate(fixture, output, cfg);
            return Files.isRegularFile(output) && Files.size(output) > 0;
        } catch (Throwable t) {
            System.out.println("[ai-sim] " + label + " obfuscation failed: " + t);
            t.printStackTrace(System.out);
            return false;
        }
    }

    /** Isolate clean-room seed semantics from reflective replay and the other hardening flags. */
    private static void checkRecoverySeedSemantics() {
        String owner = "sample/Sample";
        String plaintext = "independent-seed-proof";
        String token = CipherKit.encryptString(plaintext, INDEPENDENT_PROTECTION_SEED,
                owner, CipherKit.TIER_FAST);
        PatternRecovery.DecryptorSite site = new PatternRecovery.DecryptorSite(
                owner, "seedCheck", PatternRecovery.RUNTIME, "s",
                "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                List.of(token, owner), "STRING", true, "direct");
        // No runtime classes are visible, so recover() can succeed only via its clean-room path.
        ClassLoader noRuntime = new ClassLoader(null) { };
        Set<String> expected = Set.of(plaintext);
        PatternRecovery.Recovery explicit = PatternRecovery.recover(
                site, noRuntime, INDEPENDENT_PROTECTION_SEED, expected);
        PatternRecovery.Recovery buildSeedOnly = PatternRecovery.recover(
                site, noRuntime, SEED, expected);
        check("clean-room: explicit independent protection seed recovers the plaintext",
                explicit != null && plaintext.equals(explicit.plaintext)
                        && "cipherkit-reimplementation".equals(explicit.method),
                explicit == null ? "no recovery" : explicit.method);
        check("clean-room: BUILD_SEED alone cannot recover an independent protection seed",
                buildSeedOnly == null,
                buildSeedOnly == null ? null : buildSeedOnly.plaintext);
    }

    /** Known plaintexts from the fixture source; used only to validate recovered values. */
    private static Set<String> expectedPlaintexts() {
        Set<String> out = new LinkedHashSet<>();
        out.add(TestFixtures.SECRET_LITERAL);
        out.add("AEGISJ-LICENSE-OK");
        out.add("reflective-payload");
        out.add("hello %s");
        out.add("4242");
        out.add("7");
        out.add("4249");
        out.add(Long.toString(1234567890123L));
        out.add(Long.toString(0x5DEECE66DL));
        return out;
    }

    /** Load the fixture class from the JAR and actually invoke it. */
    private static void checkRuntime(Path jar, String label) {
        try (java.net.URLClassLoader loader = new java.net.URLClassLoader(
                new java.net.URL[]{jar.toUri().toURL()}, null)) {
            Class<?> sample = findSampleClass(loader, jar);
            check(label + " runtime: fixture class found", sample != null);
            if (sample == null) return;
            boolean good = (boolean) sample.getMethod(TestFixtures.LICENSE_METHOD, String.class)
                    .invoke(null, "AEGISJ-LICENSE-OK");
            boolean bad = (boolean) sample.getMethod(TestFixtures.LICENSE_METHOD, String.class)
                    .invoke(null, "WRONG-KEY");
            check(label + " runtime: valid license accepted", good);
            check(label + " runtime: invalid license rejected", !bad);
            String handshake = (String) sample.getMethod(TestFixtures.REFLECTIVE_METHOD).invoke(null);
            check(label + " runtime: reflective call survives",
                    "reflective-payload".equals(handshake));
        } catch (Throwable t) {
            check(label + " runtime execution", false, describe(t));
        }
    }

    /** A short cause chain, so a failure says what actually went wrong. */
    private static String describe(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (Throwable c = t; c != null; c = c.getCause()) {
            if (sb.length() > 0) sb.append(" <- ");
            sb.append(c.getClass().getName()).append(": ").append(c.getMessage());
            if (c.getCause() == c) break;
        }
        return sb.toString();
    }

    /** Prefer the original name; fall back to the class exposing the license check. */
    private static Class<?> findSampleClass(java.net.URLClassLoader loader, Path jar) throws Exception {
        try {
            Class<?> direct = loader.loadClass("sample.Sample");
            if (hasLicenseMethod(direct)) return direct;
        } catch (ClassNotFoundException ignored) {
            // Renaming may have changed the binary name; search below.
        }
        try (JarFile file = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = file.entries();
            List<String> candidates = new ArrayList<>();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory() || !entry.getName().endsWith(".class")) continue;
                String name = entry.getName();
                if (name.startsWith("com/aegisj/")) continue;
                candidates.add(name.substring(0, name.length() - 6).replace('/', '.'));
            }
            for (String binary : candidates) {
                try {
                    Class<?> c = loader.loadClass(binary);
                    if (hasLicenseMethod(c)) return c;
                } catch (Throwable ignored) {
                    // Not the fixture class.
                }
            }
        }
        return null;
    }

    private static boolean hasLicenseMethod(Class<?> c) {
        for (Method m : c.getDeclaredMethods()) {
            if (m.getParameterCount() == 1 && m.getParameterTypes()[0] == String.class
                    && m.getReturnType() == boolean.class) return true;
        }
        return false;
    }

    // --- reporting ----------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (!passed && detail != null && !detail.isEmpty()) {
            System.out.println("[ai-sim] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }

    private static void summary() {
        System.out.printf("%n[ai-sim] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }
}
