package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.CipherKit;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Proof that the deployment-secret binding really binds the artifact.
 *
 * <p>Four things are proven here, all at the artifact level rather than by inspection:</p>
 * <ol>
 *   <li>the secret is absent while the binding is off;</li>
 *   <li>the system property wins over the environment variable;</li>
 *   <li>the key derivation runs at least 512 rounds;</li>
 *   <li>an artifact built with the binding refuses to start without the secret and runs
 *       normally with it - and the secret itself never appears in the artifact.</li>
 * </ol>
 */
public final class PayloadSecretBindingTest {

    private static final String SECRET = "deployment-secret-4f21c8e0";
    private static final String ENV_SECRET = "environment-secret-9911aa";

    private static int checks;
    private static int failures;

    private PayloadSecretBindingTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-secret-");
        Path input = TestFixtures.richJar(work.resolve("fixture"));

        // ---- (1) the binding is off by default -------------------------------
        CipherKit.configureBuildModes(false, true, true, true, false);
        check("the payload secret is absent while the binding is off",
                CipherKit.payloadSecret() == null);
        check("the binding flag is off",
                !CipherKit.isPayloadSecretBinding());

        // ---- (2) the KDF is slow enough --------------------------------------
        check("the key derivation runs at least 512 rounds",
                AegisClassLoader.KDF_ROUNDS >= 512,
                "rounds=" + AegisClassLoader.KDF_ROUNDS);

        // ---- (3) the resolution order ----------------------------------------
        ProbeResult envOnly = probe(work, null, ENV_SECRET);
        check("the environment variable supplies the material",
                envOnly.material.equals(ENV_SECRET), "material=" + envOnly.material);
        check("the environment variable supplies a secret",
                !envOnly.secret.equals("none"), "secret=" + envOnly.secret);

        ProbeResult propOnly = probe(work, SECRET, null);
        check("the system property supplies the material",
                propOnly.material.equals(SECRET), "material=" + propOnly.material);

        ProbeResult both = probe(work, SECRET, ENV_SECRET);
        check("the system property wins over the environment variable",
                both.material.equals(SECRET), "material=" + both.material);
        check("the winning material drives the secret",
                both.secret.equals(propOnly.secret),
                "sysprop=" + propOnly.secret + " env=" + envOnly.secret);

        ProbeResult unbound = probeUnbound(work, SECRET, ENV_SECRET);
        check("no secret is derived while the binding is off",
                unbound.secret.equals("none"), "secret=" + unbound.secret);

        // ---- (4) the build refuses to produce an unbound artifact ------------
        String previous = System.getProperty(CipherKit.ENV_PROPERTY);
        System.clearProperty(CipherKit.ENV_PROPERTY);
        try {
            AegisException refusal = buildExpectingFailure(work, input, "no-secret", true);
            check("the build refuses to publish an artifact nobody can decrypt",
                    refusal != null,
                    "message=" + (refusal == null ? "none" : refusal.getMessage()));
            check("the refusal names the missing secret",
                    refusal != null && refusal.getMessage().contains("deployment secret"),
                    "message=" + (refusal == null ? "none" : refusal.getMessage()));
        } finally {
            if (previous != null) System.setProperty(CipherKit.ENV_PROPERTY, previous);
        }

        // ---- (5) the bound artifact ------------------------------------------
        System.setProperty(CipherKit.ENV_PROPERTY, SECRET);
        Path bound = build(work, input, "bound", true);
        check("the bound artifact was produced", Files.exists(bound));

        boolean leaked = containsSecret(bound, SECRET);
        check("the artifact does not contain the deployment secret", !leaked);

        // The artifact must refuse to run without the secret.
        ProcessResult without = runJar(bound, null);
        check("the bound artifact refuses to run without the secret",
                without.exit != 0, "exit=" + without.exit);
        check("the refusal is neutral (no stage or secret detail)",
                without.output.contains("Unable to start.")
                        && !containsAny(without.output, "deployment", "secret", "integrity",
                                "environment", "com.aegisj", "AegisJ"),
                without.output);

        // ... and must run normally with it.
        ProcessResult with = runJar(bound, SECRET);
        check("the bound artifact runs with the secret", with.exit == 0, with.output);
        check("the bound artifact prints the expected line",
                with.output.contains(TestFixtures.RICH_EXPECTED), with.output);

        // A wrong secret must fail as well.
        ProcessResult wrong = runJar(bound, "not-the-secret");
        check("the bound artifact refuses a wrong secret", wrong.exit != 0,
                "exit=" + wrong.exit + " output=" + wrong.output);
        check("the wrong-secret refusal is neutral",
                wrong.output.contains("Unable to start.")
                        && !containsAny(wrong.output, "deployment", "secret", "integrity",
                                "environment", "com.aegisj", "AegisJ"),
                wrong.output);

        // The environment variable alone is enough at runtime.
        ProcessResult viaEnv = runJarWithEnv(bound, SECRET);
        check("the environment variable alone satisfies the binding",
                viaEnv.exit == 0, "exit=" + viaEnv.exit + " output=" + viaEnv.output);

        System.out.println("[secret] checks=" + checks + " failures=" + failures);
        if (failures > 0) {
            System.out.println("[secret] FAIL");
            System.exit(1);
        }
        System.out.println("[secret] PASS");
    }

    // -----------------------------------------------------------------
    // build helpers
    // -----------------------------------------------------------------

    private static Path build(Path work, Path input, String label, boolean secretBinding)
            throws Exception {
        AegisException failure = buildExpectingFailure(work, input, label, secretBinding);
        if (failure != null) throw failure;
        return work.resolve(label + ".jar");
    }

    /**
     * Builds the artifact.
     *
     * @param secretBinding whether the payload is bound to a deployment secret
     * @return the failure the build raised, or null when the build succeeded
     */
    private static AegisException buildExpectingFailure(Path work, Path input, String label,
                                                        boolean secretBinding) throws Exception {
        Path yaml = work.resolve("config-" + label + ".yml");
        Files.writeString(yaml, "profile: " + Profile.HARD.name() + "\n"
                + "seed: 0x0BADC0DE5EED0001\n"
                + "protectionSeed: 0x1234567890ABCDEF\n"
                + "verbose: false\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = 0x0BADC0DE5EED0001L;
        cfg.protectionSeed = 0x1234567890ABCDEFL;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false;
        cfg.constants.statefulDecoders = false;
        cfg.verify.enabled = false;
        cfg.packager.enabled = true;
        cfg.packager.payloadSecret = secretBinding;
        cfg.input = input;
        Path out = work.resolve(label + ".jar");
        cfg.output = out;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        try {
            AegisJ.obfuscate(cfg.input, out, cfg);
            return null;
        } catch (AegisException failure) {
            return failure;
        }
    }

    /** True when the raw bytes of any JAR entry contain the secret. */
    private static boolean containsAny(String text, String... needles) {
        if (text == null) return false;
        for (String needle : needles) {
            if (text.contains(needle)) return true;
        }
        return false;
    }

    private static boolean containsSecret(Path jar, String secret) throws Exception {
        byte[] needle = secret.getBytes(StandardCharsets.UTF_8);
        try (JarFile file = new JarFile(jar.toFile())) {
            var entries = file.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                byte[] bytes;
                try (var in = file.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (indexOf(bytes, needle) >= 0) return true;
            }
        }
        return false;
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || haystack.length < needle.length) return -1;
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    // -----------------------------------------------------------------
    // child JVM probes
    // -----------------------------------------------------------------

    private record ProbeResult(String material, String secret) {
    }

    /** Runs the probe in a child JVM with the given system property and environment value. */
    private static ProbeResult probe(Path work, String property, String environment)
            throws Exception {
        return runProbe(work, property, environment, true);
    }

    /** Runs the probe in a child JVM with the binding switched off. */
    private static ProbeResult probeUnbound(Path work, String property, String environment)
            throws Exception {
        return runProbe(work, property, environment, false);
    }

    private static ProbeResult runProbe(Path work, String property, String environment,
                                        boolean bound) throws Exception {
        List<String> command = new ArrayList<>();
        command.add("java");
        if (property != null) command.add("-D" + CipherKit.ENV_PROPERTY + "=" + property);
        command.add("-cp");
        command.add(System.getProperty("java.class.path"));
        command.add(Probe.class.getName());
        command.add(Boolean.toString(bound));
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        pb.environment().remove(CipherKit.ENV_VARIABLE);
        if (environment != null) pb.environment().put(CipherKit.ENV_VARIABLE, environment);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        int exit = process.waitFor();
        if (exit != 0) {
            throw new IllegalStateException("probe failed: " + output);
        }
        String material = "";
        String secret = "";
        for (String line : output.split("\\R")) {
            if (line.startsWith("material=")) material = line.substring("material=".length());
            if (line.startsWith("secret=")) secret = line.substring("secret=".length());
        }
        return new ProbeResult(material, secret);
    }

    /** The probe reports what the runtime resolves; it never prints the secret itself. */
    public static final class Probe {
        public static void main(String[] args) {
            boolean bound = args.length > 0 && Boolean.parseBoolean(args[0]);
            CipherKit.configureBuildModes(false, true, true, true, bound);
            byte[] secret = CipherKit.payloadSecret();
            System.out.println("material=" + CipherKit.environmentMaterial());
            System.out.println("secret=" + (secret == null ? "none" : hex(secret)));
        }

        private static String hex(byte[] bytes) {
            StringBuilder sb = new StringBuilder();
            for (byte b : bytes) sb.append(String.format("%02x", b));
            return sb.toString();
        }
    }

    // -----------------------------------------------------------------
    // artifact runner
    // -----------------------------------------------------------------

    private record ProcessResult(int exit, String output) {
    }

    private static ProcessResult runJar(Path jar, String secret) throws Exception {
        return runJarWithEnv(jar, secret);
    }

    private static ProcessResult runJarWithEnv(Path jar, String secret) throws Exception {
        List<String> command = new ArrayList<>();
        command.add("java");
        if (secret != null) command.add("-D" + CipherKit.ENV_PROPERTY + "=" + secret);
        command.add("-jar");
        command.add(jar.toString());
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        pb.environment().remove(CipherKit.ENV_VARIABLE);
        if (secret != null) pb.environment().put(CipherKit.ENV_VARIABLE, secret);
        Process process = pb.start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), output);
    }

    // -----------------------------------------------------------------
    // assertions
    // -----------------------------------------------------------------

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[secret] detail: " + detail.toLowerCase(Locale.ROOT));
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
