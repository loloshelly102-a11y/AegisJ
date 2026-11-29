package com.aegisj.rt;

import java.io.InputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Entry point written into the manifest of a packaged JAR (module I).
 *
 * <p>The real application class is no longer named by a self-describing
 * {@code AegisJ-Main} manifest attribute. IPackager/JarWriter store it in a small encrypted
 * "boot record" resource whose name is derived from the build seed and whose payload is
 * encrypted with the independent protection seed. The literal
 * below is a placeholder that JarWriter's structure-hiding remapper replaces with the actual
 * per-build resource name; when structure hiding is off the legacy manifest lookup is used.</p>
 */
public final class AegisBootstrap {

    /** Replaced by JarWriter with the neutral, seed-derived boot-record resource name. */
    private static final String BOOT_RECORD = "@aegisj-boot-record@";

    private static String[] bootRecord; // { hiddenFlag, binaryMainName }

    private AegisBootstrap() {
    }

    private static String realMain;
    private static AegisClassLoader preparedLoader;
    private static Method hiddenInvoke;
    private static long preparedSeed;
    private static boolean hidden;
    private static Boolean neutralPolicy;

    public static void main(String[] args) throws Exception {
        try {
            prepare();
        } catch (Throwable failure) {
            if (!neutralFailure()) {
                if (failure instanceof Exception exception) throw exception;
                if (failure instanceof Error error) throw error;
                throw new RuntimeException(failure);
            }
            if (Boolean.getBoolean("aegisj.debug")) failure.printStackTrace();
            // One message and one exit code for every protector-side startup failure:
            // missing secret, instrumented JVM, failed integrity check, malformed payload.
            // The application's own exceptions are thrown by invoke(), outside this catch,
            // so its behaviour is unchanged once the payload is live.
            AegisRuntime.neutralExit();
            return;
        }
        invoke(args);
    }

    /**
     * The packaged artifact carries the neutral-failure decision in its manifest. An
     * in-process call from the test suite (no artifact manifest) keeps the detailed throw,
     * which is also the diagnostic mode for a builder who turns the switch off.
     */
    private static boolean neutralFailure() {
        Boolean cached = neutralPolicy;
        if (cached == null) {
            String explicit = System.getProperty("aegisj.neutralFailure");
            if (explicit != null) {
                cached = Boolean.valueOf(Boolean.parseBoolean(explicit));
            } else {
                try {
                    cached = Boolean.parseBoolean(legacyManifestValue("AegisJ-Neutral-Failure"));
                } catch (Exception ignored) {
                    cached = Boolean.FALSE;
                }
            }
            neutralPolicy = cached;
        }
        return cached.booleanValue();
    }

    private static void prepare() throws Exception {
        AegisRuntime.markStarted();
        // The deployment secret is out-of-band material. Without it the artifact cannot
        // decrypt anything; main() replaces the specific failure with the neutral exit.
        CipherKit.requireDeploymentSecret();
        // Payload gate: under an instrumentation agent or a debug transport the encrypted
        // payload is not decrypted at all. Flagging the environment is not enough - an
        // agent can rewrite every class the loader defines, so the classes must never
        // reach it. This runs before the loader exists, so nothing is decrypted.
        if (AegisRuntime.instrumentedJvm()) {
            AegisIntegrity.respond("environment");
            throw new IllegalStateException("refusing to load");
        }
        AegisIntegrity.startWatchdog();
        if (!AegisIntegrity.verifyAll()) AegisIntegrity.respond("integrity");
        AegisIntegrity.watchdog();
        realMain = resolveMainClass();
        preparedSeed = AegisRuntime.seed();
        hidden = hiddenClassMode();

        // ITEM G: when the packager emitted an encrypted hidden-class payload, define the
        // real main class through Lookup.defineHiddenClass and invoke it. The call is
        // reflective so a non-hidden JAR needs no AegisHiddenLoader class at all. The class
        // name is a string constant, so the structure-hiding remapper rewrites it too.
        if (hidden) {
            Class<?> hiddenLoader = Class.forName("com.aegisj.rt.AegisHiddenLoader");
            hiddenInvoke = hiddenLoader.getMethod("invokeHiddenMain",
                    String.class, String[].class, ClassLoader.class, long.class);
        } else {
            preparedLoader = new AegisClassLoader(
                    AegisBootstrap.class.getClassLoader(), preparedSeed, "app");
        }
    }

    private static void invoke(String[] args) throws Exception {
        if (hidden) {
            hiddenInvoke.invoke(null, realMain, args, AegisBootstrap.class.getClassLoader(),
                    preparedSeed);
            return;
        }
        Class<?> c;
        try {
            c = Class.forName(realMain, true, preparedLoader);
        } catch (ClassNotFoundException failure) {
            // A wrong deployment secret fails authenticated decryption here, before any
            // application code runs. Keep that indistinguishable from every other startup
            // failure; an application's own exceptions are still thrown by m.invoke below.
            if (!neutralFailure()) throw failure;
            if (Boolean.getBoolean("aegisj.debug")) failure.printStackTrace();
            AegisRuntime.neutralExit();
            return;
        }
        Method m = c.getMethod("main", String[].class);
        m.invoke(null, (Object) args);
    }

    /** True when the JAR was packaged with {@code packager.hiddenClass=true}. */
    public static boolean hiddenClassMode() {
        String explicit = System.getProperty("aegisj.hiddenClass");
        if (explicit != null && !explicit.isBlank()) return Boolean.parseBoolean(explicit);
        String[] record = record();
        if (record != null) {
            boolean on = Boolean.parseBoolean(record[0]);
            System.setProperty("aegisj.hiddenClass", String.valueOf(on));
            return on;
        }
        // Legacy path for JARs written with packager.hideStructure=false.
        try {
            String flag = legacyManifestValue("AegisJ-HiddenClass");
            if (flag != null) {
                boolean on = Boolean.parseBoolean(flag);
                System.setProperty("aegisj.hiddenClass", String.valueOf(on));
                return on;
            }
        } catch (Exception ignored) {
            // fall through to the default
        }
        return false;
    }

    private static String legacyManifestValue(String key) throws Exception {
        java.util.jar.Manifest manifest = ownManifest();
        return manifest == null ? null : manifest.getMainAttributes().getValue(key);
    }

    /**
     * Resolution order: explicit system property, the encrypted boot record written by
     * JarWriter, the legacy {@code AegisJ-Main} manifest attribute (structure hiding off),
     * then a conventional default. Reading the boot record from our own JAR is necessary
     * because a packaged JAR must be launchable with plain {@code java -jar}.
     */
    public static String resolveMainClass() {
        String explicit = System.getProperty("aegisj.main");
        if (explicit != null && !explicit.isBlank()) return explicit;
        String[] record = record();
        if (record != null && record[1] != null && !record[1].isBlank()) {
            System.setProperty("aegisj.main", record[1]);
            return record[1];
        }
        try {
            java.util.jar.Manifest manifest = ownManifest();
            if (manifest != null) {
                String fromManifest = manifest.getMainAttributes().getValue("AegisJ-Main");
                if (fromManifest != null && !fromManifest.isBlank()) {
                    System.setProperty("aegisj.main", fromManifest);
                    return fromManifest;
                }
            }
        } catch (Exception ignored) {
            // fall through to the default
        }
        return "com.aegisj.user.Main";
    }

    /**
     * Decode the boot record once. Null when not present (unpackaged build).
     *
     * <p>The record is an authenticated ciphertext, not an obfuscated plaintext: the old
     * single-byte XOR could be brute-forced over 256 candidates and yielded the protection
     * seed, which unlocked every other derivation in the artifact. The key now depends on
     * the deployment secret when {@code packager.payloadSecret} is enabled, so the record
     * names nothing to an analyst who does not have it.</p>
     */
    private static synchronized String[] record() {
        if (bootRecord != null) return bootRecord;
        try (InputStream in = AegisBootstrap.class.getResourceAsStream("/" + BOOT_RECORD)) {
            if (in == null) return null;
            String token = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
            byte[] raw = Base64.getUrlDecoder().decode(token);
            byte[] plain = CipherKit.openBootRecord(raw, AegisRuntime.seed());
            if (plain == null) return null;
            String payload = new String(plain, StandardCharsets.UTF_8);
            int bar = payload.indexOf('|');
            if (bar < 0) return null;
            bootRecord = new String[]{payload.substring(0, bar), payload.substring(bar + 1)};
            return bootRecord;
        } catch (Exception ignored) {
            return null;
        }
    }

    /** Manifest of the JAR that contains this bootstrap class, or null when not in a JAR. */
    private static java.util.jar.Manifest ownManifest() throws Exception {
        java.net.URL location = AegisBootstrap.class.getProtectionDomain()
                .getCodeSource().getLocation();
        if ("file".equalsIgnoreCase(location.getProtocol())) {
            java.nio.file.Path path = java.nio.file.Path.of(location.toURI());
            if (path.toString().endsWith(".jar")) {
                try (java.util.jar.JarFile jar = new java.util.jar.JarFile(path.toFile())) {
                    return jar.getManifest();
                }
            }
        }
        return null;
    }
}
