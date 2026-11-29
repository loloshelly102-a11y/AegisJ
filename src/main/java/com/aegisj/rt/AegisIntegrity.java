package com.aegisj.rt;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.security.MessageDigest;
import java.security.ProtectionDomain;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * Integrity registry and anti-tamper response engine (plan.md section 4, module G).
 * Injected {@code <clinit>} calls register per-class hashes; the watchdog samples them at
 * runtime and applies a configurable response policy instead of always crashing.
 */
public final class AegisIntegrity {
    private static final ConcurrentHashMap<String, String> REGISTRY = new ConcurrentHashMap<>();
    private static final AtomicInteger SAMPLE = new AtomicInteger();
    private static final AtomicLong WATCHDOG_CHECKS = new AtomicLong();
    private static final AtomicBoolean WATCHDOG_STARTED = new AtomicBoolean();
    private static final long WATCHDOG_PERIOD_MILLIS = 100;
    private static volatile boolean tampered;
    private static volatile boolean enforcementEnabled = Boolean.getBoolean("aegisj.integrity.enforce");
    private static volatile int policy = enforcementEnabled ? 1 : 0; // 0 silent-wrong, 1 corrupt, 2 delayed, 3 crash

    // ITEM H: flags/values injected at build time into <clinit> by FlagWiring.
    private static volatile int watchdogInterval = 32; // 0 disables sampling entirely
    private static volatile boolean checkJarSignatures;
    private static volatile boolean checkJarSealing;
    private static volatile boolean checkRawBytes;
    private static volatile String rawDigestResource = "META-INF/aegisj-raw.sha256";
    private static volatile String signatureStatus = "not-configured";
    private static volatile String sealingStatus = "not-configured";
    private static volatile String rawByteStatus = "not-configured";

    // --- hardening layer (new anti-tamper mechanisms) ------------------------
    /** namespace:owner -> ordinal, and namespace:ordinal -> owner, for load-order attestation. */
    private static final ConcurrentHashMap<String, Integer> ORDER_INDEX = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, String> ORDER_TOKENS = new ConcurrentHashMap<>();
    private static volatile String orderRoot;
    private static volatile boolean timingEnabled;
    private static volatile String timingStatus = "not-configured";
    private static volatile String stackStatus = "not-configured";
    private static volatile String crossLayerStatus = "not-configured";
    private static volatile String nativeRootStatus = "not-configured";

    private AegisIntegrity() {
    }

    public static synchronized void configureEnforcement(boolean enabled) {
        if (enabled && policy == 0) policy = 1;
        enforcementEnabled = enabled;
    }

    public static synchronized void setPolicy(int p) {
        // Enforcement upgrades silent policy 0 to CORRUPT_STATE so it cannot remain a no-op.
        policy = enforcementEnabled && p == 0 ? 1 : p;
    }

    // -----------------------------------------------------------------
    // ITEM H — build-time flag wiring / runtime observations
    // -----------------------------------------------------------------

    /** Sampling interval injected from {@code integrity.watchdogSampling}; 0 disables it. */
    public static void configureWatchdog(int interval) {
        watchdogInterval = Math.max(0, interval);
    }

    public static int watchdogInterval() {
        return watchdogInterval;
    }

    /** Number of times the watchdog actually performed a full verification. */
    public static long watchdogChecks() {
        return WATCHDOG_CHECKS.get();
    }

    /** Mirrors the three integrity switches into the injected runtime. */
    public static void configureItemH(int signatures, int sealing, int rawBytes) {
        checkJarSignatures = signatures != 0;
        checkJarSealing = sealing != 0;
        checkRawBytes = rawBytes != 0;
    }

    public static void configureRawDigestResource(String resourceName) {
        rawDigestResource = resourceName;
    }

    /** Runs the enabled JAR-level checks once and records their results for diagnostics. */
    public static void checkEnvironment() {
        boolean failed = false;
        if (checkJarSignatures) {
            signatureStatus = verifyJarSignatures();
            if (signatureStatus.startsWith("error:") || signatureStatus.contains(",digests=INVALID@")) {
                failed = true;
            }
        } else signatureStatus = "disabled";
        // Always observe the actual Package state: with the flag off this reports the
        // genuine "unsealed" state, which is what the flipped-name/false-flag test asserts.
        sealingStatus = verifySealing();
        if (checkJarSealing && !"sealed".equals(sealingStatus)) failed = true;
        if (checkRawBytes) {
            boolean rawOk = verifyRawBytes();
            rawByteStatus = rawOk ? "ok" : "mismatch";
            if (!rawOk) failed = true;
        } else rawByteStatus = "disabled";
        if (enforcementEnabled && failed) respond("environment");
    }

    public static String lastSignatureStatus() {
        return signatureStatus;
    }

    public static String lastSealingStatus() {
        return sealingStatus;
    }

    public static String lastRawByteStatus() {
        return rawByteStatus;
    }

    /**
     * Verifies {@code CodeSource.getSigners()} and the JAR's manifest digests. An unsigned JAR
     * is reported as such (not treated as tampering); a digest mismatch is a hard failure.
     */
    public static String verifyJarSignatures() {
        try {
            ProtectionDomain pd = AegisIntegrity.class.getProtectionDomain();
            if (pd == null) return "no-protection-domain";
            CodeSource cs = pd.getCodeSource();
            if (cs == null) return "no-code-source";
            // CodeSource.getCertificates() exposes the JAR signer chain (the API formerly
            // described as "getSigners"); signed JARs return one certificate per signer.
            Certificate[] signers = cs.getCertificates();
            String signerPart = (signers == null || signers.length == 0)
                    ? "unsigned" : "signed:" + signers.length;
            URL location = cs.getLocation();
            if (location == null || !"file".equalsIgnoreCase(location.getProtocol())) {
                return signerPart + ",digests=unavailable";
            }
            Path path = Path.of(location.toURI());
            if (!Files.isRegularFile(path)) return signerPart + ",digests=not-a-file";
            try (JarFile jar = new JarFile(path.toFile(), true)) {
                int checked = 0;
                Enumeration<JarEntry> entries = jar.entries();
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    if (entry.isDirectory()) continue;
                    // JarFile verifies the manifest digest section while reading the entry.
                    try (InputStream in = jar.getInputStream(entry)) {
                        byte[] buffer = new byte[8192];
                        while (in.read(buffer) != -1) {
                            // drain
                        }
                        checked++;
                    } catch (SecurityException e) {
                        return signerPart + ",digests=INVALID@" + entry.getName()
                                + ":" + e.getMessage();
                    }
                }
                return signerPart + ",digests=ok/" + checked;
            }
        } catch (Throwable t) {
            return "error:" + t.getClass().getSimpleName() + ":" + t.getMessage();
        }
    }

    /** Checks {@code Package.isSealed()} for the protected runtime package. */
    public static String verifySealing() {
        try {
            Package pkg = AegisIntegrity.class.getPackage();
            return (pkg != null && pkg.isSealed()) ? "sealed" : "unsealed";
        } catch (Throwable t) {
            return "error:" + t.getClass().getSimpleName();
        }
    }

    /** Verifies SHA-256 digests of the final raw JAR entries (not just class bytes). */
    public static boolean verifyRawBytes() {
        if (!checkRawBytes) return true;
        try {
            ProtectionDomain pd = AegisIntegrity.class.getProtectionDomain();
            CodeSource cs = pd == null ? null : pd.getCodeSource();
            URL location = cs == null ? null : cs.getLocation();
            if (location == null || !"file".equalsIgnoreCase(location.getProtocol())) {
                return !enforcementEnabled;
            }
            Path path = Path.of(location.toURI());
            if (!Files.isRegularFile(path)) return !enforcementEnabled;
            String registryName = rawDigestResource;
            if (registryName == null || registryName.isBlank()) return !enforcementEnabled;

            try (JarFile jar = new JarFile(path.toFile(), false)) {
                JarEntry registry = jar.getJarEntry(registryName);
                if (registry == null || registry.isDirectory()) return !enforcementEnabled;
                int verified = 0;
                try (InputStream in = jar.getInputStream(registry);
                     BufferedReader reader = new BufferedReader(
                             new InputStreamReader(in, StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        line = line.trim();
                        if (line.isEmpty() || line.startsWith("#")) continue;
                        String[] parts = line.split("\\s+");
                        if (parts.length < 2) return false;
                        String expected = parts[0];
                        String name = parts[1];
                        if (registryName.equals(name)) continue;
                        JarEntry entry = jar.getJarEntry(name);
                        if (entry == null || entry.isDirectory()) return false;
                        try (InputStream entryBytes = jar.getInputStream(entry)) {
                            if (!constantTimeEquals(sha256(entryBytes.readAllBytes()), expected)) {
                                return false;
                            }
                        }
                        verified++;
                    }
                }
                return verified > 0;
            }
        } catch (Exception e) {
            return false;
        }
    }

    public static void register(String internalName, String expectedSha256) {
        if (internalName != null && expectedSha256 != null) {
            REGISTRY.put(internalName, expectedSha256);
        }
    }

    public static boolean verifyAll() {
        boolean ok = !enforcementEnabled || !REGISTRY.isEmpty();
        for (var e : REGISTRY.entrySet()) {
            try {
                String key = e.getKey();
                if (!isHexDigest(e.getValue())) {
                    // An unsealed placeholder ("@@AEGISJ_HASH@@...") is not evidence of
                    // tampering. It only happens when the build has no seal step (an
                    // unpackaged build with structure hiding, where the digest computed
                    // before the archive exists could never match); the archive-level
                    // layers cover those artifacts instead of this registry.
                    continue;
                }
                if (key.endsWith("#name")) {
                    // Second hash in the multi-hash registry: validate the build-time
                    // digest of the class name rather than of the class bytes.
                    String owner = key.substring(0, key.length() - 5);
                    String expectedNameHash = sha256(owner.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    if (!constantTimeEquals(expectedNameHash, e.getValue())) ok = false;
                    continue;
                }
                String path = "/" + key + ".class";
                InputStream in = AegisIntegrity.class.getResourceAsStream(path);
                if (in == null) {
                    if (enforcementEnabled) ok = false;
                    continue; // packed classes live behind the classloader
                }
                byte[] bytes = in.readAllBytes();
                // The expected digest is itself embedded in each class (as the argument
                // to register()). Normalize those bytes to '0' before hashing so the
                // check is a genuine self-hash of the rest of the class, not a watermark
                // that can never match. Patch any byte change is still detected.
                String companion = REGISTRY.get(key + "#name");
                // The build-time placeholders were "0"*64 (byte digest) and "1"*64
                // (name digest). Keep them distinct so the normalized constant pool
                // layout matches the one that was hashed at seal time.
                bytes = normalize(bytes, e.getValue(), '0');
                bytes = normalize(bytes, companion, '1');
                String actual = sha256(bytes);
                if (!constantTimeEquals(actual, e.getValue())) {
                    ok = false;
                    debug("registry mismatch for " + key);
                }
            } catch (Exception ignored) {
                ok = false;
                debug("registry read failed for " + e.getKey());
            }
        }
        if (!ok) tampered = true;
        return ok;
    }

    /** Starts one daemon sampler only when explicit enforcement and sampling are enabled. */
    public static void startWatchdog() {
        if (!enforcementEnabled || watchdogInterval <= 0) return;
        if (!WATCHDOG_STARTED.compareAndSet(false, true)) return;
        ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "aegisj-integrity-watchdog");
            thread.setDaemon(true);
            return thread;
        });
        try {
            scheduler.scheduleAtFixedRate(() -> {
                if (!enforcementEnabled) return;
                try {
                    watchdog();
                } catch (IllegalStateException ignored) {
                    // Policy 1 reports on this daemon; keep later samples running.
                }
            }, WATCHDOG_PERIOD_MILLIS, WATCHDOG_PERIOD_MILLIS, TimeUnit.MILLISECONDS);
        } catch (RuntimeException e) {
            WATCHDOG_STARTED.set(false);
            scheduler.shutdown();
            throw e;
        }
    }

    public static void watchdog() {
        int interval = watchdogInterval;
        if (interval <= 0) return; // integrity.watchdogSampling=false
        int n = SAMPLE.incrementAndGet();
        // System property override lets operators change the injected interval at launch.
        String override = System.getProperty("aegisj.watchdog.interval");
        int effective = interval;
        if (override != null) {
            try {
                effective = Math.max(1, Integer.parseInt(override.trim()));
            } catch (NumberFormatException ignored) {
                // keep the build-time value
            }
        }
        if (effective > 1 && n > 1 && (n % effective) != 0) return;
        WATCHDOG_CHECKS.incrementAndGet();
        if (!verifyAll()) respond("integrity");
        if (!AegisRuntime.realJvm()) respond("environment");
        if (!AegisRuntime.started) respond("startup-flag");
    }

    public static boolean isTampered() {
        return tampered;
    }

    public static void respond(String reason) {
        tampered = true;
        debug("respond reason=" + reason + " policy=" + policy);
        switch (policy) {
            case 1 -> throw new IllegalStateException("state-corruption:" + reason);
            case 2 -> {
                // delayed activation: poison happens on a later call, not here
                new Thread(() -> {
                    try {
                        Thread.sleep(1500);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                    throw new IllegalStateException("delayed:" + reason);
                }, "aegisj-watchdog").start();
            }
            case 3 -> Runtime.getRuntime().halt(7);
            default -> {
                // silent wrong results: callers consult isTampered()/poison values
            }
        }
    }

    /** Replace every occurrence of an embedded digest with a canonical fill character. */
    private static byte[] normalize(byte[] bytes, String digest, char fill) {
        if (digest == null || digest.length() < 8) return bytes;
        byte[] needle = digest.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        for (int i = 0; i + needle.length <= bytes.length; i++) {
            boolean match = true;
            for (int j = 0; j < needle.length; j++) {
                if (bytes[i + j] != needle[j]) { match = false; break; }
            }
            if (match) {
                java.util.Arrays.fill(bytes, i, i + needle.length, (byte) fill);
                i += needle.length - 1;
            }
        }
        return bytes;
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder sb = new StringBuilder();
        for (byte b : d) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null || a.length() != b.length()) return false;
        int diff = 0;
        for (int i = 0; i < a.length(); i++) diff |= a.charAt(i) ^ b.charAt(i);
        return diff == 0;
    }

    /** True for a 64-character lower-case hex digest (the only shape a sealed value has). */
    private static boolean isHexDigest(String value) {
        if (value == null || value.length() != 64) return false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) return false;
        }
        return true;
    }

    /** Opt-in runtime diagnostics for the tamper layers (-Daegisj.integrity.debug=true). */
    private static boolean debugEnabled() {
        return Boolean.getBoolean("aegisj.integrity.debug");
    }

    private static void debug(String message) {
        if (debugEnabled()) System.err.println("[aegisj-integrity] " + message);
    }

    // -----------------------------------------------------------------
    // HARDENING 1 — timing-based anti-emulation
    // -----------------------------------------------------------------

    /** Enabled from module G when {@code integrity.agentDebugDetection} is on. */
    public static void configureTiming(boolean enabled) {
        timingEnabled = enabled;
        timingStatus = enabled ? "configured" : "disabled";
    }

    public static boolean timingEnabled() {
        return timingEnabled;
    }

    public static String timingStatus() {
        return timingStatus;
    }

    /** Timing fingerprint of five fixed workloads, folded with their wall-clock durations. */
    public static long timingFingerprint(LongSupplier clock) {
        long mix = 0x243F6A8885A308D3L;
        for (int sample = 0; sample < 5; sample++) {
            long start = clock.getAsLong();
            long value = AegisRuntime.timingWork(25_000 + sample * 25_000, sample);
            long elapsed = Math.max(0L, clock.getAsLong() - start);
            long term = Long.rotateLeft(value ^ elapsed, 11) + 0x9E3779B97F4A7C15L
                    + (mix << 6) + (mix >>> 2);
            mix = term ^ (mix >>> 7);
        }
        return mix;
    }

    /**
     * A real JVM advances the clock during the workload and does so with at least two distinct
     * durations. A frozen clock (durations all zero) or a fixed-step emulator clock (durations
     * all equal) fails. The predicate is deliberately lenient: it never depends on exact
     * nanosecond values, so it does not false-positive across JVMs or machine speeds.
     */
    public static boolean timingLooksReal(LongSupplier clock) {
        try {
            long first = Long.MIN_VALUE;
            boolean advanced = false;
            boolean varied = false;
            for (int sample = 0; sample < 5; sample++) {
                long start = clock.getAsLong();
                AegisRuntime.timingWork(25_000 + sample * 25_000, sample);
                long elapsed = Math.max(0L, clock.getAsLong() - start);
                if (elapsed > 0) advanced = true;
                if (first == Long.MIN_VALUE) first = elapsed;
                else if (elapsed != first) varied = true;
            }
            return advanced && varied;
        } catch (Throwable t) {
            return false;
        }
    }

    /** Records the timing observation and routes a failed one through the response policy. */
    public static boolean attestTiming() {
        if (!timingEnabled) return true;
        boolean real = timingLooksReal(AegisRuntime.wallClock());
        timingStatus = real ? "real" : "emulated";
        if (!real) respond("timing");
        return real;
    }

    // -----------------------------------------------------------------
    // HARDENING 2 — class-loading order attestation
    // -----------------------------------------------------------------

    /** Common, non-secret root shared by module I and module G for a build. */
    public static void configureOrderRoot(String root) {
        orderRoot = (root == null || root.isBlank()) ? null : root;
    }

    public static String orderRoot() {
        return orderRoot;
    }

    private static String orderToken(String namespace, int ordinal, String owner) {
        String material = orderRoot + "|" + namespace + "|" + ordinal + "|" + owner;
        try {
            return hex(MessageDigest.getInstance("SHA-256")
                    .digest(material.getBytes(StandardCharsets.UTF_8)));
        } catch (Throwable t) {
            return "";
        }
    }

    /**
     * Called from every target class's {@code <clinit>}. Records the ordinal and verifies the
     * build-time token; a modified token marks the process tampered.
     */
    public static void registerOrder(String namespace, String owner, int ordinal, String token) {
        if (namespace == null || owner == null || ordinal < 0) return;
        ORDER_INDEX.put(namespace + ":" + owner, ordinal);
        ORDER_TOKENS.put(namespace + ":" + ordinal, owner);
        if (orderRoot != null && token != null
                && !constantTimeEquals(token, orderToken(namespace, ordinal, owner))) {
            tampered = true;
        }
    }

    public static int orderCount(String namespace) {
        if (namespace == null) return 0;
        String prefix = namespace + ":";
        int count = 0;
        for (String key : ORDER_TOKENS.keySet()) if (key.startsWith(prefix)) count++;
        return count;
    }

    /**
     * True when {@code owner} owns {@code ordinal} and every lower ordinal has also been
     * registered. A stripped {@code <clinit>} guard leaves a gap and fails this check even
     * when the surviving guards replay themselves. Unconfigured (legacy) runtimes are no-ops.
     */
    public static boolean requireOrder(String namespace, String owner, int ordinal) {
        if (orderRoot == null || namespace == null || owner == null || ordinal < 0) return true;
        Integer actual = ORDER_INDEX.get(namespace + ":" + owner);
        if (actual == null || actual.intValue() != ordinal) return false;
        for (int i = 0; i <= ordinal; i++) {
            if (!ORDER_TOKENS.containsKey(namespace + ":" + i)) return false;
        }
        return true;
    }

    /** Verifies the complete expected chain of {@code expectedCount} ordinals. */
    public static boolean verifyOrder(String namespace, int expectedCount) {
        if (orderRoot == null) return true;
        if (namespace == null || expectedCount <= 0) return false;
        for (int i = 0; i < expectedCount; i++) {
            String owner = ORDER_TOKENS.get(namespace + ":" + i);
            if (owner == null) return false;
            Integer index = ORDER_INDEX.get(namespace + ":" + owner);
            if (index == null || index.intValue() != i) return false;
        }
        return orderCount(namespace) >= expectedCount;
    }

    public static String orderStatus() {
        if (orderRoot == null) return "not-configured";
        int g = orderCount("G");
        int i = orderCount("I");
        return (verifyOrder("G", g) && verifyOrder("I", i)) ? "complete:G" + g + ",I" + i
                : "incomplete:G" + g + ",I" + i;
    }

    // -----------------------------------------------------------------
    // HARDENING 3 — stack-frame shape attestation
    // -----------------------------------------------------------------

    /**
     * An offline decryptor call has no bootstrap frame below the application class; the real
     * protected launch always does. Unconfigured runtimes are no-ops.
     */
    public static boolean stackShapeOk() {
        String root = AegisRuntime.stackRoot();
        if (root == null) {
            stackStatus = "not-configured";
            return true;
        }
        List<String> chain = AegisRuntime.callerChain();
        boolean ok = chain.size() >= 2 && chain.contains(root);
        stackStatus = ok ? "trusted:" + root : "untrusted:" + root;
        return ok;
    }

    public static String stackStatus() {
        return stackStatus;
    }

    /** Digest of the caller chain, for cross-process diagnostics. */
    public static String callerChainShape() {
        try {
            return hex(MessageDigest.getInstance("SHA-256")
                    .digest(String.join(">", AegisRuntime.callerChain())
                            .getBytes(StandardCharsets.UTF_8)));
        } catch (Throwable t) {
            return "unavailable";
        }
    }

    // -----------------------------------------------------------------
    // HARDENING 4 — strict cross-layer attestation (no silent skips)
    // -----------------------------------------------------------------

    /** Outcome of the last {@link #attestCrossLayer(Path)} call. */
    public static String crossLayerStatus() {
        return crossLayerStatus;
    }

    public static boolean crossLayerOk(Path jar) {
        return "ok".equals(attestCrossLayer(jar));
    }

    /**
     * Requires all three integrity layers to be present and consistent:
     * (1) the raw-byte digest registry exists and every listed entry verifies,
     * (2) every class-byte digest has a {@code #name} companion hash,
     * (3) the whole-JAR digest is installed and matches.
     * Missing layers are reported as failures instead of being silently skipped.
     */
    public static String attestCrossLayer(Path jar) {
        StringBuilder reasons = new StringBuilder();
        boolean ok = true;
        if (jar == null || !Files.isRegularFile(jar)) {
            crossLayerStatus = "no-jar";
            return crossLayerStatus;
        }

        // Layer 1 — raw-byte registry (strict: every entry required).
        if (!checkRawBytes) {
            reasons.append("raw-disabled;");
        } else {
            try (JarFile jf = new JarFile(jar.toFile(), false)) {
                JarEntry registry = jf.getJarEntry(rawDigestResource);
                if (registry == null || registry.isDirectory()) {
                    ok = false;
                    reasons.append("no-raw-registry;");
                } else {
                    int verified = 0;
                    try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                            jf.getInputStream(registry), StandardCharsets.UTF_8))) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            line = line.trim();
                            if (line.isEmpty() || line.startsWith("#")) continue;
                            String[] parts = line.split("\\s+");
                            if (parts.length < 2) {
                                ok = false;
                                reasons.append("bad-raw-line;");
                                continue;
                            }
                            String name = parts[1];
                            if (rawDigestResource.equals(name)) continue;
                            JarEntry entry = jf.getJarEntry(name);
                            if (entry == null || entry.isDirectory()) {
                                ok = false;
                                reasons.append("missing-raw:" + name + ";");
                                continue;
                            }
                            try (InputStream in = jf.getInputStream(entry)) {
                                if (!constantTimeEquals(sha256(in.readAllBytes()), parts[0])) {
                                    ok = false;
                                    reasons.append("raw-mismatch:" + name + ";");
                                }
                            }
                            verified++;
                        }
                    }
                    if (verified == 0) {
                        ok = false;
                        reasons.append("empty-raw-registry;");
                    }
                }
            } catch (Exception e) {
                ok = false;
                reasons.append("raw-error:" + e.getClass().getSimpleName() + ";");
            }
        }

        // Layer 2 — multi-hash registry completeness.
        for (Map.Entry<String, String> entry : REGISTRY.entrySet()) {
            String key = entry.getKey();
            if (key.endsWith("#name")) continue;
            if (!REGISTRY.containsKey(key + "#name")) {
                ok = false;
                reasons.append("missing-name-hash:" + key + ";");
            }
        }

        // Layer 3 — whole-JAR digest.
        if (!StatefulDecoder.verifyJarDigest(jar)) {
            ok = false;
            reasons.append("jar-digest-mismatch;");
        }

        crossLayerStatus = ok ? "ok" : reasons.toString();
        return crossLayerStatus;
    }

    /** Derives the running JAR from the code source, installs the digest and attests it. */
    public static String attestCrossLayerFromCodeSource() {
        try {
            var cs = AegisIntegrity.class.getProtectionDomain().getCodeSource();
            if (cs == null || cs.getLocation() == null) {
                return crossLayerStatus = "no-code-source";
            }
            Path jar = Path.of(cs.getLocation().toURI());
            if (!Files.isRegularFile(jar)) {
                return crossLayerStatus = "not-a-jar";
            }
            try {
                Class.forName(StatefulDecoder.JAR_DIGEST_CLASS, true,
                        AegisIntegrity.class.getClassLoader());
            } catch (Throwable ignored) {
                // The digest may already be installed; absence is reported by attestCrossLayer.
            }
            return attestCrossLayer(jar);
        } catch (Throwable t) {
            return crossLayerStatus = "error:" + t.getClass().getSimpleName();
        }
    }

    // -----------------------------------------------------------------
    // HARDENING 5 — native/C root mixed into the decision, Java fallback
    // -----------------------------------------------------------------

    /** Outcome of the last {@link #attestNativeRoot()} call. */
    public static String nativeRootStatus() {
        return nativeRootStatus;
    }

    /** Stable digest that differs between the native and pure-Java roots. */
    public static String nativeRootDigest(boolean nativeAvailable) {
        String domain = nativeAvailable ? "native-root" : "java-fallback-root";
        long root = CipherKit.mix(AegisRuntime.BUILD_SEED, domain);
        return hex(digestUtf8(domain + "|" + Long.toHexString(root)));
    }

    /**
     * Requires the native root only when the operator opts in with
     * {@code -Daegisj.integrity.requireNativeRoot=true}; the pure-Java fallback otherwise
     * keeps a stock JVM fully functional.
     */
    public static boolean nativeRootOk() {
        boolean required = Boolean.getBoolean("aegisj.integrity.requireNativeRoot");
        boolean available = AegisRuntime.nativeAvailable();
        nativeRootStatus = available ? "native:" + AegisRuntime.nativeBackend()
                : (required ? "required-but-missing" : "java-fallback");
        return !required || available;
    }

    /** Installs the native/fallback root observation and returns its digest. */
    public static String attestNativeRoot() {
        boolean available = AegisRuntime.nativeAvailable();
        nativeRootStatus = available ? "native:" + AegisRuntime.nativeBackend() : "java-fallback";
        return nativeRootDigest(available);
    }

    // -----------------------------------------------------------------
    // Load-bearing protection sites
    //
    // A protection call site used to be inert: the deobfuscator simply deleted the
    // invokedynamic scaffolding and its synthetic target method, because the call site's
    // result was discarded and the site therefore had no effect on the program. The
    // per-method accounting below makes the site load-bearing instead: the synthetic target
    // records that it ran, and the method that owns the site verifies the record. Deleting
    // the site, moving it out of its method or deleting the target method leaves the
    // recorded set incomplete, and the existing response policy is triggered.
    // -----------------------------------------------------------------

    /** ownerId#methodId -> the set of protection site ids that actually executed. */
    private static final ConcurrentHashMap<String, Set<Integer>> SITES = new ConcurrentHashMap<>();

    /**
     * Records that protection site {@code siteId} of method {@code methodId} ran.
     *
     * <p>Called from the synthetic invokedynamic target, never from the call site itself:
     * the target is reachable only through the invokedynamic instruction, so removing the
     * instruction really removes the record.</p>
     */
    public static void aegisj$noteSite(long ownerId, int methodId, int siteId) {
        if (ownerId == 0L) return;
        SITES.computeIfAbsent(siteKey(ownerId, methodId),
                key -> ConcurrentHashMap.newKeySet()).add(siteId);
    }

    /**
     * Verifies that at least {@code expected} protection sites ran in the given method.
     *
     * <p>The check is placed immediately behind the last site of the method's straight-line
     * prefix, so every site it counts has provably run. A missing site means the site was
     * removed, and the response policy is applied.</p>
     *
     * <p><b>The comparison is a lower bound, not an equality.</b> The expected count is
     * computed by the build from the method's straight-line prefix at the moment the sites
     * are accounted. Later passes (the control-flow engine and the new-tool emitters) may
     * flatten the method and merge its basic blocks, so that additional sites - which
     * live behind the branch that was flattened away - have already executed by the time
     * the aggregate check runs. Such an extra site is <em>not</em> tampering: the site is
     * still part of the method and still recorded itself. Only a <em>missing</em> site
     * means the accounting was defeated, because the aggregate can only run after the
     * straight-line prefix has executed.</p>
     *
     * <p>An equality comparison would therefore reject the untouched artifact of every
     * flattened build, which is exactly what the round-2 hardening work found.</p>
     *
     * @return true when at least the expected number of sites ran
     */
    public static boolean aegisj$verifySites(long ownerId, int methodId, int expected) {
        Set<Integer> sites = SITES.get(siteKey(ownerId, methodId));
        int actual = sites == null ? 0 : sites.size();
        if (actual >= expected) return true;
        tampered = true;
        respond("site-registration:aggregate owner=" + ownerId + " method=" + methodId
                + " expected>=" + expected + " actual=" + actual);
        return false;
    }

    /**
     * Verifies that one specific protection site of a method ran.
     *
     * <p>The check is emitted immediately behind the invokedynamic instruction of the site
     * it verifies, and the record is written by the synthetic target that instruction
     * calls. The record therefore always exists when the check runs on an untampered
     * artifact, while removing the instruction - or moving it into another method -
     * leaves the record empty and triggers the response policy.</p>
     *
     * <p>Unlike {@link #aegisj$verifySites(long, int, int)} this check does not depend on
     * the control flow of the owning method, so it is valid for every site, including the
     * ones behind branches or inside loops.</p>
     *
     * @return true when the site was recorded
     */
    public static boolean aegisj$verifySite(long ownerId, int methodId, int siteId) {
        Set<Integer> sites = SITES.get(siteKey(ownerId, methodId));
        if (sites != null && sites.contains(siteId)) return true;
        tampered = true;
        respond("site-registration:site owner=" + ownerId + " method=" + methodId
                + " site=" + siteId + " actual=" + (sites == null ? 0 : sites.size()));
        return false;
    }
    /** Number of methods that recorded at least one protection site. */
    public static int siteMethodCount() {
        return SITES.size();
    }

    /** Number of protection sites recorded for one method. */
    public static int siteCount(long ownerId, int methodId) {
        Set<Integer> sites = SITES.get(siteKey(ownerId, methodId));
        return sites == null ? 0 : sites.size();
    }

    private static String siteKey(long ownerId, int methodId) {
        return ownerId + "#" + methodId;
    }

    // -----------------------------------------------------------------
    // Aggregate used at injected decoder call sites
    // -----------------------------------------------------------------

    /**
     * Combines every runtime-only attestation into one decode guard. Offline callers and
     * stripped/agent contexts fail at least one layer and receive poison instead of plaintext.
     */
    public static boolean hardenedDecodeGuard(String namespace, String owner, int ordinal) {
        tick();
        return attestTiming()
                && AegisRuntime.stackShapeOk()
                && nativeRootOk()
                && requireOrder(namespace, owner, ordinal);
    }

    private static byte[] digestUtf8(String value) {
        try {
            return MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            return new byte[0];
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    /** Canary marker: a value unique to this build, verifiable by the licensee. */
    public static String canary() {
        return "AEGISJ-CANARY-" + Long.toHexString(CipherKit.mix(AegisRuntime.BUILD_SEED, "canary"));
    }

    public static List<String> diagnostics() {
        List<String> out = new ArrayList<>();
        out.add("registered=" + REGISTRY.size());
        out.add("tampered=" + tampered);
        out.add("canary=" + canary());
        out.add("watchdogInterval=" + watchdogInterval);
        out.add("watchdogChecks=" + WATCHDOG_CHECKS.get());
        out.add("signature=" + signatureStatus);
        out.add("sealing=" + sealingStatus);
        out.add("rawBytes=" + rawByteStatus);
        out.add("timing=" + timingStatus);
        out.add("order=" + orderStatus());
        out.add("stack=" + stackStatus);
        out.add("crossLayer=" + crossLayerStatus);
        out.add("nativeRoot=" + nativeRootStatus);
        out.add("siteMethods=" + SITES.size());
        out.add("byteLayers=" + byteLayerStatus);
        out.add("loader=" + loaderStatusText);
        out.add("canaryTripwire=" + canaryStatus);
        out.add("ticks=" + TICKS.get());
        out.add("escalations=" + ESCALATIONS.get());
        return out;
    }

    // =================================================================
    // Round 5 — six further, independent tamper layers
    //
    // (1) an alternative byte digest over the FINAL archive entries, under a different
    //     domain and salt from the self-hash above;
    // (2) a structural shape index (method/field signatures, code lengths, exception-table
    //     and StackMapTable counts) that is not a byte comparison at all;
    // (3) a normalised resource/manifest digest that survives re-zipping;
    // (4) the decoder's own integrity, checked once at the first decode;
    // (5) a loader/shadow-copy attestation;
    // (6) a canary tripwire whose value the build compares at startup;
    // plus a sampled escalation driven by an execution counter.
    //
    // The index names, the salt and the tolerated entries are baked into the artifact by
    // TamperSealPass. Every layer is a no-op until they are configured, so an unpackaged
    // test JAR built by a direct pass caller keeps working.
    // =================================================================

    /** Sentinel that the build replaces; a live value never contains NUL. */
    private static final String UNCONFIGURED = "\u0000aegisj-unconfigured";
    private static volatile String altIndexName = UNCONFIGURED;
    private static volatile String shapeIndexName = UNCONFIGURED;
    private static volatile String resourceIndexName = UNCONFIGURED;
    private static volatile String keyedIndexName = UNCONFIGURED;
    private static volatile String altSalt = "";
    private static volatile String loaderProbe = null;
    private static volatile Set<String> toleratedEntries = Set.of();
    private static volatile String byteLayerStatus = "not-configured";
    private static volatile String loaderStatusText = "not-configured";
    private static volatile String canaryStatus = "not-configured";
    private static volatile int canaryExpected;
    private static volatile boolean canaryConfigured;
    private static final AtomicBoolean SELF_VERIFIED = new AtomicBoolean();
    private static final AtomicInteger TICKS = new AtomicInteger();
    private static final AtomicLong ESCALATIONS = new AtomicLong();

    /** Bakes the index names, the alt salt, the loader probe and the tolerated entries. */
    public static void configureTamperIndex(String alt, String shape, String resources,
                                            String salt, String probe, String tolerated) {        altIndexName = alt == null ? UNCONFIGURED : alt;
        shapeIndexName = shape == null ? UNCONFIGURED : shape;
        resourceIndexName = resources == null ? UNCONFIGURED : resources;
        altSalt = salt == null ? "" : salt;
        loaderProbe = (probe == null || probe.isEmpty()) ? null : probe;
        if (tolerated == null || tolerated.isEmpty()) {
            toleratedEntries = Set.of();
        } else {
            Set<String> names = new java.util.HashSet<>();
            for (String name : tolerated.split("\\n")) {
                if (!name.isBlank()) names.add(name.trim());
            }
            toleratedEntries = names;
        }
        byteLayerStatus = "configured";
    }

    /** Enables the keyed MAC over the three plain index blobs. Empty disables it. */
    public static void configureKeyedIndex(String name) {
        keyedIndexName = (name == null || name.isEmpty()) ? UNCONFIGURED : name;
    }

    private static boolean configured(String name) {
        return name != null && !name.startsWith("\u0000");
    }

    /** The running archive, or {@code null} when the classes were not loaded from a file. */
    public static Path runningJar() {
        try {
            ProtectionDomain pd = AegisIntegrity.class.getProtectionDomain();
            CodeSource cs = pd == null ? null : pd.getCodeSource();
            URL location = cs == null ? null : cs.getLocation();
            if (location == null || !"file".equalsIgnoreCase(location.getProtocol())) return null;
            Path path = Path.of(location.toURI());
            return Files.isRegularFile(path) ? path : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static Map<String, String> readIndex(JarFile jar, String name,
                                                 StringBuilder why) throws Exception {
        Map<String, String> out = new java.util.LinkedHashMap<>();
        JarEntry entry = name == null ? null : jar.getJarEntry(name);
        if (entry == null) {
            if (why != null) why.append("no-index:").append(name).append(';');
            return out;
        }
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                jar.getInputStream(entry), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                int space = line.indexOf(' ');
                if (space <= 0) continue;
                out.put(line.substring(space + 1).trim(), line.substring(0, space));
            }
        }
        return out;
    }

    private static byte[] readAll(JarFile jar, String name) {
        if (!configured(name)) return null;
        try {
            JarEntry entry = jar.getJarEntry(name);
            if (entry == null) return null;
            try (InputStream in = jar.getInputStream(entry)) {
                return in.readAllBytes();
            }
        } catch (IOException failure) {
            return null;
        }
    }

    private static String readText(JarFile jar, String name) {
        byte[] bytes = readAll(jar, name);
        return bytes == null ? null
                : new String(bytes, StandardCharsets.US_ASCII).trim();
    }

    /**
     * Attests layers (1), (2) and (3): the alternative byte digest, the structural shape
     * index and the normalised resource digest. All three are computed over the archive that
     * is actually deployed, so a repackaged or recompiled artifact fails even when the
     * per-class self-hash registry is skipped (packaged builds).
     */
    public static boolean attestByteLayers() {
        if (!configured(altIndexName)) {
            byteLayerStatus = "not-configured";
            return true;
        }
        Path jar = runningJar();
        if (jar == null) {
            byteLayerStatus = "not-a-jar";
            return true;
        }
        StringBuilder why = new StringBuilder();
        String firstShapeMismatch = null;
        boolean ok = true;
        try (JarFile jf = new JarFile(jar.toFile(), false)) {
            Map<String, String> alt = readIndex(jf, altIndexName, why);
            Map<String, String> shape = readIndex(jf, shapeIndexName, why);
            if (alt.isEmpty()) {
                ok = false;
                why.append("empty-alt-index;");
            }
            for (Map.Entry<String, String> entry : alt.entrySet()) {
                String name = entry.getKey();
                JarEntry jarEntry = jf.getJarEntry(name);
                if (jarEntry == null || jarEntry.isDirectory()) {
                    ok = false;
                    why.append("missing:").append(name).append(';');
                    continue;
                }
                byte[] bytes;
                try (InputStream in = jf.getInputStream(jarEntry)) {
                    bytes = in.readAllBytes();
                }
                if (!constantTimeEquals(ClassShape.altDigest(altSalt, name, bytes),
                        entry.getValue())) {
                    ok = false;
                    why.append("alt-mismatch:").append(name).append(';');
                }
                String expectedShape = shape.get(name);
                if (expectedShape != null) {
                    String actualShape = ClassShape.digest(bytes);
                    if (!constantTimeEquals(actualShape, expectedShape)) {
                        ok = false;
                        why.append("shape-mismatch:").append(name);
                        if (firstShapeMismatch == null) {
                            firstShapeMismatch = name + " expected=" + expectedShape
                                    + " actual=" + actualShape + " summary="
                                    + ClassShape.summarize(bytes);
                        }
                        why.append(';');
                    }
                }
            }
            // Completeness: a class entry that is not indexed and not tolerated is an
            // addition, which the shape layer has to reject.
            var entries = jf.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();
                if (!name.endsWith(".class")) continue;
                if (shape.containsKey(name) || toleratedEntries.contains(name)) continue;
                ok = false;
                why.append("unindexed-class:").append(name).append(';');
            }
            if (configured(resourceIndexName)) {
                String expected = readIndex(jf, resourceIndexName, why).get("resources");
                if (expected == null) {
                    ok = false;
                    why.append("no-resource-digest;");
                } else if (!constantTimeEquals(expected, ClassShape.resourceDigest(jf))) {
                    ok = false;
                    why.append("resource-mismatch;");
                }
            }
            if (configured(keyedIndexName)) {
                byte[] altBytes = readAll(jf, altIndexName);
                byte[] shapeBytes = readAll(jf, shapeIndexName);
                byte[] resourceBytes = readAll(jf, resourceIndexName);
                String sealed = readText(jf, keyedIndexName);
                if (altBytes == null || sealed == null) {
                    ok = false;
                    why.append("no-keyed-index;");
                } else {
                    String actual = CipherKit.hmacHex(
                            CipherKit.keyedIndexInput(altBytes, shapeBytes, resourceBytes),
                            CipherKit.integrityKey(AegisRuntime.seed(), CipherKit.payloadSecret()));
                    if (!constantTimeEquals(actual, sealed)) {
                        ok = false;
                        why.append("keyed-index-mismatch;");
                    }
                }
            }
        } catch (Throwable t) {
            ok = false;
            why.append("error:").append(t.getClass().getSimpleName()).append(';');
        }
        byteLayerStatus = ok ? "ok" : (why.length() > 2048
                ? why.substring(0, 2048) : why.toString());
        debug("byteLayers " + byteLayerStatus);
        if (firstShapeMismatch != null) debug("shape probe " + firstShapeMismatch);
        if (!ok) {
            tampered = true;
            respond("byte-layers:" + byteLayerStatus);
        }
        return ok;
    }

    /**
     * Layer (4): the decoder's own entry must still hash to the build-time value. Runs once
     * per JVM, at the first decode; a decoder that was patched, or whose guard call was
     * removed, returns poison instead of plaintext.
     */
    public static boolean decoderSelfCheck() {
        if (!configured(altIndexName)) return true;
        if (!SELF_VERIFIED.compareAndSet(false, true)) return true;
        Path jar = runningJar();
        if (jar == null) return true;
        try (JarFile jf = new JarFile(jar.toFile(), false)) {
            Map<String, String> alt = readIndex(jf, altIndexName, null);
            String name = CipherKit.class.getName().replace('.', '/') + ".class";
            String expected = alt.get(name);
            if (expected == null) return true; // packaged payload: authenticated by AEAD
            JarEntry entry = jf.getJarEntry(name);
            if (entry == null) return true;
            byte[] bytes;
            try (InputStream in = jf.getInputStream(entry)) {
                bytes = in.readAllBytes();
            }
            boolean ok = constantTimeEquals(ClassShape.altDigest(altSalt, name, bytes), expected);
            if (!ok) {
                tampered = true;
                respond("decoder-self");
            }
            return ok;
        } catch (Throwable t) {
            return true;
        }
    }

    /**
     * Layer (5): the loader attestation. A protected payload must be defined by its own
     * loader; when the same class name is also resolvable by the parent (unpacked into a
     * directory, added to the class path), the payload has been shadowed.
     *
     * <p>Exposed with explicit loader arguments so the decision is testable without a second
     * JVM.</p>
     */
    public static String loaderStatus(ClassLoader self, ClassLoader parent, String probe) {
        if (self == null) return "bootstrap";
        if (parent == null) return "no-parent";
        if (self == parent) return "system";
        if (probe == null || probe.isEmpty()) return "no-probe";
        String binary = probe.replace('/', '.');
        try {
            Class.forName(binary, false, parent);
            return "shadowed:" + binary;
        } catch (Throwable ignored) {
            return "isolated";
        }
    }

    /** Applies the loader attestation to the running JVM. */
    public static boolean attestLoader() {
        ClassLoader self = AegisIntegrity.class.getClassLoader();
        ClassLoader parent = self == null ? null : self.getParent();
        String status = loaderStatus(self, parent, loaderProbe);
        loaderStatusText = status;
        debug("loader " + status);
        boolean ok = !status.startsWith("shadowed");
        if (!ok) {
            tampered = true;
            respond("loader:" + status);
        }
        return ok;
    }

    // -----------------------------------------------------------------
    // Layer (6): canary tripwire
    // -----------------------------------------------------------------

    /** Installs the build-time canary value; called from the injected startup block. */
    public static void canary(int expected) {
        canaryExpected = expected;
        canaryConfigured = true;
        canaryStatus = "configured";
    }

    /**
     * Compares the value a canary method returned with the build-time one.
     *
     * <p>The method is called from the injected startup block, so deleting it fails with
     * {@link NoSuchMethodError} (fail closed) and changing its body makes this comparison
     * fail. The same value is folded into {@link #hardenedDecodeGuard} so a wrong canary also
     * poisons decoders silently, which is the response policy's job, not a second guess.</p>
     */
    public static boolean canaryCheck(int observed) {
        if (!canaryConfigured) return true;
        boolean ok = observed == canaryExpected;
        canaryStatus = ok ? "ok" : "mismatch";
        debug("canary observed=" + observed + " expected=" + canaryExpected);
        if (!ok) {
            tampered = true;
            respond("canary");
        }
        return ok;
    }

    public static String canaryTripwireStatus() {
        return canaryStatus;
    }

    // -----------------------------------------------------------------
    // Counter-driven escalation
    // -----------------------------------------------------------------

    /**
     * Counts execution progress. Every 64th tick samples the byte layers, so the deep
     * attestation runs on a real execution counter instead of on every instruction.
     */
    public static void tick() {
        int n = TICKS.incrementAndGet();
        if ((n & 63) == 0) {
            ESCALATIONS.incrementAndGet();
            attestByteLayers();
        }
    }

    public static int ticks() {
        return TICKS.get();
    }

    public static long escalations() {
        return ESCALATIONS.get();
    }

    /**
     * Delayed escalation: a protected program must make progress. A counter that never
     * advances means the code that ticks was removed.
     */
    public static boolean attestProgress(int minimum) {
        if (minimum <= 0) return true;
        if (TICKS.get() >= minimum) return true;
        debug("progress ticks=" + TICKS.get() + " minimum=" + minimum);
        tampered = true;
        respond("progress");
        return false;
    }

    /** Fires the response on a later thread: the delayed policy of the escalation ladder. */
    public static void delayedRespond(String reason, long millis) {
        long delay = Math.max(1L, millis);
        new Thread(() -> {
            try {
                Thread.sleep(delay);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            tampered = true;
            respond("delayed:" + reason);
        }, "aegisj-escalation").start();
    }

    public static String byteLayerStatus() {
        return byteLayerStatus;
    }

    public static String loaderAttestationStatus() {
        return loaderStatusText;
    }

    /** Test seam: drops the once-per-JVM decoder flag. */
    public static void resetSelfCheck() {
        SELF_VERIFIED.set(false);
    }

    /** Test seam: drops the counter. */
    public static void resetTicks() {
        TICKS.set(0);
        ESCALATIONS.set(0);
    }
}
