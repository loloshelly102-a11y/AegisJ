package com.aegisj;

import com.aegisj.rt.AegisBootstrap;
import com.aegisj.rt.AegisIntegrity;
import com.aegisj.rt.AegisRuntime;

import java.io.File;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** Focused plain-Java checks for opt-in runtime integrity enforcement. */
public final class IntegrityEnforcementTest {
    private static final String WATCHDOG_THREAD = "aegisj-integrity-watchdog";
    private static final String MISSING_CLASS = "aegisj/missing/IntegrityFixture";
    private static int checks;
    private static int failures;

    private IntegrityEnforcementTest() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0) {
            runChildMode(args[0]);
            return;
        }

        try {
            run("enforcement off preserves missing-registry and missing-class behavior",
                    IntegrityEnforcementTest::legacyMissingInputs);
            run("enforcement on rejects missing inputs and records tampering",
                    IntegrityEnforcementTest::enforcedMissingInputs);
            run("enforcement coerces silent policy zero", IntegrityEnforcementTest::policyCoercion);
            run("environment checks enforce raw mismatch and expected sealing",
                    IntegrityEnforcementTest::environmentFailures);
            run("unsigned JARs remain diagnostic", IntegrityEnforcementTest::unsignedJar);
            run("watchdog startup remains opt-in", IntegrityEnforcementTest::watchdogOptIn);
            run("watchdog child repeats checks with one daemon thread",
                    IntegrityEnforcementTest::watchdogChildProcess);
            run("first watchdog sample remains immediate", IntegrityEnforcementTest::firstSample);
            run("bootstrap honors a failed verification", IntegrityEnforcementTest::bootstrapFailure);
            run("bootstrap default response remains silent", IntegrityEnforcementTest::bootstrapSilent);
        } finally {
            resetRuntime();
            AegisRuntime.started = false;
        }

        System.out.printf("%n[integrity-enforcement] %d checks, %d failures%n", checks, failures);
        if (failures != 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static void legacyMissingInputs() throws Exception {
        resetRuntime();
        AegisIntegrity.configureItemH(0, 0, 1);
        check("missing raw registry is accepted when enforcement is off", AegisIntegrity.verifyRawBytes());

        AegisIntegrity.register(MISSING_CLASS, "0".repeat(64));
        check("missing registered class is skipped when enforcement is off", AegisIntegrity.verifyAll());
        check("legacy missing inputs do not mark tampering", !AegisIntegrity.isTampered());
    }

    private static void enforcedMissingInputs() throws Exception {
        resetRuntime();
        AegisIntegrity.configureEnforcement(true);
        AegisIntegrity.configureItemH(0, 0, 1);
        check("empty class registry fails when enforcement is on", !AegisIntegrity.verifyAll());
        check("empty class registry records tampering", AegisIntegrity.isTampered());
        setTampered(false);
        check("missing raw registry fails when enforcement is on", !AegisIntegrity.verifyRawBytes());

        boolean responded = false;
        try {
            AegisIntegrity.checkEnvironment();
        } catch (IllegalStateException expected) {
            responded = expected.getMessage().contains("environment");
        }
        check("missing raw registry invokes the response path", responded);
        check("missing raw registry is recorded as a mismatch",
                "mismatch".equals(AegisIntegrity.lastRawByteStatus()));
        check("raw enforcement records tampering", AegisIntegrity.isTampered());

        setTampered(false);
        AegisIntegrity.register(MISSING_CLASS, "0".repeat(64));
        check("missing registered class fails when enforcement is on", !AegisIntegrity.verifyAll());
        check("missing class enforcement records tampering", AegisIntegrity.isTampered());
    }

    private static void policyCoercion() throws Exception {
        resetRuntime();
        AegisIntegrity.configureEnforcement(true);
        check("configureEnforcement(true) upgrades policy zero", policy() == 1);

        AegisIntegrity.setPolicy(0);
        check("setPolicy(0) cannot disable enforcement response", policy() == 1);
        for (int value : new int[]{1, 2, 3}) {
            AegisIntegrity.setPolicy(value);
            check("policy " + value + " is preserved under enforcement", policy() == value);
        }

        AegisIntegrity.configureEnforcement(false);
        AegisIntegrity.setPolicy(0);
        check("policy zero is restored when enforcement is off", policy() == 0);
    }

    private static void environmentFailures() throws Exception {
        Path work = Files.createTempDirectory("aegisj-integrity-env-");
        try {
            Files.writeString(work.resolve("payload.txt"), "actual payload", StandardCharsets.UTF_8);
            Path meta = Files.createDirectory(work.resolve("META-INF"));
            Files.writeString(meta.resolve("aegisj-raw.sha256"),
                    "0".repeat(64) + "  payload.txt\n", StandardCharsets.UTF_8);

            ChildResult child = runChild("environment-child", work.toString());
            check("environment child exits promptly", !child.timedOut() && child.exitCode() == 0,
                    child.output());
            check("raw mismatch and expected sealing invoke enforcement",
                    child.output().contains("ENVIRONMENT_OK"), child.output());
        } finally {
            Files.deleteIfExists(work.resolve("payload.txt"));
            Files.deleteIfExists(work.resolve("META-INF/aegisj-raw.sha256"));
            Files.deleteIfExists(work.resolve("META-INF"));
            Files.deleteIfExists(work);
        }
    }

    private static void unsignedJar() throws Exception {
        ChildResult child = runChild("unsigned-child", null);
        check("unsigned-environment child exits promptly", !child.timedOut() && child.exitCode() == 0,
                child.output());
        check("unsigned JAR does not invoke enforcement", child.output().contains("UNSIGNED_OK"),
                child.output());
    }

    private static void watchdogOptIn() throws Exception {
        resetRuntime();
        AegisIntegrity.configureWatchdog(1);
        AegisIntegrity.startWatchdog();
        check("disabled enforcement does not start a watchdog", watchdogThreads() == 0);

        AegisIntegrity.configureEnforcement(true);
        AegisIntegrity.configureWatchdog(0);
        AegisIntegrity.startWatchdog();
        check("zero sampling interval does not start a watchdog", watchdogThreads() == 0);
    }

    private static void watchdogChildProcess() throws Exception {
        ChildResult child = runChild("watchdog-child", null);
        check("daemon watchdog child exits promptly", !child.timedOut() && child.exitCode() == 0,
                child.output());
        check("scheduler repeats checks without manual watchdog calls",
                child.output().contains("WATCHDOG_OK"), child.output());
        check("repeated startup creates one daemon thread",
                child.output().contains("threads=1") && child.output().contains("daemon=true"),
                child.output());
    }

    private static void firstSample() throws Exception {
        resetRuntime();
        AegisIntegrity.configureWatchdog(32);
        AegisIntegrity.watchdog();
        check("first watchdog call verifies immediately", AegisIntegrity.watchdogChecks() == 1);
        AegisIntegrity.watchdog();
        check("later watchdog call still honors the sample interval",
                AegisIntegrity.watchdogChecks() == 1);
    }

    private static void bootstrapFailure() throws Exception {
        resetRuntime();
        AegisIntegrity.register(MISSING_CLASS + "#name", "0".repeat(64));
        AegisIntegrity.setPolicy(1);

        boolean responded = false;
        try {
            AegisBootstrap.main(new String[0]);
        } catch (IllegalStateException expected) {
            responded = expected.getMessage().contains("integrity");
        }
        check("bootstrap responds to verifyAll() failure", responded);
    }

    private static void bootstrapSilent() throws Exception {
        resetRuntime();
        AegisIntegrity.register(MISSING_CLASS + "#name", "0".repeat(64));
        System.setProperty("aegisj.main", NoopMain.class.getName());
        System.setProperty("aegisj.hiddenClass", "false");
        System.clearProperty("aegisj.test.bootstrap.ran");
        try {
            AegisBootstrap.main(new String[0]);
            check("default policy lets bootstrap continue after verification failure",
                    "true".equals(System.getProperty("aegisj.test.bootstrap.ran")));
            check("default response still records tampering", AegisIntegrity.isTampered());
        } finally {
            System.clearProperty("aegisj.main");
            System.clearProperty("aegisj.hiddenClass");
            System.clearProperty("aegisj.test.bootstrap.ran");
        }
    }

    private static void runChildMode(String mode) throws Exception {
        switch (mode) {
            case "environment-child" -> environmentChild();
            case "unsigned-child" -> unsignedChild();
            case "watchdog-child" -> watchdogChild();
            default -> throw new IllegalArgumentException("Unknown child mode: " + mode);
        }
    }

    private static void environmentChild() {
        AegisIntegrity.configureItemH(1, 1, 1);
        boolean responded = false;
        try {
            AegisIntegrity.checkEnvironment();
        } catch (IllegalStateException expected) {
            responded = expected.getMessage().contains("environment");
        }
        require(responded, "environment failure did not invoke the response path");
        require("mismatch".equals(AegisIntegrity.lastRawByteStatus()), "raw mismatch was not recorded");
        require("unsealed".equals(AegisIntegrity.lastSealingStatus()), "unsealed package was not recorded");
        require(AegisIntegrity.lastSignatureStatus().contains("unsigned"),
                "unsigned status changed: " + AegisIntegrity.lastSignatureStatus());
        require(AegisIntegrity.isTampered(), "environment failure did not record tampering");
        System.out.println("ENVIRONMENT_OK");
    }

    private static void unsignedChild() {
        AegisIntegrity.configureItemH(1, 0, 0);
        AegisIntegrity.checkEnvironment();
        require(AegisIntegrity.lastSignatureStatus().contains("unsigned"),
                "expected unsigned diagnostic: " + AegisIntegrity.lastSignatureStatus());
        require(!AegisIntegrity.isTampered(), "unsigned JAR was treated as tampering");
        System.out.println("UNSIGNED_OK");
    }

    private static void watchdogChild() throws Exception {
        AegisRuntime.markStarted();
        AegisIntegrity.configureWatchdog(1);
        for (int i = 0; i < 8; i++) AegisIntegrity.startWatchdog();

        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (AegisIntegrity.watchdogChecks() < 3 && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        require(AegisIntegrity.watchdogChecks() >= 3,
                "periodic checks did not run: " + AegisIntegrity.watchdogChecks());
        List<Thread> threads = Thread.getAllStackTraces().keySet().stream()
                .filter(thread -> WATCHDOG_THREAD.equals(thread.getName()))
                .toList();
        require(threads.size() == 1, "expected one watchdog thread, got " + threads.size());
        require(threads.get(0).isDaemon(), "watchdog thread is not a daemon");
        System.out.printf("WATCHDOG_OK checks=%d threads=%d daemon=%s%n",
                AegisIntegrity.watchdogChecks(), threads.size(), threads.get(0).isDaemon());
    }

    private static ChildResult runChild(String mode, String extraClasspath) throws Exception {
        Path java = Path.of(System.getProperty("java.home"), "bin", "java");
        if (Files.notExists(java)) java = Path.of(System.getProperty("java.home"), "bin", "java.exe");
        String classpath = System.getProperty("java.class.path");
        if (extraClasspath != null) classpath += File.pathSeparator + extraClasspath;

        List<String> command = new ArrayList<>();
        command.add(java.toString());
        command.add("-Daegisj.integrity.enforce=true");
        command.add("-cp");
        command.add(classpath);
        command.add(IntegrityEnforcementTest.class.getName());
        command.add(mode);
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        boolean exited = process.waitFor(10, TimeUnit.SECONDS);
        if (!exited) {
            process.destroyForcibly();
            process.waitFor(5, TimeUnit.SECONDS);
        }
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ChildResult(process.exitValue(), output, !exited);
    }

    private static void resetRuntime() throws Exception {
        AegisIntegrity.configureEnforcement(false);
        AegisIntegrity.setPolicy(0);
        AegisIntegrity.configureWatchdog(0);
        AegisIntegrity.configureItemH(0, 0, 0);
        System.clearProperty("aegisj.watchdog.interval");
        registry().clear();
        ((AtomicInteger) field("SAMPLE")).set(0);
        ((AtomicLong) field("WATCHDOG_CHECKS")).set(0);
        setTampered(false);
        AegisRuntime.started = true;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, String> registry() throws Exception {
        return (Map<String, String>) field("REGISTRY");
    }

    private static int policy() throws Exception {
        return (Integer) field("policy");
    }

    private static void setTampered(boolean value) throws Exception {
        Field field = AegisIntegrity.class.getDeclaredField("tampered");
        field.setAccessible(true);
        field.setBoolean(null, value);
    }

    private static Object field(String name) throws Exception {
        Field field = AegisIntegrity.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(null);
    }

    private static long watchdogThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(thread -> WATCHDOG_THREAD.equals(thread.getName()))
                .count();
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void run(String name, Check check) {
        try {
            check.run();
            check(name, true);
        } catch (Throwable failure) {
            System.out.println("[integrity-enforcement] " + name + " -> " + failure);
            check(name, false);
        }
    }

    private static void check(String name, boolean passed) {
        check(name, passed, null);
    }

    private static void check(String name, boolean passed, String detail) {
        checks++;
        if (passed) {
            System.out.println("[PASS] " + name);
        } else {
            failures++;
            System.out.println("[FAIL] " + name + (detail == null ? "" : ": " + detail));
        }
    }

    public static final class NoopMain {
        private NoopMain() {
        }

        public static void main(String[] args) {
            System.setProperty("aegisj.test.bootstrap.ran", "true");
        }
    }

    private record ChildResult(int exitCode, String output, boolean timedOut) {
    }

    @FunctionalInterface
    private interface Check {
        void run() throws Exception;
    }
}
