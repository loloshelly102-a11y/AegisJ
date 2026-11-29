package com.aegisj;

import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.PassContext;
import com.aegisj.core.PassManager;
import com.aegisj.core.RandomSource;
import com.aegisj.ingest.JarIngestor;
import com.aegisj.ingest.JarWriter;
import com.aegisj.ingest.Workspace;
import com.aegisj.module.PatchEmitterPass;
import com.aegisj.verify.BytecodeVerifier;
import com.aegisj.verify.VerificationHarness;
import com.aegisj.verify.VerificationResult;
import com.aegisj.verify.VerifiedArtifactPublisher;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;

/**
 * Public facade and entry point for the AegisJ JAR obfuscator.
 *
 * <p>The full pipeline is: deterministic random source, ingest, pass manager, candidate write,
 * mandatory bytecode verification with optional extended verification, atomic publication, and
 * a JSON-ish report written to {@code <output>.report.json}.</p>
 */
public final class AegisJ {

    private AegisJ() {
    }

    /**
     * Obfuscate {@code input} into {@code output} using {@code config}.
     *
     * @return an immutable {@link Report} holding the metrics snapshot and verification result
     * @throws AegisException when any pipeline stage fails
     */
    public static Report obfuscate(Path input, Path output, Config config) throws AegisException {
        long started = System.nanoTime();

        config.input = input;
        config.output = output;
        // Fail closed before any work is done. A build that binds the artifact to a
        // deployment secret cannot produce a self-contained artifact: without the secret
        // the payload, the constants, the call-site selectors and the decoder chain are
        // all undecryptable. Refusing here - rather than in the packager, which runs last -
        // keeps a misconfigured build from spending minutes on an artifact that could never
        // be launched.
        if (config.packager.payloadSecret
                && com.aegisj.rt.CipherKit.environmentMaterial().isEmpty()) {
            throw new AegisException("packager.payloadSecret is enabled but no deployment "
                    + "secret is available: set the '" + com.aegisj.rt.CipherKit.ENV_PROPERTY
                    + "' system property or the '" + com.aegisj.rt.CipherKit.ENV_VARIABLE
                    + "' environment variable");
        }
        // ITEM A: configure the build JVM's native-root features identically to the
        // injected bootstrap (IPackager.configureNativeInBootstrap) so CipherKit keys and
        // AegisVM opcode masks are computed in the same domain on both sides.
        com.aegisj.nativebridge.NativeRoot.configure(
                config.nativeCfg.libraryDir, config.nativeCfg.libraryName);
        com.aegisj.rt.AegisRuntime.configureNative(config.constants.chachaNativeRoot,
                config.packager.nativeBootstrap, config.virtualizer.nativeInterpreter);
        // The build seed stays public and deterministic. Cryptography uses an independent
        // per-build root unless a test or reproducible build pipeline pins it explicitly.
        if (config.protectionSeed == null) {
            config.protectionSeed = new SecureRandom().nextLong();
        }
        // Wire the four previously-unused build modes. The same call is appended to the
        // injected CipherKit initializer by IPackager, so build-time encryption and injected
        // runtime decryption always select the same key/IV/algorithm/archive domain. The
        // non-secret build identifier is deliberately left untouched.
        com.aegisj.rt.CipherKit.configureBuildModes(
                config.constants.keyFromEnvironment,
                config.constants.nonzeroDerivedIv,
                config.constants.runtimeAlgorithmStrings,
                config.packager.archiveEncryption,
                config.packager.payloadSecret);
        // The payload key derivation mixes in a per-build salt whose two halves live in two
        // different protector classes. Configure the build JVM before any pass encrypts a
        // payload fragment, so build-time and runtime keys are identical.
        com.aegisj.module.IPackager.configureBuildSaltHalves(config.cryptographicSeed());
        RandomSource random = new RandomSource(config.seed);
        Workspace workspace = JarIngestor.ingest(input);
        // Budget baseline: the size of the untouched input. The result is compared with
        // it after the pipeline, so a configuration cannot ship an artifact that left the
        // configured envelope.
        com.aegisj.core.BudgetPolicy.Totals baselineTotals =
                com.aegisj.core.BudgetPolicy.measure(workspace);
        java.util.Map<String, String> baselineDigests =
                com.aegisj.core.BudgetPolicy.digestClasses(workspace);
        long inputBytes = -1;
        try {
            inputBytes = Files.size(input);
        } catch (IOException ignored) {
            // The size is optional; the other budgets still apply.
        }
        // Annotation-driven protection scope: translate protect.includeAnnotation /
        // protect.excludeAnnotation into the ordinary exclusion lists every pass honours.
        int scoped = com.aegisj.core.ProtectionScope.apply(workspace, config);
        if (scoped > 0 && config.verbose) {
            System.out.println("[aegisj] protection scope: " + scoped
                    + " classes/members excluded by annotation");
        }
        PassContext ctx = new PassContext(workspace, config, random);

        new PassManager().run(ctx);
        // Item F: emitted adversarial shapes are added after the pipeline so their exact
        // detection-signatures are not rewritten by renaming, folding or peephole cleanup.
        // The pass is opted in by FORTRESS (or -Daegisj.patches.emitted=true) only.
        PatchEmitterPass emitterPass = new PatchEmitterPass();
        if (emitterPass.enabled(config)) {
            emitterPass.apply(ctx);
            ctx.metrics.increment("passes.executed");
        }
        Path target = output.toAbsolutePath().normalize();
        Path candidate;
        try {
            Files.createDirectories(target.getParent());
            candidate = Files.createTempFile(target.getParent(), target.getFileName() + ".candidate-", ".jar");
        } catch (IOException e) {
            throw new AegisException("Cannot create candidate artifact for " + output, e);
        }
        JarWriter.write(workspace, candidate, config);
        // Round 5: the archive-level tamper indices are computed over the written file, so
        // they cover the artifact that is deployed rather than the pipeline's in-memory view.
        // They must be written before the whole-JAR digest, which authenticates them in turn.
        com.aegisj.module.TamperSealPass.sealJar(candidate);
        // ITEM I: the whole-jar digest can only be computed after the final ZIP exists.
        if (config.constants.statefulDecoders) {
            com.aegisj.module.StatefulDecoderPass.sealJar(candidate);
        }

        // Budget check: the artifact must stay inside the configured envelope. The check
        // runs after the JAR exists, because the JAR size is one of the budgets.
        java.util.List<String> budgetViolations = new ArrayList<>();
        com.aegisj.core.BudgetPolicy.Totals resultTotals =
                com.aegisj.core.BudgetPolicy.measure(workspace);
        long outputBytes = -1;
        try {
            outputBytes = Files.size(candidate);
        } catch (IOException ignored) {
            // optional budget
        }
        com.aegisj.core.BudgetPolicy.Result budget =
                com.aegisj.core.BudgetPolicy.verify(config.budgets, baselineTotals,
                        resultTotals, inputBytes, outputBytes);
        budgetViolations.addAll(budget.violations());
        budgetViolations.addAll(com.aegisj.core.BudgetPolicy.checkAbsoluteLimits(
                config.budgets, workspace));
        budgetViolations.addAll(com.aegisj.core.BudgetPolicy.checkCoverage(config.budgets,
                baselineDigests, com.aegisj.core.BudgetPolicy.digestClasses(workspace)));
        if (!budgetViolations.isEmpty()) {
            ctx.metrics.increment("budgets.violations", budgetViolations.size());
            // Only the first violations are reported: a build that misses every limit
            // would otherwise print thousands of lines.
            int shown = Math.min(budgetViolations.size(), 10);
            StringBuilder message = new StringBuilder("Budget violation: ");
            for (int i = 0; i < shown; i++) {
                if (i > 0) message.append("; ");
                message.append(budgetViolations.get(i));
            }
            if (budgetViolations.size() > shown) {
                message.append("; ... and ").append(budgetViolations.size() - shown)
                        .append(" more");
            }
            // Every kind of violation is fatal when the policy says so - the growth
            // limits, the absolute limits and the coverage floor alike.
            if (config.budgets.failOnExceeded) {
                throw new AegisException(message.toString());
            }
            System.err.println("[aegisj] warning: " + message);
        }

        BytecodeVerifier.Result bytecode = BytecodeVerifier.verify(candidate);
        if (!bytecode.ok()) {
            throw new AegisException("Bytecode verification failed for " + candidate + ": "
                    + String.join("; ", bytecode.diagnostics()));
        }
        VerificationResult verification = config.verify.enabled
                ? VerificationHarness.verify(candidate, config, ctx)
                : VerificationResult.bytecodeOnly(bytecode);
        if (!verification.passed()) {
            throw new AegisException("Verification failed for candidate " + candidate + ": " + verification);
        }
        BytecodeVerifier.Result published = VerifiedArtifactPublisher.publish(candidate, output);
        if (!published.ok()) {
            throw new AegisException("Bytecode verification failed for " + candidate + ": "
                    + String.join("; ", published.diagnostics()));
        }

        // The canary is also written outside the JAR so a release pipeline can record it.
        if (config.bait.canary && config.canaryFile != null) {
            try {
                String marker = "AEGISJ-CANARY-"
                        + Long.toHexString(com.aegisj.rt.CipherKit.mix(config.seed, "canary"));
                Files.writeString(config.canaryFile, marker, StandardCharsets.UTF_8);
            } catch (IOException ignored) {
                // in-JAR canary is authoritative; an unwritable sidecar is not fatal
            }
        }

        long elapsedMs = (System.nanoTime() - started) / 1_000_000L;
        Report report = new Report(input, output, ctx.metrics.snapshot(), verification, elapsedMs);

        Path reportPath = Path.of(output.toString() + ".report.json");
        try {
            Files.writeString(reportPath, report.toJson(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new AegisException("Cannot write report: " + reportPath, e);
        }

        System.out.printf("[aegisj] %s -> %s in %d ms (%d passes)%n",
                input, output, elapsedMs, ctx.metrics.get("passes.executed"));
        System.out.println("[aegisj] report: " + reportPath);
        if (verification != null) {
            System.out.println("[aegisj] verification: " + verification);
        }
        if (config.verbose) {
            report.metrics().forEach((key, value) ->
                    System.out.printf("[aegisj]   %-36s %d%n", key, value));
        }
        return report;
    }

    /** CLI entry point. Exit codes: 0 ok, 2 usage error, 3 processing error. */
    public static void main(String[] args) {
        Cli cli;
        try {
            cli = Cli.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println("[aegisj] usage error: " + e.getMessage());
            Cli.printUsage();
            System.exit(2);
            return;
        }

        if (cli.help()) {
            Cli.printUsage();
            return;
        }

        if (cli.patches()) {
            System.out.println(com.aegisj.patches.PatchCatalog.summary());
            System.out.println(com.aegisj.patches.PatchCatalog.coverageReport());
            return;
        }

        if (cli.emitted()) {
            System.out.println(com.aegisj.patches.PatchCatalog.emitterCoverageReport());
            return;
        }

        try {
            obfuscate(cli.input(), cli.output(), cli.config());
            System.exit(0);
        } catch (Exception e) {
            System.err.println("[aegisj] processing error: " + e.getMessage());
            if (cli.config().verbose) e.printStackTrace(System.err);
            System.exit(3);
        }
    }

    /** Immutable snapshot of one obfuscation run. */
    public static final class Report {
        private final Path input;
        private final Path output;
        private final Map<String, Long> metrics;
        private final VerificationResult verification;
        private final long elapsedMs;

        public Report(Path input, Path output, Map<String, Long> metrics,
                      VerificationResult verification, long elapsedMs) {
            this.input = input;
            this.output = output;
            this.metrics = Map.copyOf(metrics);
            this.verification = verification;
            this.elapsedMs = elapsedMs;
        }

        public Path input() {
            return input;
        }

        public Path output() {
            return output;
        }

        /** Snapshot of every counter/timing recorded by the passes. */
        public Map<String, Long> metrics() {
            return metrics;
        }

        /** Mandatory bytecode result, extended when {@code config.verify.enabled} was true. */
        public VerificationResult verification() {
            return verification;
        }

        public long elapsedMs() {
            return elapsedMs;
        }

        /** JSON-ish report: plain string building, no external JSON library. */
        public String toJson() {
            StringBuilder sb = new StringBuilder();
            sb.append("{\n");
            sb.append("  \"input\": \"").append(escape(String.valueOf(input))).append("\",\n");
            sb.append("  \"output\": \"").append(escape(String.valueOf(output))).append("\",\n");
            sb.append("  \"elapsedMs\": ").append(elapsedMs).append(",\n");
            sb.append("  \"metrics\": {\n");
            int i = 0;
            for (Map.Entry<String, Long> entry : metrics.entrySet()) {
                sb.append("    \"").append(escape(entry.getKey())).append("\": ")
                        .append(entry.getValue());
                if (++i < metrics.size()) sb.append(',');
                sb.append('\n');
            }
            sb.append("  },\n");
            sb.append("  \"verification\": ");
            if (verification == null) {
                sb.append("null\n");
            } else {
                sb.append("{\n");
                sb.append("    \"passed\": ").append(verification.passed()).append(",\n");
                sb.append("    \"resistanceScore\": ").append(verification.resistanceScore()).append(",\n");
                sb.append("    \"resistanceThreshold\": ").append(verification.resistanceThreshold()).append(",\n");
                sb.append("    \"bytecodeOk\": ").append(verification.bytecodeOk()).append(",\n");
                sb.append("    \"classesVerified\": ").append(verification.classesVerified()).append(",\n");
                sb.append("    \"diagnostics\": [");
                for (int j = 0; j < verification.diagnostics().size(); j++) {
                    if (j > 0) sb.append(", ");
                    sb.append('"').append(escape(verification.diagnostics().get(j))).append('"');
                }
                sb.append("],\n");
                sb.append("    \"regressionOk\": ").append(verification.regressionOk()).append(",\n");
                sb.append("    \"tamperSimulated\": ").append(verification.tamperSimulated()).append(",\n");
                sb.append("    \"tamperOk\": ").append(verification.tamperOk()).append('\n');
                sb.append("  }\n");
            }
            sb.append("}\n");
            return sb.toString();
        }

        private static String escape(String value) {
            StringBuilder sb = new StringBuilder(value.length());
            for (int i = 0; i < value.length(); i++) {
                char c = value.charAt(i);
                switch (c) {
                    case '"' -> sb.append("\\\"");
                    case '\\' -> sb.append("\\\\");
                    case '\n' -> sb.append("\\n");
                    case '\r' -> sb.append("\\r");
                    case '\t' -> sb.append("\\t");
                    default -> {
                        if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                        else sb.append(c);
                    }
                }
            }
            return sb.toString();
        }

        @Override
        public String toString() {
            return "Report{input=" + input + ", output=" + output + ", elapsedMs=" + elapsedMs
                    + ", verification=" + verification + ", metrics=" + metrics.size() + "}";
        }
    }
}
