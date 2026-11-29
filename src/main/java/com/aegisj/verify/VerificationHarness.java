package com.aegisj.verify;

import com.aegisj.adversary.AdversaryReport;
import com.aegisj.adversary.AdversaryRunner;
import com.aegisj.core.AegisException;
import com.aegisj.core.Config;
import com.aegisj.core.PassContext;

import java.nio.file.Path;

/**
 * Orchestrates the post-obfuscation verification steps defined in plan.md section 2.8:
 * decompiler-resistance scoring, regression/smoke testing, tamper simulation and — in CI mode —
 * the bundled adversary harness (plan.md part 4 / section 8).
 *
 * <p>CI mode is {@code CI=true} or {@code verify.ciMode=true}; it turns on
 * {@code verify.runExternalTools}. The harness really spawns each vendored decompiler,
 * deobfuscator and dynamic probe; BLOCKED tools are reported with the exact build error.</p>
 */
public final class VerificationHarness {

    private VerificationHarness() {
    }

    /**
     * Run all configured verification steps and combine them into one result.
     *
     * @param outputJar the JAR produced by {@code JarWriter.write}
     * @param config    the effective configuration
     * @param ctx       the pass context (used for the class-count summary)
     * @return the combined verification result
     * @throws AegisException when the resistance score cannot be computed at all
     */
    public static VerificationResult verify(Path outputJar, Config config, PassContext ctx)
            throws AegisException {
        BytecodeVerifier.Result bytecode = BytecodeVerifier.verify(outputJar);
        if (!bytecode.ok()) {
            throw new AegisException("Bytecode verification failed for " + outputJar + ": "
                    + String.join("; ", bytecode.diagnostics()));
        }

        boolean ci = AdversaryRunner.ciMode(config);
        if (ci) {
            config.verify.runExternalTools = true;
        }

        boolean applicationPacked = config.packager.enabled
                && config.packager.customClassLoader
                && ctx != null
                && ctx.metrics.get("packager.encryptedClasses") > 0;
        int score = applicationPacked
                ? DecompilerResistanceScorer.score(outputJar, 1.0)
                : DecompilerResistanceScorer.score(outputJar);
        boolean regressionOk = RegressionRunner.run(config, outputJar);

        boolean tamperOk = false;
        if (config.verify.simulateTamper) {
            tamperOk = TamperSimulator.simulate(outputJar, config);
        }

        AdversaryReport adversary = AdversaryRunner.run(outputJar, config);

        VerificationResult result = new VerificationResult(
                score, config.verify.decompilerResistanceThreshold,
                regressionOk, tamperOk, config.verify.simulateTamper,
                adversary.readableDecompilation(), config.verify.failOnReadableDecompilation,
                String.valueOf(adversary.reportPath()),
                bytecode.ok(), bytecode.classesVerified(), bytecode.diagnostics());

        if (config.verbose) {
            System.out.printf("[aegisj] verify: bytecode=%d resistance=%d/%d regression=%s tamper=%s -> %s%n",
                    bytecode.classesVerified(), score, config.verify.decompilerResistanceThreshold,
                    regressionOk ? "ok" : "FAIL",
                    config.verify.simulateTamper ? (tamperOk ? "detection-expected" : "NOT-CONFIGURED") : "skipped",
                    result.passed() ? "PASS" : "FAIL");
            if (ctx != null && ctx.metrics != null) {
                System.out.printf("[aegisj] verify: pipeline classes=%d passes=%d%n",
                        ctx.workspace.classes.size(), ctx.metrics.get("passes.executed"));
            }
            if (config.verify.runExternalTools) {
                System.out.println("[aegisj] external adversary harness executed; JSON report: "
                        + adversary.reportPath());
            }
        }
        return result;
    }

    /**
     * Returns the tools the bundled adversary harness attempts in CI mode. This text is kept for
     * operators configuring a lab; the actual harness runs the tools as real processes.
     */
    public static String externalToolPlan() {
        return String.join("\n",
                "  1. CFR / jadx / Procyon / FernFlower   decompile protected methods; readable source = FAIL",
                "  2. ZKM-27 Full Deobfuscator (52 passes) parse per-stage pipeline.txt; aborts recorded",
                "  3. Diobf all Composed* pipelines      one JVM per pipeline; aborts and changes recorded",
                "  4. java-deobfuscator                  detector run on the protected artifact",
                "  5. SSVM fork + attach dumper          null-caller probe and class-byte dump detection",
                "  6. Radon / DeBogus                    BLOCKED tools are recorded with exact build errors");
    }
}
