package com.aegisj.verify;

import java.util.List;

/**
 * Immutable outcome of the post-obfuscation {@link VerificationHarness} run.
 *
 * <p>A run passes when every class in the sealed artifact verifies, the decompiler-resistance
 * score meets the configured threshold, the regression check succeeds, and — when tamper
 * simulation was requested — the configured
 * integrity protections were confirmed present ({@link TamperSimulator} returns {@code true}
 * exactly when detection is expected). In CI mode the bundled adversary harness additionally
 * runs; when {@code failOnReadableDecompilation} is set, any protected method recovered to
 * readable source by a decompiler fails verification.</p>
 */
public final class VerificationResult {
    private final int resistanceScore;
    private final int resistanceThreshold;
    private final boolean regressionOk;
    private final boolean tamperOk;
    private final boolean tamperSimulated;
    private final boolean readableDecompilation;
    private final boolean failOnReadableDecompilation;
    private final String adversaryReportPath;
    private final boolean bytecodeOk;
    private final int classesVerified;
    private final List<String> diagnostics;
    private final boolean passed;

    public VerificationResult(int resistanceScore,
                              int resistanceThreshold,
                              boolean regressionOk,
                              boolean tamperOk,
                              boolean tamperSimulated) {
        this(resistanceScore, resistanceThreshold, regressionOk, tamperOk, tamperSimulated,
                false, false, null);
    }

    public VerificationResult(int resistanceScore,
                              int resistanceThreshold,
                              boolean regressionOk,
                              boolean tamperOk,
                              boolean tamperSimulated,
                              boolean readableDecompilation,
                              boolean failOnReadableDecompilation,
                              String adversaryReportPath) {
        this(resistanceScore, resistanceThreshold, regressionOk, tamperOk, tamperSimulated,
                readableDecompilation, failOnReadableDecompilation, adversaryReportPath,
                true, 0, List.of());
    }

    public VerificationResult(int resistanceScore,
                              int resistanceThreshold,
                              boolean regressionOk,
                              boolean tamperOk,
                              boolean tamperSimulated,
                              boolean readableDecompilation,
                              boolean failOnReadableDecompilation,
                              String adversaryReportPath,
                              boolean bytecodeOk,
                              int classesVerified,
                              List<String> diagnostics) {
        this.resistanceScore = resistanceScore;
        this.resistanceThreshold = resistanceThreshold;
        this.regressionOk = regressionOk;
        this.tamperOk = tamperOk;
        this.tamperSimulated = tamperSimulated;
        this.readableDecompilation = readableDecompilation;
        this.failOnReadableDecompilation = failOnReadableDecompilation;
        this.adversaryReportPath = adversaryReportPath;
        this.bytecodeOk = bytecodeOk;
        this.classesVerified = classesVerified;
        this.diagnostics = List.copyOf(diagnostics);
        this.passed = bytecodeOk
                && resistanceScore >= resistanceThreshold
                && regressionOk
                && (!tamperSimulated || tamperOk)
                && !(failOnReadableDecompilation && readableDecompilation);
    }

    public static VerificationResult bytecodeOnly(BytecodeVerifier.Result bytecode) {
        return new VerificationResult(0, 0, true, false, false,
                false, false, null, bytecode.ok(), bytecode.classesVerified(), bytecode.diagnostics());
    }

    public int resistanceScore() {
        return resistanceScore;
    }

    public int resistanceThreshold() {
        return resistanceThreshold;
    }

    public boolean regressionOk() {
        return regressionOk;
    }

    public boolean tamperOk() {
        return tamperOk;
    }

    public boolean tamperSimulated() {
        return tamperSimulated;
    }

    public boolean readableDecompilation() {
        return readableDecompilation;
    }

    public boolean failOnReadableDecompilation() {
        return failOnReadableDecompilation;
    }

    public String adversaryReportPath() {
        return adversaryReportPath;
    }

    public boolean bytecodeOk() {
        return bytecodeOk;
    }

    public int classesVerified() {
        return classesVerified;
    }

    public List<String> diagnostics() {
        return diagnostics;
    }

    public boolean passed() {
        return passed;
    }

    @Override
    public String toString() {
        return "VerificationResult{" +
                "passed=" + passed +
                ", score=" + resistanceScore + "/" + resistanceThreshold +
                ", bytecode=" + (bytecodeOk ? "ok" : "FAIL") + "/" + classesVerified +
                ", regression=" + (regressionOk ? "ok" : "FAIL") +
                ", tamper=" + (!tamperSimulated ? "skipped"
                : (tamperOk ? "detection-expected" : "NOT-CONFIGURED")) +
                ", readableDecompilation=" + readableDecompilation +
                (adversaryReportPath == null ? "" : ", adversaryReport=" + adversaryReportPath) +
                '}';
    }
}
