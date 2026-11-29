package com.aegisj.patches;

import java.util.Objects;

/**
 * One concrete, source-derived hardening patch against a specific deobfuscator pass.
 *
 * <p>Entries are deliberately specific: {@code targetPass} is the exact class name used by the
 * adversary, {@code detectionSignature} is the bytecode shape it keys on, and {@code mitigation}
 * is the concrete countermeasure described in {@code plan.md} Part 3. An entry ALSO records its
 * implementation status: {@link #emitted()} means a real ASM emitter exists in
 * {@code com.aegisj.patchemit}, while a blank {@link #emitterId()} with a non-empty
 * {@link #blockedReason()} means an honest, documented blocker.</p>
 *
 * @param id                 stable identifier (e.g. {@code C1}, {@code Z6}, {@code ZKM27-01})
 * @param vendor             adversary family / tool (e.g. {@code Skidfuscator}, {@code ZKM-27})
 * @param targetPass         exact adversary pass class name
 * @param detectionSignature the shape or constant the pass matches
 * @param mitigation         the specific AegisJ countermeasure
 * @param planSection        section of {@code plan.md} that documents the patch
 * @param emitted            true when a real emitter produces the described bytecode
 * @param emitterId          emitter class (or emitter method) that produces the shape
 * @param blockedReason      exact technical reason when no emitter could be produced
 */
public record VendorPatch(
        String id,
        String vendor,
        String targetPass,
        String detectionSignature,
        String mitigation,
        String planSection,
        boolean emitted,
        String emitterId,
        String blockedReason) {

    /** Legacy catalogue-only entry. Kept so existing six-argument call sites still compile. */
    public VendorPatch(String id, String vendor, String targetPass,
                       String detectionSignature, String mitigation, String planSection) {
        this(id, vendor, targetPass, detectionSignature, mitigation, planSection, false, "", "");
    }

    /** Entry with a real emitter. */
    public VendorPatch(String id, String vendor, String targetPass,
                       String detectionSignature, String mitigation, String planSection,
                       String emitterId) {
        this(id, vendor, targetPass, detectionSignature, mitigation, planSection,
                true, emitterId, "");
    }

    /** Compact constructor: normalise nullable status fields and validate identity fields. */
    public VendorPatch {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(vendor, "vendor");
        Objects.requireNonNull(targetPass, "targetPass");
        Objects.requireNonNull(detectionSignature, "detectionSignature");
        Objects.requireNonNull(mitigation, "mitigation");
        Objects.requireNonNull(planSection, "planSection");
        // Default for every legacy six-argument entry is "no emitter, no blocker recorded".
        emitterId = emitterId == null ? "" : emitterId;
        blockedReason = blockedReason == null ? "" : blockedReason;
    }

    /** True when the entry was honestly blocked and carries an exact reason. */
    public boolean blocked() {
        return !emitted && !blockedReason.isBlank();
    }

    /** Human-readable status: EMITTED, BLOCKED or CATALOGUE (research note only). */
    public String status() {
        if (emitted) return "EMITTED";
        return blocked() ? "BLOCKED" : "CATALOGUE";
    }

    /** Compact single-line rendering used by the coverage report. */
    public String oneLine() {
        return String.format("%-10s %-8s %-18s %-48s %s",
                id, status(), vendor, targetPass, mitigation);
    }
}
