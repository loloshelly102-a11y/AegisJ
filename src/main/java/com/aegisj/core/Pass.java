package com.aegisj.core;

/** One ordered, dependency-aware transformation stage of the AegisJ pipeline. */
public interface Pass {
    /** Stable identifier used for deterministic seeds and metrics (e.g. "C-constants"). */
    String id();

    /** Human-readable name. */
    String name();

    /** Run the pass. Implementations must be idempotent with respect to the same seed. */
    void apply(PassContext ctx) throws AegisException;

    /** Whether the pass should run for the current configuration. */
    default boolean enabled(Config config) {
        return true;
    }
}
