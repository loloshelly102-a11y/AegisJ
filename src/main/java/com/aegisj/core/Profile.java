package com.aegisj.core;

/**
 * Configurable protection profiles (plan.md section 2.4): a single knob that scales
 * the cost/protection trade-off of every module.
 */
public enum Profile {
    /** Fast builds, minimal behaviour change, light obfuscation. */
    BALANCED(1),
    /** Strong obfuscation plus integrity and decoys; default for release builds. */
    HARD(2),
    /** Everything enabled including virtualization, archive packing and hostile tricks. */
    FORTRESS(3);

    private final int level;

    Profile(int level) {
        this.level = level;
    }

    public int level() {
        return level;
    }

    public boolean atLeast(Profile other) {
        return this.level >= other.level;
    }

    public static Profile parse(String value) {
        if (value == null || value.isBlank()) return HARD;
        return valueOf(value.trim().toUpperCase());
    }
}
