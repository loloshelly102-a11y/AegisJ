package com.aegisj.patches;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;

import java.util.Set;

/**
 * Gate for the adversarial patch-emitter pass.
 *
 * <p>This deliberately lives in the {@code patches} package instead of {@code core.Config}:
 * the emitter layer is an optional hardening add-on and must not change the existing config
 * schema or the behaviour of any other pass. A FORTRESS build turns it on automatically;
 * other profiles can opt in with {@code -Daegisj.patches.emitted=true} or by setting the static
 * {@link #enabledOverride} field from an embedder.</p>
 */
public final class PatchSettings {

    /** Explicit static gate, declared HERE rather than in core/Config.java. */
    public static Boolean enabledOverride = null;

    /** Only emit these ids (empty means all emitted entries). */
    public Set<String> onlyIds = Set.of();

    public PatchSettings() {
    }

    /** Resolve the effective setting for a run. */
    public static boolean isEnabled(Config config) {
        if (enabledOverride != null) return enabledOverride;
        String override = System.getProperty("aegisj.patches.emitted");
        if (override != null && !override.isBlank()) return Boolean.parseBoolean(override);
        return config.profile.atLeast(Profile.FORTRESS);
    }

    /** True when the id passes the optional include filter. */
    public boolean accepts(String id) {
        return onlyIds.isEmpty() || onlyIds.contains(id);
    }

    @Override
    public String toString() {
        return "PatchSettings{enabledOverride=" + enabledOverride + ", onlyIds=" + onlyIds + '}';
    }
}
