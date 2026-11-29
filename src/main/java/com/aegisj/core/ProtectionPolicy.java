package com.aegisj.core;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * P72 — the per-package protection policy.
 *
 * <p>The configuration has always been all-or-nothing: a switch is either on for every
 * class of the program or off for every class. Real applications need both a frozen layer
 * (Spring controllers, serialization DTOs, anything whose declared shape is observed) and an
 * aggressively protected layer. {@code protection.profiles} expresses exactly that: a map of
 * package prefix to the facets that should differ from the global configuration.</p>
 *
 * <p>Resolution is by <strong>longest matching prefix</strong>, and each facet is resolved
 * independently. A more specific entry that does not mention a facet falls back to the next
 * matching entry that does, and finally to the global switch. That makes a profile a
 * <em>merge</em> over the global configuration rather than a replacement: a build only has
 * to state what it wants to change for a package.</p>
 *
 * <p>The policy never adds a transform. It is consulted by the individual passes before they
 * touch a class, so a package that opts out keeps the original shape of exactly the
 * protection it opted out of.</p>
 */
public final class ProtectionPolicy {

    /** The protections a profile can switch per package. */
    public enum Facet {
        RENAME("rename"),
        CONSTANTS("constants"),
        CONTROL_FLOW("controlFlow"),
        VIRTUALIZER("virtualizer"),
        TRAPS("traps"),
        EXTRACTION("extraction"),
        INDIRECTION("indirection"),
        INTEGRITY("integrity");

        private final String key;

        Facet(String key) {
            this.key = key;
        }

        /** The YAML spelling of this facet. */
        public String key() {
            return key;
        }

        /** Resolve a YAML facet name, or {@code null} for an unknown name. */
        public static Facet parse(String name) {
            String wanted = normalise(name);
            for (Facet facet : values()) {
                if (normalise(facet.key).equals(wanted)) return facet;
            }
            return null;
        }
    }

    /** One profile entry: a normalised package prefix and its explicit facet values. */
    private record Entry(String prefix, Map<Facet, Boolean> facets) {
    }

    private final List<Entry> entries;
    private final Map<Facet, Boolean> globals;

    private ProtectionPolicy(List<Entry> entries, Map<Facet, Boolean> globals) {
        this.entries = entries;
        this.globals = globals;
    }

    /** Build the policy from a configuration. The result is immutable and cheap to query. */
    public static ProtectionPolicy of(Config config) {
        java.util.EnumMap<Facet, Boolean> globals = new java.util.EnumMap<>(Facet.class);
        for (Facet facet : Facet.values()) globals.put(facet, global(config, facet));
        if (config == null || config.protection == null
                || config.protection.profiles.isEmpty()) {
            return new ProtectionPolicy(List.of(), globals);
        }
        List<Entry> entries = new ArrayList<>();
        for (Map.Entry<String, Map<String, Boolean>> raw
                : config.protection.profiles.entrySet()) {
            String prefix = normalisePrefix(raw.getKey());
            if (prefix == null) continue;
            java.util.EnumMap<Facet, Boolean> facets = new java.util.EnumMap<>(Facet.class);
            for (Map.Entry<String, Boolean> value : raw.getValue().entrySet()) {
                Facet facet = Facet.parse(value.getKey());
                if (facet != null && value.getValue() != null) {
                    facets.put(facet, value.getValue());
                }
            }
            if (!facets.isEmpty()) entries.add(new Entry(prefix, facets));
        }
        // Longest prefix first, so the first match that names a facet is the most specific.
        entries.sort(Comparator.comparingInt((Entry e) -> e.prefix().length()).reversed());
        return new ProtectionPolicy(List.copyOf(entries), globals);
    }

    /** True when the named class may receive the protection. */
    public boolean allows(String internalName, Facet facet) {
        if (facet == null) return true;
        if (internalName == null) return true;
        for (Entry entry : entries) {
            if (!matches(internalName, entry.prefix())) continue;
            Boolean explicit = entry.facets().get(facet);
            if (explicit != null) return explicit;
        }
        return globals.getOrDefault(facet, false);
    }

    /**
     * True when the pass should run at all.
     *
     * <p>Global enablement is {@code global(config)}; a profile that enables a facet for one
     * package also has to make the pass run, otherwise the profile could never opt a package
     * <em>in</em> to a protection the build disabled globally.</p>
     */
    public static boolean passEnabled(Config config, Facet facet) {
        if (global(config, facet)) return true;
        if (config == null || config.protection == null) return false;
        String wanted = normalise(facet.key);
        for (Map<String, Boolean> facets : config.protection.profiles.values()) {
            for (Map.Entry<String, Boolean> value : facets.entrySet()) {
                if (normalise(value.getKey()).equals(wanted)
                        && Boolean.TRUE.equals(value.getValue())) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The global switch that applies when no profile names the facet. */
    public static boolean global(Config config, Facet facet) {
        if (config == null || facet == null) return false;
        return switch (facet) {
            case RENAME -> config.renamer.enabled;
            case CONSTANTS -> config.constants.enabled;
            case CONTROL_FLOW -> config.controlFlow.enabled;
            case VIRTUALIZER -> config.virtualizer.enabled;
            case TRAPS -> config.decompilerTraps.enabled;
            case EXTRACTION -> config.extraction.enabled;
            case INDIRECTION -> config.indirection.enabled;
            case INTEGRITY -> config.integrity.enabled;
        };
    }

    /** Number of configured profile entries (diagnostics and tests). */
    public int size() {
        return entries.size();
    }

    // ------------------------------------------------------------------
    // normalisation
    // ------------------------------------------------------------------

    /**
     * Normalise a configured package prefix to an internal-name prefix.
     *
     * <p>Accepts {@code com.example.api}, {@code com/example/api}, {@code com.example.api.*}
     * and the empty / {@code *} wildcard (the default package).</p>
     */
    static String normalisePrefix(String raw) {
        if (raw == null) return null;
        String value = raw.trim();
        if (value.isEmpty() || value.equals("*")) return "";
        if (value.endsWith(".*")) value = value.substring(0, value.length() - 2);
        value = value.replace('.', '/');
        while (value.startsWith("/")) value = value.substring(1);
        while (value.endsWith("/")) value = value.substring(0, value.length() - 1);
        return value;
    }

    /** True when a class name lives under a package prefix. */
    private static boolean matches(String internalName, String prefix) {
        if (prefix.isEmpty()) return true;
        return internalName.equals(prefix) || internalName.startsWith(prefix + "/");
    }

    /** Lower-case, separator-free form so {@code controlFlow}, {@code control-flow} agree. */
    private static String normalise(String value) {
        if (value == null) return "";
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '-' || c == '_' || Character.isWhitespace(c)) continue;
            out.append(Character.toLowerCase(c));
        }
        return out.toString();
    }
}
