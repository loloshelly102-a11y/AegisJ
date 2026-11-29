package com.aegisj.core;

import com.aegisj.analysis.AnalysisResult;
import com.aegisj.ingest.Workspace;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Shared state threaded through every pass. */
public final class PassContext {
    public final Workspace workspace;
    public final Config config;
    public final RandomSource random;
    /** P72: per-package protection policy, resolved once from the configuration. */
    public final ProtectionPolicy policy;
    public final Metrics metrics = new Metrics();
    public final Map<String, String> nameMapping = new HashMap<>();
    public final Map<String, String> methodMapping = new HashMap<>();
    public final Map<String, String> fieldMapping = new HashMap<>();
    public final Map<String, byte[]> generatedClasses = new HashMap<>();
    public AnalysisResult analysis;
    /** Populated by the annotation pass; keys are owner#name (or owner for class-level). */
    public final Set<String> annotatedVirtualize = new HashSet<>();
    public final Set<String> annotatedEncryptString = new HashSet<>();
    public final Set<String> annotatedNoObfuscate = new HashSet<>();
    public final Set<String> annotatedDecoy = new HashSet<>();

    /** Reverse of {@link #nameMapping}, rebuilt whenever the renamer publishes a new map. */
    private final Map<String, String> originalNames = new HashMap<>();
    private int originalNamesSize = -1;

    public PassContext(Workspace workspace, Config config, RandomSource random) {
        this.workspace = workspace;
        this.config = config;
        this.random = random;
        this.policy = ProtectionPolicy.of(config);
    }

    /**
     * True when the per-package policy allows {@code facet} for this class.
     *
     * <p>Profiles are written against the <em>input</em> package names, while every pass
     * behind the renamer sees the post-rename name. The lookup therefore resolves the
     * current name back to the original before consulting the policy; a generated class that
     * was never renamed resolves to itself.</p>
     */
    public boolean allowsProtection(String internalName, ProtectionPolicy.Facet facet) {
        return policy.allows(originalName(internalName), facet);
    }

    /** The input name of a possibly renamed class, or the argument when it was not renamed. */
    public String originalName(String internalName) {
        if (internalName == null || nameMapping.isEmpty()) return internalName;
        if (originalNamesSize != nameMapping.size()) {
            originalNames.clear();
            for (Map.Entry<String, String> entry : nameMapping.entrySet()) {
                originalNames.put(entry.getValue(), entry.getKey());
            }
            originalNamesSize = nameMapping.size();
        }
        String original = originalNames.get(internalName);
        return original == null ? internalName : original;
    }

    /**
     * Maps an <em>original</em> internal class name through the renamer's class map.
     *
     * <p>Passes that run after the renamer still need to talk about classes the user named
     * in the input (the manifest {@code Main-Class}, a configured entry point). The renamer
     * records the old-to-new relation in {@link #nameMapping}; this helper resolves it and
     * returns the input unchanged when the class was not renamed.</p>
     */
    public String resolveClassName(String internalName) {
        if (internalName == null) return null;
        String mapped = nameMapping.get(internalName);
        return mapped == null ? internalName : mapped;
    }
}
