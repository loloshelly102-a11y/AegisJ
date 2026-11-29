package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * The shipped YAML profile must mirror the built-in profile exactly.
 *
 * <p>{@code config/fortress.yaml} claims in its header that "Values match
 * {@code Config.applyProfile()} for FORTRESS". It did not: it set
 * {@code renamer.flattenPackages: true} while the built-in profile left the flag at its
 * default. Because {@code Config.load} applies the profile <em>after</em> the YAML, the
 * contradiction was invisible in the effective configuration of the built-in profile but
 * fully effective when the YAML file was used - and it silently undid the round-2
 * neutral-package hardening (P11), because flattening collapses the whole program into
 * the default package instead of the seed-derived {@code x<base36>/} packages.</p>
 *
 * <p>This test closes that class of defect: every flag the FORTRESS profile governs must
 * be present in the YAML file with exactly the profile's value, and the effective
 * configuration must be identical whether it comes from the file or from the built-in
 * profile.</p>
 */
public final class ProfileYamlParityTest {

    /** One profile-governed flag: its YAML path and how to read it off a Config. */
    private record Flag(String path, Function<Config, Object> reader) {
    }

    private static final List<Flag> FLAGS = List.of(
            new Flag("constants.tier", c -> c.constants.tier.name()),
            new Flag("constants.keyFromEnvironment", c -> c.constants.keyFromEnvironment),
            new Flag("reflection.twoHopIndy", c -> c.reflection.twoHopIndy),
            new Flag("controlFlow.exceptionObfuscation", c -> c.controlFlow.exceptionObfuscation),
            new Flag("controlFlow.verifierHostile", c -> c.controlFlow.verifierHostile),
            new Flag("controlFlow.mutableCallSiteMorphing",
                    c -> c.controlFlow.mutableCallSiteMorphing),
            new Flag("controlFlow.e3AllIndy", c -> c.controlFlow.e3AllIndy),
            new Flag("controlFlow.e4CallSiteMorphing", c -> c.controlFlow.e4CallSiteMorphing),
            new Flag("controlFlow.e5ArithmeticCircuit", c -> c.controlFlow.e5ArithmeticCircuit),
            new Flag("controlFlow.emitZkmShapes", c -> c.controlFlow.emitZkmShapes),
            new Flag("virtualizer.enabled", c -> c.virtualizer.enabled),
            new Flag("packager.enabled", c -> c.packager.enabled),
            new Flag("packager.payloadSecret", c -> c.packager.payloadSecret),
            new Flag("renamer.reorderMembers", c -> c.renamer.reorderMembers),
            new Flag("renamer.junkAttributes", c -> c.renamer.junkAttributes),
            new Flag("renamer.flattenPackages", c -> c.renamer.flattenPackages),
            new Flag("decompilerTraps.enabled", c -> c.decompilerTraps.enabled),
            new Flag("decompilerTraps.finallyDepth", c -> c.decompilerTraps.finallyDepth),
            new Flag("decompilerTraps.wideInstructions", c -> c.decompilerTraps.wideInstructions),
            new Flag("decompilerTraps.descriptorPadding", c -> c.decompilerTraps.descriptorPadding),
            new Flag("decompilerTraps.antiDecompilerLevel", c -> c.decompilerTraps.antiDecompilerLevel),
            new Flag("decompilerTraps.antiDeobfuscatorLevel",
                    c -> c.decompilerTraps.antiDeobfuscatorLevel),
            new Flag("decompilerTraps.hashOperators", c -> c.decompilerTraps.hashOperators),
            new Flag("decompilerTraps.stringPool", c -> c.decompilerTraps.stringPool),
            new Flag("decompilerTraps.ahegao", c -> c.decompilerTraps.ahegao),
            new Flag("extraction.enabled", c -> c.extraction.enabled),
            new Flag("extraction.dispersionPercent", c -> c.extraction.dispersionPercent),
            new Flag("keyDispatch.enabled", c -> c.keyDispatch.enabled),
            new Flag("keyedCff.enabled", c -> c.keyedCff.enabled),
            new Flag("indirection.enabled", c -> c.indirection.enabled),
            new Flag("constants.stripFieldValues", c -> c.constants.stripFieldValues),
            new Flag("bait.lureCount", c -> c.bait.lureCount),
            new Flag("bait.decoyCallGraph", c -> c.bait.decoyCallGraph),
            new Flag("bait.decoyCallGraphClasses", c -> c.bait.decoyCallGraphClasses),
            new Flag("bait.mirrorClasses", c -> c.bait.mirrorClasses),
            new Flag("controlFlow.timeWasters", c -> c.controlFlow.timeWasters),
            new Flag("integrity.responsePolicy", c -> c.integrity.responsePolicy.name()),
            new Flag("integrity.byteLayerIndex", c -> c.integrity.byteLayerIndex),
            new Flag("integrity.shapeIndex", c -> c.integrity.shapeIndex),
            new Flag("integrity.resourceIndex", c -> c.integrity.resourceIndex),
            new Flag("integrity.decoderSelfCheck", c -> c.integrity.decoderSelfCheck),
            new Flag("integrity.loaderAttestation", c -> c.integrity.loaderAttestation),
            new Flag("integrity.canaryTripwire", c -> c.integrity.canaryTripwire),
            new Flag("integrity.counterEscalation", c -> c.integrity.counterEscalation),
            new Flag("integrity.counterEscalationAfter",
                    c -> c.integrity.counterEscalationAfter));

    private static int failures;

    private ProfileYamlParityTest() {
    }

    public static void main(String[] args) throws Exception {
        Path yaml = locate("config", "fortress.yaml");
        check("the shipped FORTRESS YAML is found", yaml != null,
                "searched from " + Path.of("").toAbsolutePath());
        if (yaml == null) return;

        Map<String, String> file = parseYamlFlags(yaml);
        Config profile = new Config();
        profile.profile = Profile.FORTRESS;
        profile.applyProfile();

        for (Flag flag : FLAGS) {
            Object expected = flag.reader().apply(profile);
            String actual = file.get(flag.path());
            check("the YAML states " + flag.path() + " as the profile does",
                    actual != null && actual.equals(normalize(expected)),
                    "yaml=" + actual + " profile=" + normalize(expected));
        }

        // The effective configuration must be the same however it was obtained.
        Config fromFile = Config.load(yaml);
        for (Flag flag : FLAGS) {
            check("the effective " + flag.path() + " matches the profile",
                    normalize(flag.reader().apply(fromFile))
                            .equals(normalize(flag.reader().apply(profile))),
                    "file=" + normalize(flag.reader().apply(fromFile))
                            + " profile=" + normalize(flag.reader().apply(profile)));
        }

        // The specific regression: the YAML must not flatten the packages away, because
        // the neutral, seed-derived package mapping (P11) is what hides the original
        // package structure.
        check("the FORTRESS profile does not flatten the package hierarchy",
                !profile.renamer.flattenPackages);
        check("the shipped FORTRESS YAML does not flatten the package hierarchy",
                !fromFile.renamer.flattenPackages);

        System.out.println("[profile-yaml-parity] " + (failures == 0 ? "PASS" : "FAIL")
                + " (" + (FLAGS.size() * 2 + 2) + " checks, " + failures + " failures)");
        if (failures != 0) System.exit(1);
    }

    /** Renders a flag value the way the YAML file spells it. */
    private static String normalize(Object value) {
        if (value instanceof Boolean b) return b ? "true" : "false";
        return String.valueOf(value);
    }

    /**
     * Finds a repository file by walking up from the working directory.
     *
     * <p>The verification scripts run from the repository root, but the test must also
     * work when it is started from a subdirectory.</p>
     */
    private static Path locate(String first, String... more) {
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++) {
            Path candidate = dir.resolve(Path.of(first, more));
            if (Files.isRegularFile(candidate)) return candidate;
            dir = dir.getParent();
        }
        return null;
    }

    /**
     * Reads the flat two-level key/value structure of a shipped YAML profile.
     *
     * <p>The repository's profile files use a deliberately simple layout: top-level keys
     * and one level of indented sections, with {@code #} comments. A small reader keeps
     * the test independent of the YAML library's class path.</p>
     */
    private static Map<String, String> parseYamlFlags(Path file) throws Exception {
        Map<String, String> out = new LinkedHashMap<>();
        String section = "";
        for (String raw : Files.readAllLines(file, StandardCharsets.UTF_8)) {
            String line = raw;
            int hash = line.indexOf('#');
            if (hash >= 0) line = line.substring(0, hash);
            if (line.isBlank()) continue;
            boolean indented = line.startsWith(" ") || line.startsWith("\t");
            String trimmed = line.trim();
            int colon = trimmed.indexOf(':');
            if (colon < 0) continue;
            String key = trimmed.substring(0, colon).trim();
            String value = trimmed.substring(colon + 1).trim();
            if (!indented) {
                // A top-level line with an empty value opens a section; a top-level
                // line with a value is a plain key.
                if (value.isEmpty()) {
                    section = key;
                } else {
                    section = "";
                    out.put(key, value);
                }
                continue;
            }
            if (value.isEmpty()) {
                section = key;
                continue;
            }
            if (!section.isEmpty()) out.put(section + "." + key, value);
        }
        return out;
    }

    private static void check(String label, boolean ok) {
        check(label, ok, "");
    }

    private static void check(String label, boolean ok, String detail) {
        if (ok) {
            System.out.println("[PASS] " + label);
            return;
        }
        failures++;
        List<String> lines = new ArrayList<>();
        lines.add("[FAIL] " + label);
        if (!detail.isEmpty()) lines.add("[item-i]   detail: " + detail);
        lines.forEach(System.out::println);
    }
}
