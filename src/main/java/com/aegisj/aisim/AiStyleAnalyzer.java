package com.aegisj.aisim;

import com.aegisj.aisim.PatternRecovery.DecryptorSite;
import com.aegisj.aisim.PatternRecovery.IndySite;
import com.aegisj.aisim.PatternRecovery.Recovery;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.InputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * A scripted analogue of the pattern-based recovery an LLM / deobfuscation script performs
 * after opening an obfuscated JAR: enumerate constants, recognise repeated decryptor shapes,
 * replay decryptors reflectively or with a clean-room cipher implementation, and follow a
 * single-hop invokedynamic bootstrap. Produces a machine-readable {@link Report}.
 *
 * <p>The analyzer never loads application classes from the JAR; it only parses bytecode with
 * ASM. The injected runtime is loaded in an isolated classloader for reflective replay.</p>
 */
public final class AiStyleAnalyzer {

    /** Attack succeeds only when enough constants fall to pattern recovery. */
    public static final int RECOVERED_THRESHOLD = 3;
    public static final double READABILITY_THRESHOLD = 50.0;

    private AiStyleAnalyzer() {
    }

    /**
     * Analyze a JAR without ground-truth validation.
     *
     * <p>This compatibility entry point retains the deliberate legacy fallback of treating the
     * public {@code BUILD_SEED} as the recovery seed. It is appropriate only for fixtures whose
     * protection seed was deliberately pinned equal to the build seed.</p>
     */
    public static Report analyze(Path jar) throws Exception {
        return analyze(jar, Collections.emptySet());
    }

    /**
     * Analyze a JAR using the deliberate legacy {@code BUILD_SEED} recovery fallback.
     *
     * <p>The public build identifier is not the cryptographic root of current production
     * artifacts. This overload therefore recovers clean-room plaintexts only for deliberately
     * legacy fixtures where {@code protectionSeed == seed}; callers analyzing current artifacts
     * must supply the independent protection seed to
     * {@link #analyze(Path, Set, long)}.</p>
     *
     * @param jar      protected JAR to read
     * @param expected optional set of known plaintexts; only used to validate a candidate
     *                 produced by a recovery pattern, never to locate a call site
     */
    public static Report analyze(Path jar, Set<String> expected) throws Exception {
        long buildSeed = readBuildSeed(jar);
        return analyze(jar, expected, buildSeed, buildSeed, true);
    }

    /**
     * Analyze a JAR with an explicitly supplied cryptographic recovery seed.
     *
     * @param jar          protected JAR to read
     * @param expected     optional set of known plaintexts; only used to validate a candidate
     *                     produced by a recovery pattern, never to locate a call site
     * @param recoverySeed the artifact's independent {@code Config.protectionSeed}, not its
     *                     public {@code BUILD_SEED}
     */
    public static Report analyze(Path jar, Set<String> expected, long recoverySeed) throws Exception {
        return analyze(jar, expected, readBuildSeed(jar), recoverySeed, false);
    }

    private static Report analyze(Path jar, Set<String> expected, long buildSeed,
                                  long recoverySeed, boolean legacyBuildSeedFallback) throws Exception {
        List<Object> constants = new ArrayList<>();
        List<DecryptorSite> sites = new ArrayList<>();
        List<IndySite> indySites = new ArrayList<>();
        List<ClassNode> classes = new ArrayList<>();
        Set<String> resources = new LinkedHashSet<>();
        int namesTotal = 0;
        int meaningfulNames = 0;
        int polymorphicSites = 0;

        try (JarFile jarFile = new JarFile(jar.toFile())) {
            Enumeration<JarEntry> entries = jarFile.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                if (entry.isDirectory()) continue;
                String name = entry.getName();
                resources.add(name);
                if (!name.endsWith(".class")) continue;
                byte[] bytes;
                try (InputStream in = jarFile.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                ClassNode cn;
                try {
                    cn = new ClassNode();
                    new ClassReader(bytes).accept(cn,
                            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
                } catch (Throwable ignored) {
                    // A malformed/unsupported class is simply not readable by the analyst.
                    continue;
                }
                classes.add(cn);
                scanConstants(cn, constants);
                if (cn.name != null && !cn.name.startsWith("com/aegisj/")) {
                    if (PatternRecovery.meaningfulName(simpleName(cn.name))) {
                        meaningfulNames++;
                    }
                    namesTotal++;
                    if (cn.methods != null) {
                        for (MethodNode mn : cn.methods) {
                            if (mn.name == null || mn.name.startsWith("<")
                                    || mn.name.startsWith("aegisj$")) continue;
                            if (PatternRecovery.meaningfulName(mn.name)) meaningfulNames++;
                            namesTotal++;
                        }
                    }
                }
                sites.addAll(PatternRecovery.findDecryptorSites(cn));
                indySites.addAll(PatternRecovery.findIndySites(cn, recoverySeed));
                polymorphicSites += PatternRecovery.countPolymorphicSites(cn);
            }
        }

        // Follow single-hop indy bootstraps: the hop helper's decryptor call is fed by the
        // literals at the invokedynamic site, so those literals become extra recovery sites.
        for (IndySite indy : indySites) {
            if (indy.hopDecryptor == null || indy.callArgs == null) continue;
            sites.add(new DecryptorSite(indy.declaringClass, indy.hopTarget,
                    indy.hopDecryptor.owner, indy.hopDecryptor.name, indy.hopDecryptor.desc,
                    indy.callArgs, PatternRecovery.kindOf(indy.hopDecryptor.desc),
                    PatternRecovery.isClassicShape(indy.hopDecryptor.desc), "indy-single-hop"));
        }

        List<String> recoveredSamples = new ArrayList<>();
        Map<String, Integer> recoveredPerSignature = new LinkedHashMap<>();
        Set<DecryptorSite> recoveredSites = Collections.newSetFromMap(new java.util.IdentityHashMap<>());

        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, null)) {
            for (DecryptorSite site : sites) {
                Recovery r = PatternRecovery.recover(site, loader, recoverySeed, expected);
                if (r == null) continue;
                recoveredSites.add(site);
                recoveredPerSignature.merge(site.signature(), 1, Integer::sum);
                if (recoveredSamples.size() < 24) {
                    recoveredSamples.add(site.name + "(" + site.kind + ") -> " + abbreviate(r.plaintext)
                            + " [" + r.method + "]");
                }
            }
        }

        // Repeated decryptor signatures that a scripted analyst can actually replay.
        Map<String, Integer> shapeCounts = PatternRecovery.signatureCounts(sites);
        int easyShapes = 0;
        for (Map.Entry<String, Integer> e : shapeCounts.entrySet()) {
            if (e.getValue() >= 2 && recoveredPerSignature.getOrDefault(e.getKey(), 0) > 0) {
                easyShapes++;
            }
        }

        int indyRecovered = 0;
        List<String> indySamples = new ArrayList<>();
        for (IndySite indy : indySites) {
            if (!indy.recovered()) continue;
            indyRecovered++;
            if (indySamples.size() < 12) {
                indySamples.add(indy.spec + " -> " + abbreviate(indy.decodedArgument)
                        + " (bsm=" + indy.bsmOwner + "." + indy.bsmName + ")");
            }
        }

        int decoyArtifacts = PatternRecovery.countDecoyArtifacts(classes, resources);
        double readability = readability(namesTotal == 0 ? 0 : (double) meaningfulNames / namesTotal,
                easyShapes, decoyArtifacts);

        String verdict = constantsRecovered(sites, recoveredSites) >= RECOVERED_THRESHOLD
                && easyShapes >= 1 && readability >= READABILITY_THRESHOLD
                ? Report.SUCCEEDED : Report.FAILED;

        List<String> notes = new ArrayList<>();
        notes.add("AegisRuntime.BUILD_SEED (diagnostic/naming only) = " + buildSeed);
        notes.add(legacyBuildSeedFallback
                ? "legacy recovery fallback active: BUILD_SEED is used as the recovery seed; "
                    + "valid only when protectionSeed == seed"
                : "clean-room recovery uses the explicitly supplied protection seed");
        notes.add("polymorphic/anti-AI decryptor call sites observed = " + polymorphicSites);
        notes.add("readability = 40*names + 35*repeated-shapes + 25*(1-decoy-plausibility)");
        notes.add("verdict requires recovered>=" + RECOVERED_THRESHOLD
                + ", easyShapes>=1, readability>=" + READABILITY_THRESHOLD);
        if (!expected.isEmpty()) notes.add("ground-truth validation set of " + expected.size() + " plaintexts");

        return new Report(
                jar.toString(),
                constants.size(),
                constantsRecovered(sites, recoveredSites),
                easyShapes,
                indyRecovered,
                readability,
                verdict,
                sites.size(),
                indySites.size(),
                meaningfulNames,
                namesTotal,
                decoyArtifacts,
                shapeCounts,
                recoveredSamples,
                indySamples,
                notes);
    }

    /**
     * Read the injected runtime's public build identifier. Normal analysis keeps it for
     * diagnostics; the compatibility overload additionally uses it as a deliberate legacy
     * recovery assumption. The historical default is only a reporting fallback, not evidence of
     * an artifact's protection seed.
     */
    private static long readBuildSeed(Path jar) {
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, null)) {
            Class<?> runtime = loader.loadClass("com.aegisj.rt.AegisRuntime");
            return runtime.getField("BUILD_SEED").getLong(null);
        } catch (Throwable ignored) {
            return PatternRecovery.DEFAULT_SEED;
        }
    }

    private static int constantsRecovered(List<DecryptorSite> sites, Set<DecryptorSite> recovered) {
        int count = 0;
        for (DecryptorSite s : sites) if (recovered.contains(s)) count++;
        return count;
    }

    /**
     * Score the decompiler-style view: 40% name meaningfulness, 35% repeated decryptor
     * shapes and 25% absence of plausible decoys. Decoys and the absence of repeated
     * structure dominate because they are what actually derail a summarising LLM even when
     * a reflective entry point has forced the original identifier names to survive.
     */
    static double readability(double nameScore, int easyShapes, int decoyArtifacts) {
        double repeated = Math.min(1.0, easyShapes / 3.0);
        double decoyPlausibility = Math.min(1.0, decoyArtifacts / 4.0);
        return 100.0 * (0.40 * nameScore + 0.35 * repeated + 0.25 * (1.0 - decoyPlausibility));
    }

    private static void scanConstants(ClassNode cn, List<Object> out) {
        if (cn.methods == null) return;
        for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
                if (insn instanceof LdcInsnNode ldc
                        && (ldc.cst instanceof String || ldc.cst instanceof Integer || ldc.cst instanceof Long)) {
                    out.add(ldc.cst);
                }
            }
        }
    }

    private static String simpleName(String internal) {
        int slash = internal.lastIndexOf('/');
        return slash < 0 ? internal : internal.substring(slash + 1);
    }

    private static String abbreviate(String value) {
        if (value == null) return "null";
        return value.length() <= 48 ? value : value.substring(0, 45) + "...";
    }
}
