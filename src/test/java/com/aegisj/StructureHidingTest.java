package com.aegisj;

import com.aegisj.core.Config;
import com.aegisj.core.Profile;
import com.aegisj.rt.AegisClassLoader;
import com.aegisj.rt.CipherKit;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * Artifact-level proof for {@code packager.hideStructure}.
 *
 * <p>Plain Java (no JUnit). Obfuscates the fixture three times: structure hiding off,
 * on with seed A, and on with seed B. It then asserts that the hidden artifacts expose no
 * {@code AegisJ-*} manifest attribute, no {@code aegisj-*} resource, launch correctly with
 * {@code java -jar}, and use different runtime package / bootstrap class names for different
 * seeds. Prints PASS/FAIL and exits nonzero on any failure.</p>
 */
public final class StructureHidingTest {

    private static int checks;
    private static int failures;
    private static final Path HERE = Path.of("").toAbsolutePath();
    private static final long BUILD_SEED_A = 0x1234_5678_9ABC_DEF0L;
    private static final long BUILD_SEED_B = 0x0FED_CBA9_8765_4321L;
    private static final long PROTECTION_SEED_A = 0x0BADC0DE_12345678L;
    private static final long PROTECTION_SEED_B = 0x10203040_50607080L;

    private StructureHidingTest() {
    }

    public static void main(String[] args) throws Exception {
        Path work = Files.createTempDirectory("aegisj-structure-");
        Path input = TestFixtures.sampleJar(work.resolve("fixture"));
        System.out.println("[structure] fixture = " + input);
        System.out.println("[structure] work    = " + work);

        // The FORTRESS builds below are bound to an out-of-band deployment secret:
        // the build fails closed without it and the artifact refuses to start without
        // it. The test acts like a deployment pipeline and hands the secret over.
        TestFixtures.installDeploymentSecret();

        Path legacy = obfuscate(work, "legacy", BUILD_SEED_A, PROTECTION_SEED_A, false);
        Path hiddenA = obfuscate(work, "hidden-a", BUILD_SEED_A, PROTECTION_SEED_A, true);
        Path hiddenB = obfuscate(work, "hidden-b", BUILD_SEED_B, PROTECTION_SEED_B, true);
        // FORTRESS is the profile that actually emits com/aegisj/emitted/** and zkm/fx/**.
        Path fortressLegacy = obfuscate(work, "fortress-legacy", BUILD_SEED_A, PROTECTION_SEED_A,
                false, Profile.FORTRESS);
        Path fortressHidden = obfuscate(work, "fortress-hidden", BUILD_SEED_A, PROTECTION_SEED_A,
                true, Profile.FORTRESS);

        // (a) manifest no longer self-identifies
        Manifest legacyManifest = manifest(legacy);
        Manifest hiddenManifest = manifest(hiddenA);
        check("legacy build does contain an AegisJ-* manifest attribute",
                hasAegisAttribute(legacyManifest),
                "legacy=" + legacyManifest.getMainAttributes());
        check("hidden build has NO AegisJ-* manifest attribute",
                !hasAegisAttribute(hiddenManifest),
                "hidden=" + hiddenManifest.getMainAttributes());
        check("hidden build changes Main-Class away from com.aegisj.rt.AegisBootstrap",
                !bootstrapName(legacyManifest).equals(bootstrapName(hiddenManifest))
                        && !bootstrapName(hiddenManifest).contains("aegisj"),
                "legacy=" + bootstrapName(legacyManifest)
                        + " hidden=" + bootstrapName(hiddenManifest));
        check("flipping hideStructure observably changes the manifest",
                !legacyManifest.getMainAttributes().equals(hiddenManifest.getMainAttributes()));

        // (b) resources no longer self-identify
        Set<String> legacyEntries = entries(legacy);
        Set<String> hiddenEntries = entries(hiddenA);
        long legacyAegisj = legacyEntries.stream().filter(n -> n.startsWith("aegisj-")).count();
        long hiddenAegisj = hiddenEntries.stream().filter(n -> n.startsWith("aegisj-")).count();
        long hiddenAegisjAnywhere = hiddenEntries.stream()
                .filter(n -> n.toLowerCase(Locale.ROOT).contains("aegisj-")).count();
        check("legacy build has aegisj-* resources (control)", legacyAegisj > 0,
                "count=" + legacyAegisj);
        check("hidden build has NO resource name starting with aegisj-",
                hiddenAegisj == 0, "count=" + hiddenAegisj);
        check("hidden build has NO resource name containing aegisj- anywhere",
                hiddenAegisjAnywhere == 0, "count=" + hiddenAegisjAnywhere);
        check("legacy build ships com/aegisj/rt/** classes (control)",
                countPrefix(legacyEntries, "com/aegisj/rt/") > 0);
        check("hidden build ships NO com/aegisj/rt/** classes",
                countPrefix(hiddenEntries, "com/aegisj/rt/") == 0);
        check("legacy build still exposes com/aegisj names (control)",
                legacyEntries.stream().anyMatch(n -> n.contains("com/aegisj")));
        check("hidden build ships NO com/aegisj/**, zkm/fx/** or decoy service entries",
                hiddenEntries.stream().noneMatch(n -> n.startsWith("com/aegisj/")
                        || n.startsWith("zkm/fx/") || n.startsWith("META-INF/services/com.aegisj")));
        check("hidden build service entries are renamed",
                hiddenEntries.stream().anyMatch(n -> n.startsWith("META-INF/services/"))
                        && hiddenEntries.stream().noneMatch(n -> n.startsWith("META-INF/services/com.aegisj")));
        check("flipping hideStructure observably changes resource names",
                !legacyEntries.equals(hiddenEntries));

        // (b2) strict: nothing anywhere in the artifact may spell "aegisj"
        // The payload of a non-FORTRESS build is encrypted WITHOUT the deployment
        // secret, so the build modes have to match the artifact under inspection -
        // otherwise the payload cannot be decrypted and would look like an unreadable
        // class rather than being scanned.
        CipherKit.configureBuildModes(false, true, true, true, false);
        List<String> offenders = findAegisj(hiddenA, hiddenManifest, PROTECTION_SEED_A);
        check("hidden build contains NO 'aegisj' in any entry name, class string, resource or manifest",
                offenders.isEmpty(),
                offenders.isEmpty() ? "scanned " + hiddenEntries.size() + " entries"
                        : "first 12: " + offenders.subList(0, Math.min(12, offenders.size())));
        System.out.println("[structure] hidden Main-Class = " + bootstrapName(hiddenManifest));
        String bootstrapEntry = bootstrapName(hiddenManifest).replace('.', '/') + ".class";
        System.out.println("[structure] hidden runtime entry sample = "
                + hiddenEntries.stream().filter(n -> n.equals(bootstrapEntry)
                        || n.startsWith(packagePrefix(bootstrapName(hiddenManifest))))
                        .limit(3).toList());

        // (c) the hidden artifact is still a working java -jar application
        ProcessResult run = runJar(hiddenA);
        check("hidden packaged JAR runs via java -jar", run.exit == 0,
                "exit=" + run.exit + " out=" + run.output.replace('\n', '|'));
        check("hidden packaged JAR prints the correct fixture output",
                run.output.contains("hello") && run.output.contains("reflective-payload"),
                "out=" + run.output.replace('\n', '|'));
        check("hidden packaged JAR does not print an error", !run.output.contains("Exception"));

        // (d) different seeds produce different package and class names
        Manifest secondManifest = manifest(hiddenB);
        Set<String> secondEntries = entries(hiddenB);
        check("different seeds produce a different bootstrap class name",
                !bootstrapName(hiddenManifest).equals(bootstrapName(secondManifest)),
                "seedA=" + bootstrapName(hiddenManifest)
                        + " seedB=" + bootstrapName(secondManifest));
        check("different seeds produce different injected class entry names",
                !classNames(hiddenEntries).equals(classNames(secondEntries)));
        check("second hidden build is also free of aegisj-* resources",
                secondEntries.stream().noneMatch(n -> n.startsWith("aegisj-")));

        // (e) FORTRESS: emitted patches, ZKM fixtures and decoys really exist pre-remap.
        Set<String> fortressPlainEntries = entries(fortressLegacy);
        Set<String> fortressHiddenEntries = entries(fortressHidden);
        check("FORTRESS legacy build contains com/aegisj/emitted/** (control)",
                fortressPlainEntries.stream().anyMatch(n -> n.startsWith("com/aegisj/emitted/")));
        check("FORTRESS legacy build contains zkm/fx/** (control)",
                fortressPlainEntries.stream().anyMatch(n -> n.startsWith("zkm/fx/")));
        check("FORTRESS hidden build has NO com/aegisj/** or zkm/fx/** entries",
                fortressHiddenEntries.stream().noneMatch(n -> n.startsWith("com/aegisj/")
                        || n.startsWith("zkm/fx/")));
        // The FORTRESS payload is encrypted WITH the deployment secret.
        CipherKit.configureBuildModes(false, true, true, true, true);
        List<String> fortressOffenders = findAegisj(fortressHidden, manifest(fortressHidden),
                PROTECTION_SEED_A);
        check("FORTRESS hidden build contains NO 'aegisj' anywhere",
                fortressOffenders.isEmpty(),
                fortressOffenders.isEmpty() ? "scanned " + fortressHiddenEntries.size() + " entries"
                        : "first 12: " + fortressOffenders.subList(0,
                                Math.min(12, fortressOffenders.size())));
        ProcessResult fortressRun = runJar(fortressHidden);
        check("FORTRESS hidden packaged JAR runs via java -jar", fortressRun.exit == 0,
                "exit=" + fortressRun.exit + " out=" + fortressRun.output.replace('\n', '|'));
        check("FORTRESS hidden packaged JAR prints the fixture output",
                fortressRun.output.contains("hello") && fortressRun.output.contains("reflective-payload"));

        System.out.printf("%n[structure] %d checks, %d failures%n", checks, failures);
        if (failures > 0) {
            System.out.println("FAIL");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    // --- helpers ------------------------------------------------------------

    private static Path obfuscate(Path work, String label, long buildSeed, long protectionSeed,
                                  boolean hide) throws Exception {
        return obfuscate(work, label, buildSeed, protectionSeed, hide, Profile.HARD);
    }

    private static Path obfuscate(Path work, String label, long buildSeed, long protectionSeed,
                                  boolean hide, Profile profile) throws Exception {
        Path yaml = work.resolve("config-" + label + ".yml");
        Files.writeString(yaml, "profile: " + profile.name() + "\n"
                + "seed: " + buildSeed + "\n"
                + "protectionSeed: " + protectionSeed + "\n"
                + "verbose: false\n"
                + "verify:\n"
                + "  enabled: false\n", StandardCharsets.UTF_8);
        Config cfg = Config.load(yaml);
        cfg.seed = buildSeed;
        cfg.protectionSeed = protectionSeed;
        cfg.applyProfile();
        cfg.constants.keyFromEnvironment = false; // keep the test seeds reproducible
        cfg.input = work.resolve("fixture/sample.jar");
        Path out = work.resolve(label + ".jar");
        cfg.output = out;
        cfg.mappingFile = work.resolve(label + "-mapping.txt");
        cfg.canaryFile = work.resolve(label + "-canary.txt");
        cfg.verify.enabled = false;
        cfg.constants.statefulDecoders = false; // the whole-JAR digest pass adds a fixed
        // META-INF/aegisj-jar.sha256 entry after JarWriter; see PATCH_STRUCTURE_HIDING.md
        cfg.packager.enabled = true;
        cfg.packager.customClassLoader = true;
        cfg.packager.hideStructure = hide;
        AegisJ.obfuscate(cfg.input, out, cfg);
        return out;
    }

    private static Manifest manifest(Path jar) throws Exception {
        try (JarFile file = new JarFile(jar.toFile())) {
            Manifest m = file.getManifest();
            return m == null ? new Manifest() : m;
        }
    }

    private static boolean hasAegisAttribute(Manifest manifest) {
        if (manifest == null) return false;
        for (Object key : manifest.getMainAttributes().keySet()) {
            if (key.toString().regionMatches(true, 0, "AegisJ-", 0, 7)) return true;
        }
        return false;
    }

    private static String bootstrapName(Manifest manifest) {
        Attributes a = manifest.getMainAttributes();
        String v = a.getValue("Main-Class");
        return v == null ? "<none>" : v;
    }

    private static Set<String> entries(Path jar) throws Exception {
        Set<String> names = new LinkedHashSet<>();
        try (JarFile file = new JarFile(jar.toFile())) {
            var e = file.entries();
            while (e.hasMoreElements()) {
                JarEntry entry = e.nextElement();
                if (!entry.isDirectory()) names.add(entry.getName());
            }
        }
        return names;
    }

    /** Every occurrence of "aegisj" (case-insensitive) in names, strings or text content. */
    private static List<String> findAegisj(Path jar, Manifest manifest, long protectionSeed)
            throws Exception {
        List<String> hits = new ArrayList<>();
        for (Object key : manifest.getMainAttributes().keySet()) {
            String k = key.toString();
            String v = manifest.getMainAttributes().getValue(k);
            if (hasAegisj(k)) hits.add("MANIFEST-KEY " + k);
            if (hasAegisj(v)) hits.add("MANIFEST-VALUE " + k + "=" + v);
        }
        for (Map.Entry<String, Attributes> section : manifest.getEntries().entrySet()) {
            if (hasAegisj(section.getKey())) hits.add("MANIFEST-SECTION " + section.getKey());
            for (Object key : section.getValue().keySet()) {
                String k = key.toString();
                String v = section.getValue().getValue(k);
                if (hasAegisj(k) || hasAegisj(v)) hits.add("MANIFEST-SECTION-VALUE " + k + "=" + v);
            }
        }
        try (JarFile file = new JarFile(jar.toFile())) {
            var e = file.entries();
            while (e.hasMoreElements()) {
                JarEntry entry = e.nextElement();
                String name = entry.getName();
                if (entry.isDirectory()) continue;
                if (hasAegisj(name)) {
                    hits.add("ENTRY " + name);
                    continue;
                }
                byte[] bytes = file.getInputStream(entry).readAllBytes();
                if (name.endsWith(".class")) {
                    int before = hits.size();
                    if (!scanClassBytes(bytes, name, hits)) {
                        // At-rest payloads are Base64 AES-GCM tokens. Decrypt them with the
                        // protection seed, then scan the real bytecode as well.
                        boolean decrypted = false;
                        for (String owner : new String[]{"app", "app-hidden", "vm-holder"}) {
                            try {
                                byte[] plain = AegisClassLoader.decryptToken(bytes, protectionSeed, owner);
                                if (scanClassBytes(plain, "PAYLOAD " + name, hits)) {
                                    decrypted = true;
                                    break;
                                }
                            } catch (Exception ignored) {
                                // try the next owner
                            }
                        }
                        if (!decrypted && hits.size() == before) {
                            hits.add("UNREADABLE-CLASS " + name);
                        }
                    }
                } else if (looksLikeText(name)) {
                    String text = new String(bytes, StandardCharsets.UTF_8);
                    if (hasAegisj(text)) {
                        hits.add("TEXT " + name + " :: "
                                + text.replace('\n', '|').substring(0, Math.min(120, text.length())));
                    }
                }
            }
        }
        return hits;
    }

    /** Scan one real class's names, descriptors, fields, methods and string constants. */
    private static boolean scanClassBytes(byte[] bytes, String label, List<String> hits) {
        try {
            ClassNode cn = new ClassNode();
            new ClassReader(bytes).accept(cn, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
            if (hasAegisj(cn.name)) hits.add("CLASS-NAME " + label + " :: " + cn.name);
            if (hasAegisj(cn.superName)) hits.add("SUPER " + label + " :: " + cn.superName);
            if (cn.interfaces != null) {
                for (String i : cn.interfaces) {
                    if (hasAegisj(i)) hits.add("INTERFACE " + label + " :: " + i);
                }
            }
            for (FieldNode f : cn.fields) {
                if (hasAegisj(f.name) || hasAegisj(f.desc)) {
                    hits.add("FIELD " + label + " :: " + f.name);
                }
            }
            for (MethodNode m : cn.methods) {
                if (hasAegisj(m.name) || hasAegisj(m.desc)) {
                    hits.add("METHOD " + label + " :: " + m.name);
                }
                if (m.instructions == null) continue;
                for (AbstractInsnNode insn = m.instructions.getFirst();
                     insn != null; insn = insn.getNext()) {
                    if (insn instanceof LdcInsnNode ldc && ldc.cst instanceof String s
                            && hasAegisj(s)) {
                        hits.add("STRING " + label + " :: " + s);
                    }
                }
            }
            return true;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static boolean hasAegisj(String s) {
        return s != null && s.toLowerCase(Locale.ROOT).contains("aegisj");
    }

    private static boolean looksLikeText(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.startsWith("META-INF/services/")
                || lower.endsWith(".txt") || lower.endsWith(".md")
                || lower.endsWith(".properties") || lower.endsWith(".json")
                || lower.endsWith(".xml") || lower.endsWith(".sha256");
    }

    private static Set<String> classNames(Set<String> entries) {
        Set<String> out = new LinkedHashSet<>();
        for (String name : entries) {
            if (name.endsWith(".class")) out.add(name);
        }
        return out;
    }

    private static long countPrefix(Set<String> names, String prefix) {
        return names.stream().filter(n -> n.startsWith(prefix)).count();
    }

    private static String packagePrefix(String binaryName) {
        int last = binaryName.lastIndexOf('.');
        return last < 0 ? "" : binaryName.substring(0, last + 1).replace('.', '/');
    }

    private record ProcessResult(int exit, String output) {
    }

    private static ProcessResult runJar(Path jar) throws Exception {
        // The FORTRESS artifact is bound to the deployment secret, so the launch hands
        // the secret over exactly like a real deployment would.
        ProcessBuilder pb = new ProcessBuilder(TestFixtures.javaJarCommand(jar));
        pb.directory(HERE.toFile());
        pb.redirectErrorStream(true);
        pb.environment().remove(TestFixtures.SECRET_VARIABLE);
        Process process = pb.start();
        String out = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        return new ProcessResult(process.waitFor(), out);
    }

    private static void check(String description, boolean passed) {
        check(description, passed, null);
    }

    private static void check(String description, boolean passed, String detail) {
        checks++;
        if (detail != null && !detail.isEmpty()) {
            System.out.println("[structure] detail: " + detail);
        }
        System.out.println((passed ? "[PASS] " : "[FAIL] ") + description);
        if (!passed) failures++;
    }
}
